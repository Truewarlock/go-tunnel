package client

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Truewarlock/go-tunnel/internal/mux"
	"github.com/Truewarlock/go-tunnel/internal/proto"
	"github.com/Truewarlock/go-tunnel/internal/testcert"
)

func TestBackoffLimit(t *testing.T) {
	for attempt, want := range map[int]time.Duration{
		0: 500 * time.Millisecond, 1: time.Second, 5: 16 * time.Second, 6: 30 * time.Second, 1 << 40: 30 * time.Second,
	} {
		if got := backoffLimit(500*time.Millisecond, 30*time.Second, attempt); got != want {
			t.Errorf("attempt %d: got %v, want %v", attempt, got, want)
		}
	}
}

// fakeServer accepts control connections and hands them to the test.
type fakeServer struct {
	t  *testing.T
	ln net.Listener
}

// run starts a client with short backoff against a fake server.
func run(t *testing.T, cfg Config) (*fakeServer, context.CancelFunc, <-chan error) {
	t.Helper()
	certs := testcert.New(t)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{certs.Pair(t)}})
	if err != nil {
		t.Fatal(err)
	}
	cfg.Server, cfg.RootCAs, cfg.Token = ln.Addr().String(), certs.Pool(), "token"
	if cfg.BackoffBase == 0 {
		cfg.BackoffBase = time.Millisecond
	}
	cfg.BackoffMax = 10 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	stopped := make(chan struct{})
	go func() { defer close(stopped); done <- Run(ctx, cfg) }()
	t.Cleanup(func() { cancel(); ln.Close(); <-stopped })
	return &fakeServer{t, ln}, cancel, done
}

func (f *fakeServer) accept() (net.Conn, proto.Hello) {
	f.t.Helper()
	conn, err := f.ln.Accept()
	if err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(func() { conn.Close() })
	conn.SetDeadline(time.Now().Add(15 * time.Second))
	hello, err := proto.ReadHello(conn)
	if err != nil {
		f.t.Fatal(err)
	}
	return conn, hello
}

func (f *fakeServer) welcome(conn net.Conn) *mux.Session {
	f.t.Helper()
	if err := proto.WriteMessage(conn, proto.TypeWelcome, proto.Welcome{URL: "https://x", Subdomain: "assigned"}); err != nil {
		f.t.Fatal(err)
	}
	conn.SetDeadline(time.Time{})
	s := mux.NewServer(conn, mux.Config{})
	f.t.Cleanup(func() { s.Close() })
	return s
}

func wait(t *testing.T, done <-chan error) error {
	t.Helper()
	select {
	case err := <-done:
		return err
	case <-time.After(15 * time.Second):
		t.Fatal("Run did not return")
		return nil
	}
}

func TestReconnect(t *testing.T) {
	t.Parallel()
	f, cancel, done := run(t, Config{})
	conn, hello := f.accept()
	if hello != (proto.Hello{Token: "token"}) {
		t.Errorf("first HELLO: %+v", hello)
	}
	f.welcome(conn).Close()
	for range 3 { // also after a handshake that fails
		conn, hello = f.accept()
		if hello.Subdomain != "assigned" {
			t.Errorf("reconnected asking for %q", hello.Subdomain)
		}
		conn.Close()
	}
	conn, _ = f.accept()
	f.welcome(conn)
	cancel()
	if err := wait(t, done); err != nil {
		t.Errorf("Run: %v", err)
	}
}

func TestErrorCodes(t *testing.T) {
	t.Parallel()
	for code, permanent := range map[string]bool{
		proto.CodeUnauthorized: true, proto.CodeSubdomainInvalid: true,
		proto.CodeSubdomainTaken: false, proto.CodeLimitExceeded: false, proto.CodeBadRequest: false,
	} {
		f, _, done := run(t, Config{})
		conn, _ := f.accept()
		proto.WriteMessage(conn, proto.TypeError, &proto.Error{Code: code})
		if !permanent {
			f.accept() // retried
			continue
		}
		var e *proto.Error
		if err := wait(t, done); !errors.As(err, &e) || e.Code != code {
			t.Errorf("%s: got %v", code, err)
		}
	}
}

func TestSilentServer(t *testing.T) {
	t.Parallel()
	f, _, _ := run(t, Config{HandshakeTimeout: 500 * time.Millisecond})
	f.accept() // no reply
	f.accept() // the client gave up and tried again
}

func TestCancelDuringBackoff(t *testing.T) {
	t.Parallel()
	f, cancel, done := run(t, Config{})
	f.ln.Close()
	time.Sleep(20 * time.Millisecond)
	cancel()
	if err := wait(t, done); err != nil {
		t.Errorf("Run: %v", err)
	}
}

func TestForward(t *testing.T) {
	t.Parallel()
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.Copy(w, r.Body) }))
	defer app.Close()
	f, _, _ := run(t, Config{Port: app.Listener.Addr().(*net.TCPAddr).Port})
	conn, _ := f.accept()
	st, err := f.welcome(conn).Open(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprint(st, "POST / HTTP/1.1\r\nHost: x\r\nConnection: close\r\nContent-Length: 2\r\n\r\nhi")
	st.CloseWrite()
	st.SetDeadline(time.Now().Add(15 * time.Second))
	got, err := io.ReadAll(st)
	if err != nil || string(got[max(0, len(got)-2):]) != "hi" {
		t.Errorf("got %q, %v", got, err)
	}
}

func TestUnreachableAppResetsStream(t *testing.T) {
	t.Parallel()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	f, _, _ := run(t, Config{Port: port})
	conn, _ := f.accept()
	st, err := f.welcome(conn).Open(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	st.SetDeadline(time.Now().Add(15 * time.Second))
	if _, err := st.Read(make([]byte, 1)); err != mux.ErrStreamReset {
		t.Errorf("got %v, want ErrStreamReset", err)
	}
}
