package server

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Truewarlock/go-tunnel/internal/mux"
	"github.com/Truewarlock/go-tunnel/internal/proto"
	"github.com/Truewarlock/go-tunnel/internal/testcert"
)

const domain = "tunnel.test"

type logBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *logBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *logBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

type testServer struct {
	t               *testing.T
	s               *Server
	certs           testcert.Certs
	alice, bob      string
	public, control string
	logs            *logBuffer
	stop            context.CancelFunc
	done            chan error
}

func startServer(t *testing.T, cfg Config) *testServer {
	t.Helper()
	ts := &testServer{t: t, certs: testcert.New(t), logs: new(logBuffer), done: make(chan error, 1)}
	for name, secret := range map[string]*string{"alice": &ts.alice, "bob": &ts.bob} {
		s, entry, err := NewToken(name)
		if err != nil {
			t.Fatal(err)
		}
		*secret = s
		cfg.Tokens = append(cfg.Tokens, entry)
	}
	cfg.Domain = domain
	cfg.Certificate = ts.certs.Pair(t)
	cfg.Logger = slog.New(slog.NewTextHandler(ts.logs, nil))
	s, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	listen := func() net.Listener {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		return ln
	}
	ts.s = s
	public, control := listen(), listen()
	ts.public, ts.control = public.Addr().String(), control.Addr().String()
	var ctx context.Context
	ctx, ts.stop = context.WithCancel(context.Background())
	stopped := make(chan struct{})
	go func() { defer close(stopped); ts.done <- s.Serve(ctx, public, control) }()
	t.Cleanup(func() {
		ts.stop()
		<-stopped
		// No test may ever leak a token into the logs.
		for _, secret := range []string{ts.alice, ts.bob} {
			if strings.Contains(ts.logs.String(), secret) {
				t.Error("a token appears in the logs")
			}
		}
		if t.Failed() {
			t.Logf("server log:\n%s", ts.logs)
		}
	})
	return ts
}

func (ts *testServer) dial() *tls.Conn {
	ts.t.Helper()
	conn, err := tls.Dial("tcp", ts.control, &tls.Config{RootCAs: ts.certs.Pool()})
	if err != nil {
		ts.t.Fatal(err)
	}
	ts.t.Cleanup(func() { conn.Close() })
	conn.SetDeadline(time.Now().Add(15 * time.Second))
	return conn
}

func (ts *testServer) hello(token, subdomain string) (*tls.Conn, proto.Welcome, error) {
	ts.t.Helper()
	conn := ts.dial()
	if err := proto.WriteMessage(conn, proto.TypeHello, proto.Hello{Token: token, Subdomain: subdomain}); err != nil {
		ts.t.Fatal(err)
	}
	w, err := proto.ReadReply(conn)
	return conn, w, err
}

func (ts *testServer) mustConnect(token, subdomain string) *tls.Conn {
	ts.t.Helper()
	conn, _, err := ts.hello(token, subdomain)
	if err != nil {
		ts.t.Fatalf("connect as %q: %v", subdomain, err)
	}
	return conn
}

func (ts *testServer) status(subdomain string) int {
	ts.t.Helper()
	req, _ := http.NewRequest("GET", "http://"+ts.public, nil)
	req.Host = subdomain + "." + domain
	req.Close = true
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		ts.t.Fatal(err)
	}
	resp.Body.Close()
	return resp.StatusCode
}

func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for deadline := time.Now().Add(15 * time.Second); !cond(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
	}
}

// isTimeout reports whether err comes from a deadline set by the test.
func isTimeout(err error) bool { return errors.Is(err, os.ErrDeadlineExceeded) }

func wantCode(t *testing.T, name string, err error, code string) {
	t.Helper()
	var e *proto.Error
	if !errors.As(err, &e) || e.Code != code {
		t.Errorf("%s: got %v, want %s", name, err, code)
	}
}

func TestBadToken(t *testing.T) {
	t.Parallel()
	ts := startServer(t, Config{})
	for name, token := range map[string]string{
		"empty": "", "wrong": "not-a-real-token", "truncated": ts.alice[:42], "extended": ts.alice + "x",
	} {
		_, _, err := ts.hello(token, "demo")
		wantCode(t, name, err, proto.CodeUnauthorized)
		if token != "" && strings.Contains(ts.logs.String(), token) {
			t.Errorf("%s: the rejected token appears in the logs", name)
		}
	}
	// The token is checked first, so a bad one learns nothing about subdomains.
	_, _, err := ts.hello("wrong", "www")
	wantCode(t, "bad token and subdomain", err, proto.CodeUnauthorized)
}

func TestSubdomainRules(t *testing.T) {
	t.Parallel()
	ts := startServer(t, Config{MaxSessions: 100})
	for _, name := range []string{"www", "api", "admin", "mail", "WWW", "-a", "a-", "a.b", "a_b", "a b", "é",
		"a\n", strings.Repeat("a", 64)} {
		_, _, err := ts.hello(ts.alice, name)
		wantCode(t, name, err, proto.CodeSubdomainInvalid)
	}
	for name, want := range map[string]string{
		"a": "a", "0": "0", "a--b": "a--b", "MiXeD": "mixed", strings.Repeat("b", 63): strings.Repeat("b", 63),
	} {
		_, w, err := ts.hello(ts.alice, name)
		if err != nil || w.Subdomain != want || w.URL != "https://"+want+"."+domain {
			t.Errorf("%q: got %+v, %v", name, w, err)
		}
	}
	if _, w, err := ts.hello(ts.alice, ""); err != nil || len(w.Subdomain) != 8 || !subdomainRE.MatchString(w.Subdomain) {
		t.Errorf("assigned: got %+v, %v", w, err)
	}
}

func TestBadRequest(t *testing.T) {
	t.Parallel()
	ts := startServer(t, Config{})
	send := func(f proto.Frame) error {
		conn := ts.dial()
		if err := proto.WriteFrame(conn, f); err != nil {
			t.Fatal(err)
		}
		_, err := proto.ReadReply(conn)
		return err
	}
	wantCode(t, "not HELLO", send(proto.Frame{Type: proto.TypePing, Payload: make([]byte, 8)}), proto.CodeBadRequest)
	wantCode(t, "not JSON", send(proto.Frame{Type: proto.TypeHello, Payload: []byte("{" + ts.alice)}), proto.CodeBadRequest)

	conn := ts.dial()
	conn.Write([]byte{1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0x10, 1}) // HELLO of 4097 bytes
	_, err := proto.ReadReply(conn)
	wantCode(t, "oversized HELLO", err, proto.CodeBadRequest)

	for _, host := range []string{"a b", "a\r\nX-Evil: 1", "a/b", strings.Repeat("a", 256)} {
		conn := ts.dial()
		proto.WriteMessage(conn, proto.TypeHello, proto.Hello{Token: ts.alice, Subdomain: "demo", HostHeader: host})
		_, err := proto.ReadReply(conn)
		wantCode(t, "host header", err, proto.CodeBadRequest)
	}
}

func TestSubdomainOwnership(t *testing.T) {
	t.Parallel()
	ts := startServer(t, Config{HoldTime: 2 * time.Second})
	first := ts.mustConnect(ts.alice, "demo")
	_, _, err := ts.hello(ts.bob, "demo")
	wantCode(t, "connected", err, proto.CodeSubdomainTaken)

	// The same token replaces its old session, which the server then closes.
	second := ts.mustConnect(ts.alice, "demo")
	if _, err := io.Copy(io.Discard, first); isTimeout(err) {
		t.Error("the replaced session is still open")
	}
	session := mux.NewClient(second, mux.Config{})
	go func() {
		if st, err := session.Accept(context.Background()); err == nil {
			io.WriteString(st, "HTTP/1.1 204 No Content\r\n\r\n")
		}
	}()
	if status := ts.status("demo"); status != 204 {
		t.Errorf("after replacement: status %d, want 204", status)
	}

	session.Close()
	eventually(t, "the hold", func() bool { return ts.status("demo") == 503 })
	_, _, err = ts.hello(ts.bob, "demo")
	wantCode(t, "held", err, proto.CodeSubdomainTaken)
	eventually(t, "the hold to end", func() bool { return ts.status("demo") == 404 })
	ts.mustConnect(ts.bob, "demo")
}

func TestReclaimDuringHold(t *testing.T) {
	t.Parallel()
	ts := startServer(t, Config{})
	ts.mustConnect(ts.alice, "demo").Close()
	eventually(t, "the hold", func() bool { return ts.status("demo") == 503 })
	ts.mustConnect(ts.alice, "demo")
}

func TestSessionLimit(t *testing.T) {
	t.Parallel()
	ts := startServer(t, Config{})
	var conns []*tls.Conn
	for _, name := range []string{"a", "b", "c", "d", "e"} {
		conns = append(conns, ts.mustConnect(ts.alice, name))
	}
	_, _, err := ts.hello(ts.alice, "f")
	wantCode(t, "sixth session", err, proto.CodeLimitExceeded)
	ts.mustConnect(ts.alice, "a") // replacing one does not add to the count
	ts.mustConnect(ts.bob, "f")   // another token has its own limit
	conns[1].Close()
	eventually(t, "a free slot", func() bool {
		_, _, err := ts.hello(ts.alice, "g")
		return err == nil
	})
}

func TestSetTokens(t *testing.T) {
	t.Parallel()
	ts := startServer(t, Config{})
	ts.mustConnect(ts.alice, "held").Close()
	eventually(t, "the hold", func() bool { return ts.status("held") == 503 })
	alice, bob := ts.mustConnect(ts.alice, "a"), ts.mustConnect(ts.bob, "b")
	carol, entry, err := NewToken("carol")
	if err != nil {
		t.Fatal(err)
	}
	var tokens []Token
	for _, tok := range *ts.s.tokens.Load() {
		if tok.Name == "bob" {
			tokens = append(tokens, tok)
		}
	}
	ts.s.SetTokens(append(tokens, entry))

	if _, err := io.Copy(io.Discard, alice); isTimeout(err) {
		t.Error("the removed token's session is still open")
	}
	_, _, err = ts.hello(ts.alice, "a")
	wantCode(t, "removed token", err, proto.CodeUnauthorized)
	for _, name := range []string{"a", "held"} { // both are free again
		ts.mustConnect(carol, name)
	}
	bob.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	if _, err := bob.Read(make([]byte, 1)); !isTimeout(err) {
		t.Errorf("the kept token's session ended: %v", err)
	}
}

// sessionListener serves HTTP on the streams of a session.
type sessionListener struct{ *mux.Session }

func (l sessionListener) Accept() (net.Conn, error) {
	st, err := l.Session.Accept(context.Background())
	if err != nil {
		return nil, err
	}
	return st, nil
}
func (l sessionListener) Addr() net.Addr { return &net.TCPAddr{} }

// serve runs h as the app behind a new tunnel.
func (ts *testServer) serve(token, subdomain string, h http.HandlerFunc) {
	conn := ts.mustConnect(token, subdomain)
	conn.SetDeadline(time.Time{})
	session := mux.NewClient(conn, mux.Config{})
	ts.t.Cleanup(func() { session.Close() })
	go http.Serve(sessionListener{session}, h)
}

func TestRequestLimits(t *testing.T) {
	t.Parallel()
	ts := startServer(t, Config{MaxVisitorRequests: 2, MaxTunnelRequests: 3,
		TrustedProxies: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}})
	entered, release := make(chan struct{}, 10), make(chan struct{})
	ts.serve(ts.alice, "demo", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/slow" {
			entered <- struct{}{}
			<-release
		}
	})
	get := func(path, visitor string) int {
		req, _ := http.NewRequest("GET", "http://"+ts.public+path, nil)
		req.Host = "demo." + domain
		req.Header.Set("X-Forwarded-For", "8.8.8.8, "+visitor) // the first entry is the visitor's own claim
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Error(err)
			return 0
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	var wg sync.WaitGroup
	slow := func(visitor string) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if got := get("/slow", visitor); got != 200 {
				t.Errorf("admitted request: status %d", got)
			}
		}()
		<-entered
	}
	slow("192.0.2.1")
	slow("192.0.2.1")
	if got := get("/", "192.0.2.1"); got != 429 {
		t.Errorf("third request of one visitor: status %d, want 429", got)
	}
	if got := get("/", "192.0.2.2"); got != 200 {
		t.Errorf("another visitor: status %d, want 200", got)
	}
	slow("192.0.2.2")
	if got := get("/", "192.0.2.3"); got != 503 {
		t.Errorf("full tunnel: status %d, want 503", got)
	}
	close(release)
	wg.Wait()
	eventually(t, "the slots to be free", func() bool { return get("/", "192.0.2.1") == 200 })
}

func TestStalledUpload(t *testing.T) {
	t.Parallel()
	const timeout = 300 * time.Millisecond
	ts := startServer(t, Config{BodyIdleTimeout: timeout, MaxVisitorRequests: 1})
	ts.serve(ts.alice, "demo", func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		if r.URL.Path == "/slow-response" {
			time.Sleep(3 * timeout)
		}
	})
	conn, err := net.Dial("tcp", ts.public)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	r := bufio.NewReader(conn)
	send := func(s string) {
		if _, err := io.WriteString(conn, s); err != nil {
			t.Fatal(err)
		}
	}
	status := func() int {
		resp, err := http.ReadResponse(r, nil)
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, resp.Body)
		return resp.StatusCode
	}
	// A slow but moving upload, a slow response and a reused connection all work.
	head := " HTTP/1.1\r\nHost: demo." + domain + "\r\nContent-Length: 4\r\n\r\n"
	send("POST /slow-response" + head)
	for range 4 {
		time.Sleep(timeout / 2)
		send("x")
	}
	if got := status(); got != 200 {
		t.Errorf("slow upload: status %d, want 200", got)
	}
	time.Sleep(2 * timeout)
	send("POST /" + head + "xxxx")
	if got := status(); got != 200 {
		t.Errorf("reused connection: status %d, want 200", got)
	}
	// A stalled one ends and gives its slot back.
	send("POST /" + head + "x")
	if got := status(); got != 502 {
		t.Errorf("stalled upload: status %d, want 502", got)
	}
	eventually(t, "the slot to be free", func() bool { return ts.status("demo") == 200 })
}

func TestVisitorAddr(t *testing.T) {
	trusted := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}
	for _, tt := range []struct{ peer, xff, want string }{
		{"192.0.2.1:9", "1.1.1.1", "192.0.2.1"}, // untrusted peer: the header is ignored
		{"10.0.0.1:9", "", "10.0.0.1"},
		{"10.0.0.1:9", "8.8.8.8, 1.1.1.1", "1.1.1.1"},
		{"10.0.0.1:9", "8.8.8.8, 1.1.1.1, 10.0.0.2", "1.1.1.1"},
		{"10.0.0.1:9", "1.1.1.1, junk", "10.0.0.1"},
		{"[2001:db8:1:2:3:4:5:6]:9", "", "2001:db8:1:2::"},
		{"[::ffff:192.0.2.1]:9", "", "192.0.2.1"},
	} {
		r := &http.Request{RemoteAddr: tt.peer, Header: http.Header{"X-Forwarded-For": {tt.xff}}}
		if got := limitKey(visitorAddr(r, trusted)); got.String() != tt.want {
			t.Errorf("%s with %q: got %v, want %s", tt.peer, tt.xff, got, tt.want)
		}
	}
}

func TestHandshakeLimit(t *testing.T) {
	t.Parallel()
	ts := startServer(t, Config{MaxPeerHandshakes: 3, HandshakeTimeout: time.Second})
	var silent []net.Conn
	for range 10 {
		c, err := net.Dial("tcp", ts.control)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		silent = append(silent, c)
	}
	open := 0
	for _, c := range silent {
		c.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
		if _, err := c.Read(make([]byte, 1)); isTimeout(err) {
			open++
		}
	}
	if open != 3 {
		t.Errorf("%d silent connections stayed open, want 3", open)
	}
	// Slots come back, and established sessions do not use any.
	for _, name := range []string{"a", "b", "c", "d"} {
		eventually(t, "a free handshake slot", func() bool {
			c, err := tls.Dial("tcp", ts.control, &tls.Config{RootCAs: ts.certs.Pool()})
			if err != nil {
				return false
			}
			t.Cleanup(func() { c.Close() })
			proto.WriteMessage(c, proto.TypeHello, proto.Hello{Token: ts.alice, Subdomain: name})
			_, err = proto.ReadReply(c)
			return err == nil
		})
	}
}

func TestHoldLimit(t *testing.T) {
	t.Parallel()
	ts := startServer(t, Config{MaxSessions: 2})
	names := []string{"a", "b", "c", "d"}
	for _, name := range names {
		ts.mustConnect(ts.alice, name).Close()
		eventually(t, "the hold of "+name, func() bool { return ts.status(name) == 503 })
	}
	for i, want := range []int{404, 404, 503, 503} { // the oldest holds are gone
		if got := ts.status(names[i]); got != want {
			t.Errorf("%s: status %d, want %d", names[i], got, want)
		}
	}
	ts.mustConnect(ts.bob, "a")
}

func TestSilentClient(t *testing.T) {
	t.Parallel()
	const timeout = 300 * time.Millisecond
	ts := startServer(t, Config{HandshakeTimeout: timeout})
	check := func(name string, conn net.Conn) {
		start := time.Now()
		conn.SetDeadline(start.Add(10 * time.Second))
		if _, err := io.Copy(io.Discard, conn); isTimeout(err) {
			t.Errorf("%s: still connected after %v", name, time.Since(start))
		}
	}
	raw, err := net.Dial("tcp", ts.control)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	check("before TLS", raw)
	check("after TLS", ts.dial())
	partial := ts.dial()
	partial.Write([]byte{1, 1, 0})
	check("partial HELLO", partial)
}

func TestTLSVersion(t *testing.T) {
	t.Parallel()
	ts := startServer(t, Config{})
	conn, err := tls.Dial("tcp", ts.control, &tls.Config{RootCAs: ts.certs.Pool(), MaxVersion: tls.VersionTLS12})
	if err == nil {
		conn.Close()
		t.Error("TLS 1.2 was accepted")
	}
}

func TestForwardedHeaders(t *testing.T) {
	trusted := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("::1/128")}
	spoofed := http.Header{
		"X-Forwarded-For": {"1.1.1.1"}, "X-Forwarded-Host": {"evil.test"}, "X-Forwarded-Proto": {"https"},
	}
	for _, tt := range []struct {
		peer             string
		in               http.Header
		xff, host, proto string
	}{
		{"192.0.2.1:99", spoofed, "192.0.2.1", "demo.test", "http"},
		{"10.1.2.3:99", spoofed, "1.1.1.1, 10.1.2.3", "evil.test", "https"},
		{"[::ffff:10.1.2.3]:99", spoofed, "1.1.1.1, ::ffff:10.1.2.3", "evil.test", "https"},
		{"[::1]:99", spoofed, "1.1.1.1, ::1", "evil.test", "https"},
		{"10.1.2.3:99", http.Header{}, "10.1.2.3", "demo.test", "http"},
	} {
		in, _ := http.NewRequest("GET", "http://demo.test/", nil)
		in.RemoteAddr, in.Header = tt.peer, tt.in
		out := in.Clone(in.Context())
		for h := range spoofed { // as ReverseProxy does before Rewrite
			out.Header.Del(h)
		}
		setForwarded(&httputil.ProxyRequest{In: in, Out: out}, trusted)
		h := out.Header
		if h.Get("X-Forwarded-For") != tt.xff || h.Get("X-Forwarded-Host") != tt.host || h.Get("X-Forwarded-Proto") != tt.proto {
			t.Errorf("%s: got %v", tt.peer, h)
		}
	}
}

func TestReadTokens(t *testing.T) {
	_, a, err := NewToken("alice")
	if err != nil {
		t.Fatal(err)
	}
	got, err := ReadTokens(strings.NewReader("# comment\r\n\r\n" + a.String() + "\r\n"))
	if err != nil || len(got) != 1 || got[0] != a {
		t.Errorf("got %v, %v", got, err)
	}
	for name, in := range map[string]string{
		"empty": "", "one field": "alice", "short hash": "alice abcd", "not hex": "alice " + strings.Repeat("z", 64),
		"duplicate": a.String() + "\n" + a.String(), "three fields": a.String() + " x",
	} {
		if _, err := ReadTokens(strings.NewReader(in)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	for _, name := range []string{"", "a b", "a\nb", "#a"} {
		if _, _, err := NewToken(name); err == nil {
			t.Errorf("NewToken accepted %q", name)
		}
	}
}

func TestDeadClientDetected(t *testing.T) {
	t.Parallel()
	ts := startServer(t, Config{Mux: mux.Config{PingInterval: 50 * time.Millisecond, IdleTimeout: 500 * time.Millisecond}})
	conn := ts.mustConnect(ts.alice, "demo")
	go io.Copy(io.Discard, conn) // receives PINGs but never answers
	eventually(t, "the idle timeout", func() bool { return ts.status("demo") == 503 })
	if !strings.Contains(ts.logs.String(), "no data for 500ms") {
		t.Error("the session ended for another reason")
	}
}

func TestShutdown(t *testing.T) {
	t.Parallel()
	ts := startServer(t, Config{})
	conn := ts.mustConnect(ts.alice, "demo")
	pending := ts.dial() // still in its handshake
	ts.stop()
	select {
	case err := <-ts.done:
		if err != nil {
			t.Errorf("Serve: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("shutdown did not finish")
	}
	for name, c := range map[string]net.Conn{"session": conn, "handshake": pending} {
		if _, err := io.Copy(io.Discard, c); isTimeout(err) {
			t.Errorf("%s is still open", name)
		}
	}
}
