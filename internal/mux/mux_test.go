package mux

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"math/rand/v2"
	"net"
	"os"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/Truewarlock/go-tunnel/internal/proto"
)

var ctx = context.Background()

func pipePair(t testing.TB) (net.Conn, net.Conn) { return net.Pipe() }

func tcpPair(t testing.TB) (net.Conn, net.Conn) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	a, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	b, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	return a, b
}

type pairFunc func(testing.TB) (net.Conn, net.Conn)

// overBoth runs a test over net.Pipe and loopback TCP, in parallel.
func overBoth(t *testing.T, f func(*testing.T, pairFunc)) {
	t.Parallel()
	t.Run("pipe", func(t *testing.T) { t.Parallel(); f(t, pipePair) })
	t.Run("tcp", func(t *testing.T) { t.Parallel(); f(t, tcpPair) })
}

func sessions(t testing.TB, pair pairFunc, cfg Config) (server, client *Session) {
	a, b := pair(t)
	server, client = NewServer(a, cfg), NewClient(b, cfg)
	t.Cleanup(func() { server.Close(); client.Close() })
	return server, client
}

func openPair(t testing.TB, server, client *Session) (*Stream, *Stream) {
	t.Helper()
	a, err := server.Open(ctx)
	if err != nil {
		t.Fatal(err)
	}
	b, err := client.Accept(ctx)
	if err != nil {
		t.Fatal(err)
	}
	return a, b
}

func within(t testing.TB, d time.Duration, what string, f func()) {
	t.Helper()
	done := make(chan struct{})
	go func() { defer close(done); f() }()
	select {
	case <-done:
	case <-time.After(d):
		buf := make([]byte, 1<<20)
		t.Fatalf("%s did not finish within %v\n%s", what, d, buf[:runtime.Stack(buf, true)])
	}
}

// exchange sends n pseudo-random bytes each way and verifies both digests.
func exchange(a, b *Stream, seed uint64, n int64) error {
	errs := make(chan error, 4)
	sums := [2]chan [32]byte{make(chan [32]byte, 1), make(chan [32]byte, 1)}
	send := func(st *Stream, i int) {
		h := sha256.New()
		var key [32]byte
		key[0], key[1], key[2] = byte(seed), byte(seed>>8), byte(i)
		_, err := io.CopyN(io.MultiWriter(st, h), rand.NewChaCha8(key), n)
		if err == nil {
			err = st.CloseWrite()
		}
		sums[i] <- [32]byte(h.Sum(nil))
		errs <- err
	}
	recv := func(st *Stream, i int) {
		h := sha256.New()
		got, err := io.Copy(h, st)
		if err == nil && (got != n || [32]byte(h.Sum(nil)) != <-sums[i]) {
			err = errors.New("received data differs from sent data")
		}
		errs <- err
	}
	go send(a, 0)
	go recv(b, 0)
	go send(b, 1)
	go recv(a, 1)
	var err error
	for range 4 {
		err = errors.Join(err, <-errs)
	}
	return errors.Join(err, a.Close(), b.Close())
}

func TestConcurrentStreams(t *testing.T) {
	overBoth(t, func(t *testing.T, pair pairFunc) {
		server, client := sessions(t, pair, Config{})
		var wg sync.WaitGroup
		for i := range 100 {
			a, b := openPair(t, server, client)
			wg.Add(1)
			go func() {
				defer wg.Done()
				if err := exchange(a, b, uint64(i), 4<<20); err != nil {
					t.Errorf("stream %d: %v", i, err)
				}
			}()
		}
		wg.Wait()
	})
}

func TestSlowStreamDoesNotBlock(t *testing.T) {
	overBoth(t, func(t *testing.T, pair pairFunc) {
		server, client := sessions(t, pair, Config{})
		slow, _ := openPair(t, server, client)
		blocked := make(chan error, 1)
		go func() {
			_, err := slow.Write(make([]byte, 1<<20)) // more than its credit
			blocked <- err
		}()
		within(t, 60*time.Second, "20 streams beside a slow one", func() {
			var wg sync.WaitGroup
			for i := range 20 {
				a, b := openPair(t, server, client)
				wg.Add(1)
				go func() {
					defer wg.Done()
					if err := exchange(a, b, uint64(i), 1<<20); err != nil {
						t.Errorf("stream %d: %v", i, err)
					}
				}()
			}
			wg.Wait()
		})
		select {
		case err := <-blocked:
			t.Fatalf("write on the slow stream returned early: %v", err)
		default:
		}
		server.Close()
		within(t, 5*time.Second, "blocked write after session close", func() {
			if err := <-blocked; !errors.Is(err, ErrSessionClosed) {
				t.Errorf("got %v, want ErrSessionClosed", err)
			}
		})
	})
}

func TestHalfClose(t *testing.T) {
	overBoth(t, func(t *testing.T, pair pairFunc) {
		server, client := sessions(t, pair, Config{})
		a, b := openPair(t, server, client)
		if _, err := a.Write([]byte("request")); err != nil {
			t.Fatal(err)
		}
		if err := a.CloseWrite(); err != nil {
			t.Fatal(err)
		}
		if got, err := io.ReadAll(b); err != nil || string(got) != "request" {
			t.Fatalf("got %q, %v", got, err)
		}
		if _, err := a.Write([]byte("x")); !errors.Is(err, net.ErrClosed) {
			t.Errorf("write after CloseWrite: got %v", err)
		}
		// More than one window, so credit must still flow.
		want := bytes.Repeat([]byte("response"), 100_000)
		go func() {
			b.Write(want)
			b.Close()
		}()
		if got, err := io.ReadAll(a); err != nil || !bytes.Equal(got, want) {
			t.Fatalf("got %d bytes, %v; want %d", len(got), err, len(want))
		}
	})
}

// rawPeer is a hand-written peer of a session.
type rawPeer struct {
	t    *testing.T
	conn net.Conn
}

func (p rawPeer) send(frames ...proto.Frame) {
	p.t.Helper()
	p.conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	for _, f := range frames {
		if err := proto.WriteFrame(p.conn, f); err != nil {
			p.t.Fatalf("raw peer: write %v: %v", f.Type, err)
		}
	}
}

func (p rawPeer) expect(typ proto.Type, id uint32) proto.Frame {
	p.t.Helper()
	p.conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	f, err := proto.ReadFrame(p.conn)
	if err != nil || f.Type != typ || f.StreamID != id {
		p.t.Fatalf("raw peer: got %v on %d, %v; want %v on %d", f.Type, f.StreamID, err, typ, id)
	}
	return f
}

func frame(typ proto.Type, id uint32) proto.Frame { return proto.Frame{Type: typ, StreamID: id} }

func data(id uint32, n int) proto.Frame {
	return proto.Frame{Type: proto.TypeData, StreamID: id, Payload: make([]byte, n)}
}

func rawClient(t *testing.T, pair pairFunc, cfg Config) (rawPeer, *Session) {
	a, b := pair(t)
	s := NewClient(b, cfg)
	t.Cleanup(func() { s.Close(); a.Close() })
	return rawPeer{t, a}, s
}

func TestWindowViolation(t *testing.T) {
	overBoth(t, func(t *testing.T, pair pairFunc) {
		peer, s := rawClient(t, pair, Config{})
		peer.send(frame(proto.TypeOpen, 1), frame(proto.TypeOpen, 2), frame(proto.TypeOpen, 3))
		var st [3]*Stream
		for i := range st {
			var err error
			if st[i], err = s.Accept(ctx); err != nil {
				t.Fatal(err)
			}
		}
		// Exactly the initial credit is allowed; one more byte is not.
		for range 4 {
			peer.send(data(1, 65536))
		}
		peer.send(data(1, 1))
		peer.expect(proto.TypeReset, 1)
		if _, err := st[0].Read(make([]byte, 1)); err != ErrStreamReset {
			t.Errorf("read: got %v, want ErrStreamReset", err)
		}
		if _, err := st[0].Write([]byte("x")); err != ErrStreamReset {
			t.Errorf("write: got %v, want ErrStreamReset", err)
		}
		peer.send(data(1, 10)) // late data for the closed stream is ignored

		// Credit may reach 2^31-1 but not pass it.
		peer.send(proto.Window(2, maxWindow-initialWindow))
		peer.send(proto.Window(2, 1))
		peer.expect(proto.TypeReset, 2)

		// The third stream and the session are unaffected.
		peer.send(proto.Frame{Type: proto.TypeData, StreamID: 3, Payload: []byte("ok")})
		buf := make([]byte, 2)
		if _, err := io.ReadFull(st[2], buf); err != nil || string(buf) != "ok" {
			t.Fatalf("got %q, %v", buf, err)
		}
		if err := s.Err(); err != nil {
			t.Errorf("session ended: %v", err)
		}
	})
}

func TestCreditReturn(t *testing.T) {
	overBoth(t, func(t *testing.T, pair pairFunc) {
		peer, s := rawClient(t, pair, Config{})
		peer.send(frame(proto.TypeOpen, 1), data(1, 65536), data(1, 65536), data(1, 65536))
		st, err := s.Accept(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.ReadFull(st, make([]byte, windowThreshold-1)); err != nil {
			t.Fatal(err)
		}
		// Nothing is due yet: the reply to a PING arrives first.
		peer.send(proto.Frame{Type: proto.TypePing, Payload: []byte("abcdefgh")})
		if f := peer.expect(proto.TypePong, 0); string(f.Payload) != "abcdefgh" {
			t.Errorf("PONG payload %q", f.Payload)
		}
		if _, err := st.Read(make([]byte, 1)); err != nil {
			t.Fatal(err)
		}
		if f := peer.expect(proto.TypeWindow, 1); f.Credit() != windowThreshold {
			t.Errorf("credit %d, want %d", f.Credit(), windowThreshold)
		}
	})
}

func TestDeadlines(t *testing.T) {
	overBoth(t, func(t *testing.T, pair pairFunc) {
		server, client := sessions(t, pair, Config{})
		a, b := openPair(t, server, client)
		buf := make([]byte, 5)

		// A deadline set while a read is blocked unblocks it.
		time.AfterFunc(20*time.Millisecond, func() { a.SetReadDeadline(time.Now().Add(20 * time.Millisecond)) })
		within(t, 10*time.Second, "read with deadline", func() {
			_, err := a.Read(buf)
			var ne net.Error
			if !errors.Is(err, os.ErrDeadlineExceeded) || !errors.As(err, &ne) || !ne.Timeout() {
				t.Errorf("read: got %v", err)
			}
		})
		b.Write([]byte("hello"))
		if _, err := a.Read(buf); !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Errorf("read after expiry: got %v", err)
		}
		a.SetReadDeadline(time.Time{})
		if _, err := io.ReadFull(a, buf); err != nil || string(buf) != "hello" {
			t.Errorf("read after clearing: got %q, %v", buf, err)
		}

		// Write until the credit is gone and the deadline expires.
		a.SetWriteDeadline(time.Now().Add(50 * time.Millisecond))
		total := 0
		within(t, 10*time.Second, "write with deadline", func() {
			n, err := a.Write(make([]byte, 1<<20))
			total = n
			if !errors.Is(err, os.ErrDeadlineExceeded) || n > initialWindow {
				t.Errorf("write: got %d, %v", n, err)
			}
		})
		if _, err := a.Write([]byte("x")); !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Errorf("write after expiry: got %v", err)
		}
		a.SetWriteDeadline(time.Time{})
		go func() {
			a.Write([]byte("tail"))
			a.CloseWrite()
		}()
		got, err := io.ReadAll(b)
		if err != nil || len(got) != total+4 || !bytes.HasSuffix(got, []byte("tail")) {
			t.Errorf("after clearing: got %d bytes, %v; want %d", len(got), err, total+4)
		}
	})
}

// TestNoGoroutineLeak is not parallel, so nothing else changes the count.
func TestNoGoroutineLeak(t *testing.T) {
	for name, pair := range map[string]pairFunc{"pipe": pipePair, "tcp": tcpPair} {
		t.Run(name, func(t *testing.T) {
			base := runtime.NumGoroutine()
			server, client := sessions(t, pair, Config{})
			for i := range 1000 {
				a, b := openPair(t, server, client)
				a.SetDeadline(time.Now().Add(time.Hour))
				go io.Copy(b, b)
				a.Write([]byte("ping"))
				if _, err := io.ReadFull(a, make([]byte, 4)); err != nil {
					t.Fatal(err)
				}
				switch i % 4 { // the rest stay open until the session closes
				case 0:
					a.Close()
				case 1:
					b.Reset()
				}
			}
			server.Close()
			client.Close()
			deadline := time.Now().Add(5 * time.Second)
			for runtime.NumGoroutine() > base {
				if time.Now().After(deadline) {
					buf := make([]byte, 1<<20)
					t.Fatalf("%d goroutines, baseline %d\n%s", runtime.NumGoroutine(), base, buf[:runtime.Stack(buf, true)])
				}
				time.Sleep(10 * time.Millisecond)
			}
		})
	}
}

func TestReset(t *testing.T) {
	overBoth(t, func(t *testing.T, pair pairFunc) {
		server, client := sessions(t, pair, Config{})
		a, b := openPair(t, server, client)
		readErr := make(chan error, 1)
		go func() { _, err := a.Read(make([]byte, 1)); readErr <- err }()
		b.Reset()
		if err := <-readErr; err != ErrStreamReset {
			t.Errorf("pending read: got %v", err)
		}
		if _, err := a.Write([]byte("x")); err != ErrStreamReset {
			t.Errorf("later write: got %v", err)
		}
		if _, err := b.Read(make([]byte, 1)); err != ErrStreamReset {
			t.Errorf("read on the resetting side: got %v", err)
		}
		// Resetting at once must not let RESET overtake OPEN.
		for range 100 {
			st, err := server.Open(ctx)
			if err != nil {
				t.Fatal(err)
			}
			st.Reset()
		}
		// Accept may briefly see reset streams, so mark the live one.
		live, err := server.Open(ctx)
		if err != nil {
			t.Fatal(err)
		}
		live.Write([]byte("x"))
		for {
			st, err := client.Accept(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := st.Read(make([]byte, 1)); err == nil {
				break
			}
		}
	})
}

func TestCloseSendsFinOrReset(t *testing.T) {
	overBoth(t, func(t *testing.T, pair pairFunc) {
		peer, s := rawClient(t, pair, Config{})
		accept := func() *Stream {
			st, err := s.Accept(ctx)
			if err != nil {
				t.Fatal(err)
			}
			return st
		}
		// The peer has finished and everything was read: FIN.
		peer.send(frame(proto.TypeOpen, 1), frame(proto.TypeFin, 1))
		st := accept()
		if _, err := st.Read(make([]byte, 1)); err != io.EOF {
			t.Fatalf("got %v, want EOF", err)
		}
		st.Close()
		peer.expect(proto.TypeFin, 1)
		// The peer has not finished: RESET.
		peer.send(frame(proto.TypeOpen, 2))
		accept().Close()
		peer.expect(proto.TypeReset, 2)
		// Unread input: RESET.
		peer.send(frame(proto.TypeOpen, 3), data(3, 2), frame(proto.TypeFin, 3))
		st = accept()
		if _, err := st.Read(make([]byte, 1)); err != nil {
			t.Fatal(err)
		}
		st.Close()
		peer.expect(proto.TypeReset, 3)
	})
}

func TestMaxStreams(t *testing.T) {
	overBoth(t, func(t *testing.T, pair pairFunc) {
		peer, s := rawClient(t, pair, Config{MaxStreams: 2})
		peer.send(frame(proto.TypeOpen, 1), frame(proto.TypeOpen, 2), frame(proto.TypeOpen, 3))
		peer.expect(proto.TypeReset, 3)
		peer.send(frame(proto.TypeReset, 1), frame(proto.TypeOpen, 4), data(4, 1))
		// The PONG shows that the session has processed the frames above.
		peer.send(proto.Frame{Type: proto.TypePing, Payload: make([]byte, 8)})
		peer.expect(proto.TypePong, 0)
		for _, want := range []uint32{2, 4} { // stream 1 was reset before Accept
			if st, err := s.Accept(ctx); err != nil || st.id != want {
				t.Fatalf("got %v, %v; want stream %d", st, err, want)
			}
		}
	})
}

func TestSessionErrors(t *testing.T) {
	open := frame(proto.TypeOpen, 5)
	tests := map[string][]proto.Frame{
		"repeated OPEN":       {open, open},
		"smaller OPEN":        {open, frame(proto.TypeOpen, 4)},
		"DATA never opened":   {data(1, 1)},
		"WINDOW never opened": {open, proto.Window(6, 1)},
		"FIN never opened":    {frame(proto.TypeFin, 1)},
		"RESET never opened":  {frame(proto.TypeReset, 1)},
		"late WELCOME":        {{Type: proto.TypeWelcome, Payload: []byte("{}")}},
		"late HELLO":          {{Type: proto.TypeHello, Payload: []byte("{}")}},
		"late ERROR":          {{Type: proto.TypeError, Payload: []byte("{}")}},
	}
	overBoth(t, func(t *testing.T, pair pairFunc) {
		for name, frames := range tests {
			peer, s := rawClient(t, pair, Config{})
			peer.send(frames...)
			within(t, 5*time.Second, name, func() { <-s.Done() })
			if !errors.Is(s.Err(), ErrProtocol) {
				t.Errorf("%s: got %v", name, s.Err())
			}
		}
		// Bad headers, including an OPEN sent to the server.
		peer, s := rawClient(t, pair, Config{})
		peer.conn.Write([]byte{2, 9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 8})
		within(t, 5*time.Second, "bad version", func() { <-s.Done() })
		if !errors.Is(s.Err(), proto.ErrVersion) {
			t.Errorf("bad version: got %v", s.Err())
		}
		a, b := pair(t)
		defer b.Close()
		srv := NewServer(a, Config{})
		rawPeer{t, b}.send(open)
		within(t, 5*time.Second, "OPEN to server", func() { <-srv.Done() })
		if !errors.Is(srv.Err(), ErrProtocol) {
			t.Errorf("OPEN to server: got %v", srv.Err())
		}
	})
}

// A peer that sends PINGs but never reads must not grow the reply queue forever.
func TestReplyQueueLimit(t *testing.T) {
	t.Parallel()
	peer, s := rawClient(t, pipePair, Config{})
	ping, _ := proto.AppendFrame(nil, proto.Frame{Type: proto.TypePing, Payload: make([]byte, 8)})
	peer.conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	for range maxReplies * 3 {
		if _, err := peer.conn.Write(ping); err != nil {
			break
		}
	}
	within(t, 5*time.Second, "session close", func() { <-s.Done() })
	if !errors.Is(s.Err(), ErrProtocol) {
		t.Errorf("got %v", s.Err())
	}
}

func TestIdleTimeout(t *testing.T) {
	overBoth(t, func(t *testing.T, pair pairFunc) {
		// PINGs keep a quiet session alive well past its idle timeout.
		cfg := Config{PingInterval: 50 * time.Millisecond, IdleTimeout: time.Second}
		server, client := sessions(t, pair, cfg)
		// A peer that reads but never answers is detected.
		peer, s := rawClient(t, pair, cfg)
		go io.Copy(io.Discard, peer.conn)
		within(t, 10*time.Second, "idle timeout", func() { <-s.Done() })
		if !errors.Is(s.Err(), os.ErrDeadlineExceeded) {
			t.Errorf("got %v", s.Err())
		}
		time.Sleep(time.Second)
		if err := errors.Join(server.Err(), client.Err()); err != nil {
			t.Errorf("healthy session ended: %v", err)
		}
	})
}

func TestWriteTimeout(t *testing.T) {
	t.Parallel()
	_, s := rawClient(t, pipePair, Config{PingInterval: 10 * time.Millisecond, WriteTimeout: 50 * time.Millisecond})
	within(t, 10*time.Second, "write timeout", func() { <-s.Done() })
	if !errors.Is(s.Err(), os.ErrDeadlineExceeded) {
		t.Errorf("got %v", s.Err())
	}
}

func TestSessionCloseUnblocks(t *testing.T) {
	overBoth(t, func(t *testing.T, pair pairFunc) {
		server, client := sessions(t, pair, Config{})
		a, _ := openPair(t, server, client)
		errs := make(chan error, 2)
		go func() { _, err := a.Read(make([]byte, 1)); errs <- err }()
		go func() { _, err := client.Accept(ctx); errs <- err }()
		server.Close()
		within(t, 5*time.Second, "blocked calls", func() {
			for range 2 {
				if <-errs == nil {
					t.Error("blocked call returned nil")
				}
			}
		})
		if _, err := server.Open(ctx); !errors.Is(err, ErrSessionClosed) {
			t.Errorf("Open: got %v", err)
		}
		short, cancel := context.WithTimeout(ctx, 10*time.Millisecond)
		defer cancel()
		_, idle := sessions(t, pair, Config{})
		if _, err := idle.Accept(short); !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("Accept with context: got %v", err)
		}
	})
}
