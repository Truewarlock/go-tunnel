package e2e

import (
	"io"
	"net"
	"net/http"
	"regexp"
	"sync"
	"testing"
	"time"
)

// relay is a TCP proxy in front of the control listener that can break links.
type relay struct {
	ln     net.Listener
	target string

	mu     sync.Mutex
	frozen bool
	conns  []net.Conn
}

func newRelay(t *testing.T, target string) *relay {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	r := &relay{ln: ln, target: target}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			r.link(conn)
		}
	}()
	t.Cleanup(func() { ln.Close(); r.kill() })
	return r
}

func (r *relay) link(client net.Conn) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.conns = append(r.conns, client)
	if r.frozen {
		return // accepted, but nothing is ever forwarded
	}
	server, err := net.Dial("tcp", r.target)
	if err != nil {
		client.Close()
		return
	}
	r.conns = append(r.conns, server)
	dead := new(bool) // guarded by r.mu; true once this link is frozen
	pipe := func(dst, src net.Conn) {
		buf := make([]byte, 32*1024)
		for {
			n, err := src.Read(buf)
			r.mu.Lock()
			if r.frozen {
				*dead = true
			}
			drop := *dead
			r.mu.Unlock()
			if drop {
				if err != nil {
					return // hide the disconnect from the other side
				}
				continue
			}
			if n > 0 {
				dst.Write(buf[:n])
			}
			if err != nil {
				dst.Close()
				return
			}
		}
	}
	go pipe(server, client)
	go pipe(client, server)
}

// kill closes every current connection.
func (r *relay) kill() {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, c := range r.conns {
		c.Close()
	}
	r.conns = nil
}

// freeze silently discards all traffic until thaw. Frozen links stay dead.
func (r *relay) freeze(on bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.frozen = on
}

func (e *env) wantHello(host string) {
	e.t.Helper()
	if status, _, body := e.get(host); status != 200 || body != "hello" {
		e.t.Errorf("%s: got %d %q", host, status, body)
	}
}

const forwarding = `Forwarding https://(\S+) `

func TestKilledConnection(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	r := newRelay(t, e.control)
	c := e.startClient(e.alice, r.ln.Addr().String(), app(t, hello))
	host := c.waitFor(forwarding, 1)[1]
	e.wantHello(host)
	for i := range 2 {
		r.kill()
		if again := c.waitFor(forwarding, i+2)[1]; again != host {
			t.Errorf("the assigned subdomain changed from %s to %s", host, again)
		}
		e.wantHello(host)
	}
}

func TestServerRestart(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	c := e.startClient(e.alice, e.control, app(t, hello))
	host := c.waitFor(forwarding, 1)[1]
	e.server.kill()
	c.waitFor("disconnected", 1)
	e.http.CloseIdleConnections()
	e.startServer(e.public, e.control)
	if again := c.waitFor(forwarding, 2)[1]; again != host {
		t.Errorf("the assigned subdomain changed from %s to %s", host, again)
	}
	e.wantHello(host)
}

func TestBlackHoledLink(t *testing.T) {
	t.Parallel()
	flags := []string{"--ping-interval", "200ms", "--idle-timeout", "2s"}
	e := newEnv(t, flags...)
	r := newRelay(t, e.control)
	c := e.startClient(e.alice, r.ln.Addr().String(), app(t, hello), append(flags, "--subdomain", "demo")...)
	c.waitFor(forwarding, 1)
	e.wantHello("demo." + domain)
	time.Sleep(2500 * time.Millisecond) // longer than the idle timeout
	if regexp.MustCompile("disconnected").MatchString(c.out.String() + e.server.out.String()) {
		t.Error("an idle but healthy link was dropped")
	}
	r.freeze(true)
	c.waitFor("disconnected.*no data for 2s", 1)
	e.server.waitFor("disconnected.*no data for 2s", 1)
	if status, _, _ := e.get("demo." + domain); status != 503 {
		t.Errorf("while disconnected: got %d, want 503", status)
	}
	r.freeze(false)
	r.kill() // end attempts that started while frozen
	c.waitFor(forwarding, 2)
	e.wantHello("demo." + domain)
}

func TestGracefulShutdown(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	started, release := make(chan struct{}), make(chan struct{})
	e.tunnel("slow", app(t, func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "first ")
		w.(http.Flusher).Flush()
		close(started)
		select {
		case <-release:
			io.WriteString(w, "last")
		case <-r.Context().Done():
		}
	}))
	e.tunnel("ws", app(t, echoUpgrade))
	ws, wsReader := e.upgrade("ws." + domain)
	ping(t, ws, wsReader, "before")

	resp, err := e.http.Do(e.request("GET", "slow."+domain, "/", nil))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	<-started
	if err := interrupt(e.server.cmd.Process); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the public listener to close", func() bool {
		conn, err := net.DialTimeout("tcp", e.public, time.Second)
		if err == nil {
			conn.Close()
		}
		return err != nil
	})
	ping(t, ws, wsReader, "during") // sessions stay up while requests drain
	select {
	case <-e.server.done:
		t.Fatal("the server exited during an active request")
	default:
	}
	close(release)
	if body, err := io.ReadAll(resp.Body); err != nil || string(body) != "first last" {
		t.Errorf("slow response: got %q, %v", body, err)
	}
	if code := e.server.exitCode(); code != 0 {
		t.Errorf("exit code %d, want 0", code)
	}
	if _, err := wsReader.ReadByte(); err == nil {
		t.Error("the WebSocket is still open")
	}
}

func TestShutdownTimeout(t *testing.T) {
	t.Parallel()
	e := newEnv(t, "--shutdown-timeout", "500ms")
	e.tunnel("demo", app(t, func(w http.ResponseWriter, r *http.Request) {
		w.(http.Flusher).Flush()
		<-r.Context().Done() // never finishes by itself
	}))
	resp, err := e.http.Do(e.request("GET", "demo."+domain, "/", nil))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if err := interrupt(e.server.cmd.Process); err != nil {
		t.Fatal(err)
	}
	if code := e.server.exitCode(); code != 0 {
		t.Errorf("exit code %d, want 0", code)
	}
	if _, err := io.ReadAll(resp.Body); err == nil {
		t.Error("a truncated response looked complete")
	}
}
