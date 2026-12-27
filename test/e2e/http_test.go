package e2e

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"os/exec"
	"regexp"
	"strings"
	"testing"
	"time"
)

func TestGet(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	port := app(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-App", "yes")
		w.WriteHeader(http.StatusTeapot)
		fmt.Fprintf(w, "%s %s host=%s proto=%s", r.Method, r.URL.RequestURI(), r.Host, r.Header.Get("X-Forwarded-Proto"))
	})
	e.tunnel("demo", port)
	resp, err := e.http.Do(e.request("GET", "DEMO."+domain+":8080", "/a%2Fb?x=1;y&z", nil))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	want := "GET /a%2Fb?x=1;y&z host=DEMO." + domain + ":8080 proto=http"
	if resp.StatusCode != http.StatusTeapot || resp.Header.Get("X-App") != "yes" || string(body) != want {
		t.Errorf("got %d %q, want 418 %q", resp.StatusCode, body, want)
	}

	e.tunnel("rewritten", port, "--host-header", "localhost:3000")
	if _, _, body := e.get("rewritten." + domain); !strings.Contains(body, "host=localhost:3000 ") {
		t.Errorf("--host-header: got %q", body)
	}
}

func TestAssignedSubdomain(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	c := e.startClient(e.alice, e.control, app(t, hello))
	host := c.waitFor(`Forwarding https://([a-z0-9]{8}\.`+regexp.QuoteMeta(domain)+`) `, 1)[1]
	if status, _, body := e.get(host); status != 200 || body != "hello" {
		t.Errorf("got %d %q", status, body)
	}
}

func TestIPv6OnlyApp(t *testing.T) {
	t.Parallel()
	ln, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Skip("no IPv6 loopback:", err)
	}
	s := &http.Server{Handler: http.HandlerFunc(hello)}
	go s.Serve(ln)
	defer s.Close()
	e := newEnv(t)
	e.tunnel("demo", ln.Addr().(*net.TCPAddr).Port)
	if status, _, body := e.get("demo." + domain); status != 200 || body != "hello" {
		t.Errorf("got %d %q", status, body)
	}
}

func TestLargePostEcho(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	port := app(t, func(w http.ResponseWriter, r *http.Request) {
		http.NewResponseController(w).EnableFullDuplex()
		io.Copy(w, r.Body)
	})
	e.tunnel("demo", port)
	const size = 50 << 20
	sent, received := sha256.New(), sha256.New()
	body := io.TeeReader(io.LimitReader(rand.NewChaCha8([32]byte{1}), size), sent)
	resp, err := e.http.Do(e.request("POST", "demo."+domain, "/", body))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	n, err := io.Copy(received, resp.Body)
	if err != nil || n != size || !bytes.Equal(sent.Sum(nil), received.Sum(nil)) {
		t.Errorf("echo differs: %d of %d bytes, %v", n, size, err)
	}
}

func TestServerSentEvents(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	release, finished := make(chan struct{}), make(chan struct{})
	port := app(t, func(w http.ResponseWriter, r *http.Request) {
		defer close(finished)
		w.Header().Set("Content-Type", "text/event-stream")
		io.WriteString(w, "data: first\n\n")
		w.(http.Flusher).Flush()
		select {
		case <-release:
			io.WriteString(w, "data: second\n\n")
		case <-r.Context().Done():
		}
	})
	e.tunnel("demo", port)
	resp, err := e.http.Do(e.request("GET", "demo."+domain, "/", nil))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	first := make([]byte, len("data: first\n\n"))
	if _, err := io.ReadFull(resp.Body, first); err != nil || string(first) != "data: first\n\n" {
		t.Fatalf("got %q, %v", first, err)
	}
	// The handler cannot finish before release is closed.
	select {
	case <-finished:
		t.Fatal("the handler finished before the first event arrived")
	default:
	}
	close(release)
	if rest, err := io.ReadAll(resp.Body); err != nil || string(rest) != "data: second\n\n" {
		t.Errorf("got %q, %v", rest, err)
	}
}

// echoUpgrade answers an upgrade request, then echoes lines.
func echoUpgrade(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Upgrade") != "websocket" {
		http.Error(w, "upgrade required", http.StatusUpgradeRequired)
		return
	}
	conn, rw, err := http.NewResponseController(w).Hijack()
	if err != nil {
		return
	}
	defer conn.Close()
	io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
	for {
		line, err := rw.ReadString('\n')
		if err != nil {
			return
		}
		io.WriteString(conn, "echo "+line)
	}
}

// upgrade opens an upgraded connection through the tunnel.
func (e *env) upgrade(host string) (net.Conn, *bufio.Reader) {
	e.t.Helper()
	conn, err := net.Dial("tcp", e.public)
	if err != nil {
		e.t.Fatal(err)
	}
	e.t.Cleanup(func() { conn.Close() })
	conn.SetDeadline(time.Now().Add(20 * time.Second))
	fmt.Fprintf(conn, "GET /ws HTTP/1.1\r\nHost: %s\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n", host)
	r := bufio.NewReader(conn)
	resp, err := http.ReadResponse(r, nil)
	if err != nil || resp.StatusCode != http.StatusSwitchingProtocols {
		e.t.Fatalf("upgrade: got %v, %v", resp, err)
	}
	return conn, r
}

func ping(t *testing.T, conn net.Conn, r *bufio.Reader, msg string) {
	t.Helper()
	fmt.Fprintln(conn, msg)
	if got, err := r.ReadString('\n'); err != nil || got != "echo "+msg+"\n" {
		t.Fatalf("got %q, %v", got, err)
	}
}

func TestUpgradeEcho(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.tunnel("demo", app(t, echoUpgrade))
	conn, r := e.upgrade("demo." + domain)
	for i := range 3 {
		ping(t, conn, r, fmt.Sprint("message ", i))
	}
}

func TestStatusTable(t *testing.T) {
	t.Parallel()
	e := newEnv(t, "--hold", "3s")
	check := func(name, host string, want int) http.Header {
		t.Helper()
		status, header, _ := e.get(host)
		if status != want {
			t.Errorf("%s: got %d, want %d", name, status, want)
		}
		return header
	}
	client := e.tunnel("demo", app(t, hello))
	check("connected", "demo."+domain, 200)
	check("connected, trailing dot", "demo."+domain+".", 200)
	check("outside the domain", "demo.example.com", 404)
	check("the domain itself", domain, 404)
	check("suffix without a dot", "demo-"+domain, 404)
	check("two labels", "a.demo."+domain, 404)
	check("IP address", "127.0.0.1", 404)
	check("unknown subdomain", "other."+domain, 404)

	e.tunnel("unreachable", unusedPort(t))
	check("local app unreachable", "unreachable."+domain, 502)
	e.tunnel("aborts", app(t, func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) }))
	check("closed before a response", "aborts."+domain, 502)

	client.kill()
	e.server.waitFor(`client disconnected" .*subdomain=demo`, 1)
	if h := check("held", "demo."+domain, 503); h.Get("Retry-After") != "5" {
		t.Errorf("held: Retry-After is %q", h.Get("Retry-After"))
	}
	eventually(t, "the hold to end", func() bool {
		status, _, _ := e.get("demo." + domain)
		return status == 404
	})
}

func TestTokenCommand(t *testing.T) {
	t.Parallel()
	out, err := exec.Command(binary("tunneld"), "token", "--name", "alice").Output()
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`^([A-Za-z0-9_-]{43})\nalice ([0-9a-f]{64})\n$`).FindStringSubmatch(string(out))
	if m == nil {
		t.Fatalf("got %q", out)
	}
	if sum := sha256.Sum256([]byte(m[1])); hex.EncodeToString(sum[:]) != m[2] {
		t.Error("the hash does not match the token")
	}
}

func TestExitCodes(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	server := []string{"http", "--server", e.control}
	tests := []struct {
		name  string
		token string
		bin   string
		args  []string
		want  int
	}{
		{"no command", "x", "tunnel", nil, 2},
		{"no port", "x", "tunnel", server, 2},
		{"bad port", "x", "tunnel", append(server, "70000"), 2},
		{"flag after port", "x", "tunnel", append(server, "3000", "--subdomain", "a"), 2},
		{"unknown flag", "x", "tunnel", append(server, "--insecure", "3000"), 2},
		{"no server", "x", "tunnel", []string{"http", "3000"}, 2},
		{"no token", "", "tunnel", append(server, "3000"), 2},
		{"missing CA file", "x", "tunnel", append(server, "--ca-file", "missing", "3000"), 1},
		{"tunneld: no command", "", "tunneld", nil, 2},
		{"tunneld: no name", "", "tunneld", []string{"token"}, 2},
		{"tunneld: no domain", "", "tunneld", []string{"serve"}, 2},
		{"tunneld: missing files", "", "tunneld", []string{"serve", "--domain", "a", "--cert", "missing", "--key", "missing", "--tokens", "missing"}, 1},
	}
	for _, tt := range tests {
		p := start(t, []string{"TUNNEL_TOKEN=" + tt.token}, tt.bin, tt.args...)
		if got := p.exitCode(); got != tt.want {
			t.Errorf("%s: exit code %d, want %d", tt.name, got, tt.want)
		}
	}

	client := e.tunnel("demo", 3000)
	if err := interrupt(client.cmd.Process); err != nil {
		t.Fatal(err)
	}
	if got := client.exitCode(); got != 0 {
		t.Errorf("interrupted client: exit code %d, want 0", got)
	}
}
