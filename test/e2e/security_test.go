package e2e

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestRejectedClients(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	run := func(token, subdomain string) (int, string) {
		c := e.startClient(token, e.control, 3000, "--subdomain", subdomain)
		return c.exitCode(), c.out.String()
	}
	if code, out := run("wrong-token", "demo"); code != 3 || !strings.Contains(out, "unauthorized") {
		t.Errorf("bad token: exit code %d, output %q", code, out)
	}
	if code, out := run(e.alice, "www"); code != 1 || !strings.Contains(out, "subdomain_invalid") {
		t.Errorf("reserved subdomain: exit code %d, output %q", code, out)
	}

	// A taken subdomain is retried, because its owner may leave.
	e.tunnel("demo", 3000)
	e.startClient(e.bob, e.control, 3000, "--subdomain", "demo").waitFor("subdomain_taken", 2)
}

func TestUntrustedCertificate(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	c := start(t, []string{"TUNNEL_TOKEN=" + e.alice}, "tunnel", "http", "--server", e.control, "3000")
	c.waitFor("certificate", 1)
	if strings.Contains(c.out.String(), "Forwarding") {
		t.Error("connected without trusting the CA")
	}
}

func TestSpoofedForwardedFor(t *testing.T) {
	t.Parallel()
	port := app(t, func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, strings.Join(r.Header.Values("X-Forwarded-For"), "|"))
	})
	for name, tt := range map[string]struct {
		flags []string
		want  string
	}{
		"untrusted":     {nil, "127.0.0.1"},
		"other trusted": {[]string{"--trusted-proxy", "10.0.0.0/8"}, "127.0.0.1"},
		"trusted":       {[]string{"--trusted-proxy", "10.0.0.0/8,127.0.0.1/32"}, "203.0.113.9, 127.0.0.1"},
	} {
		e := newEnv(t, tt.flags...)
		e.tunnel("demo", port)
		req := e.request("GET", "demo."+domain, "/", nil)
		req.Header.Set("X-Forwarded-For", "203.0.113.9")
		resp, err := e.http.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if string(body) != tt.want {
			t.Errorf("%s: the app saw %q, want %q", name, body, tt.want)
		}
	}
}

// A malformed response makes net/http quote parts of it in its errors.
func TestLogsHoldNoResponseData(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	for name, response := range map[string]string{
		"header":      "HTTP/1.1 200 OK\r\nSet-Cookie session=RESPONSE-SECRET\r\n\r\n",
		"status":      "RESPONSE-SECRET\r\n\r\n",
		"trailer":     "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nX RESPONSE-SECRET\r\n\r\n",
		"unsolicited": "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\nHTTP/1.1 RESPONSE-SECRET",
	} {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		go func() {
			for {
				conn, err := ln.Accept()
				if err != nil {
					return
				}
				if _, err := http.ReadRequest(bufio.NewReader(conn)); err == nil {
					io.WriteString(conn, response)
				}
				conn.Close()
			}
		}()
		e.tunnel(name, ln.Addr().(*net.TCPAddr).Port)
		if resp, err := e.http.Do(e.request("GET", name+"."+domain, "/", nil)); err == nil {
			io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
		}
	}
	e.server.waitFor("request failed.*reason=", 1)
	time.Sleep(200 * time.Millisecond) // let late messages arrive
	if strings.Contains(e.server.out.String(), "RESPONSE-SECRET") {
		t.Error("the server log contains response data")
	}
}

func TestLogsHoldNoSecrets(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	good := e.tunnel("good", app(t, hello))
	bad := e.tunnel("bad", unusedPort(t))
	rejected := e.startClient("rejected-token-value", e.control, 3000)
	rejected.exitCode()
	for host, want := range map[string]int{"good": 200, "bad": 502, "unknown": 404} {
		req := e.request("POST", host+"."+domain, "/", strings.NewReader("body-secret"))
		req.Header.Set("Authorization", "Bearer authorization-secret")
		req.Header.Set("Cookie", "session=cookie-secret")
		resp, err := e.http.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != want {
			t.Errorf("%s: got %d, want %d", host, resp.StatusCode, want)
		}
	}
	e.server.waitFor("request failed", 1) // the failure itself is logged
	logs := e.server.out.String() + good.out.String() + bad.out.String() + rejected.out.String()
	for _, secret := range []string{e.alice, "rejected-token-value", "body-secret", "authorization-secret", "cookie-secret"} {
		if strings.Contains(logs, secret) {
			t.Errorf("the logs contain %q", secret)
		}
	}
}
