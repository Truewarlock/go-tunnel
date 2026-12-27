// Package e2e tests the real tunnel and tunneld binaries.
package e2e

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Truewarlock/go-tunnel/internal/testcert"
)

const domain = "tunnel.test"

var binDir string

func TestMain(m *testing.M) { os.Exit(testMain(m)) }

func testMain(m *testing.M) int {
	// Prebuilt binaries allow running a cross-compiled test on another machine.
	if binDir = os.Getenv("E2E_BIN_DIR"); binDir != "" {
		return m.Run()
	}
	dir, err := os.MkdirTemp("", "go-tunnel-e2e")
	if err != nil {
		panic(err)
	}
	defer os.RemoveAll(dir)
	binDir = dir
	args := []string{"build", "-o", dir + string(filepath.Separator)}
	if raceEnabled {
		args = append(args, "-race")
	}
	out, err := exec.Command("go", append(args, "../../cmd/...")...).CombinedOutput()
	if err != nil {
		fmt.Fprintf(os.Stderr, "building binaries: %v\n%s", err, out)
		return 1
	}
	return m.Run()
}

func binary(name string) string {
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	return filepath.Join(binDir, name)
}

// output collects what a process prints.
type output struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (o *output) Write(p []byte) (int, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.buf.Write(p)
}

func (o *output) String() string {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.buf.String()
}

// process is a running binary; stdout and stderr share one output.
type process struct {
	t    testing.TB
	cmd  *exec.Cmd
	out  output
	done chan struct{} // closed once the process has been waited for
}

func start(t testing.TB, env []string, name string, args ...string) *process {
	t.Helper()
	p := &process{t: t, cmd: exec.Command(binary(name), args...), done: make(chan struct{})}
	p.cmd.Env = append(os.Environ(), env...)
	p.cmd.Stdout, p.cmd.Stderr = &p.out, &p.out
	prepareSignals(p.cmd)
	if err := p.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	go func() { p.cmd.Wait(); close(p.done) }()
	t.Cleanup(func() {
		p.kill()
		if strings.Contains(p.out.String(), "DATA RACE") {
			t.Errorf("data race in %s", name)
		}
		if t.Failed() {
			t.Logf("%s output:\n%s", name, p.out.String())
		}
	})
	return p
}

func (p *process) kill() {
	p.cmd.Process.Kill()
	<-p.done
}

// exitCode waits for the process to end by itself.
func (p *process) exitCode() int {
	p.t.Helper()
	select {
	case <-p.done:
		return p.cmd.ProcessState.ExitCode()
	case <-time.After(20 * time.Second):
		p.t.Fatalf("process did not exit; output:\n%s", p.out.String())
		return -1
	}
}

// waitFor returns the submatches of the nth match (from 1) in the output.
func (p *process) waitFor(pattern string, nth int) []string {
	p.t.Helper()
	re := regexp.MustCompile(pattern)
	var match []string
	eventually(p.t, "output matching "+pattern, func() bool {
		all := re.FindAllStringSubmatch(p.out.String(), -1)
		if len(all) < nth {
			return false
		}
		match = all[nth-1]
		return true
	})
	return match
}

func eventually(t testing.TB, what string, cond func() bool) {
	t.Helper()
	for deadline := time.Now().Add(20 * time.Second); !cond(); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
	}
}

// env is a tunnel server with two tokens, alice and bob.
type env struct {
	t               testing.TB
	dir             string
	alice, bob      string
	public, control string
	server          *process
	http            *http.Client
}

func newEnv(t testing.TB, serverFlags ...string) *env {
	t.Helper()
	e := &env{t: t, dir: t.TempDir()}
	certs := testcert.New(t)
	var tokens string
	for name, secret := range map[string]*string{"alice": &e.alice, "bob": &e.bob} {
		out, err := exec.Command(binary("tunneld"), "token", "--name", name).Output()
		if err != nil {
			t.Fatal(err)
		}
		var line string
		*secret, line, _ = strings.Cut(string(out), "\n")
		tokens += line
	}
	for name, content := range map[string][]byte{
		"ca.pem": certs.CA, "cert.pem": certs.Cert, "key.pem": certs.Key, "tokens.txt": []byte(tokens),
	} {
		if err := os.WriteFile(filepath.Join(e.dir, name), content, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	e.startServer("127.0.0.1:0", "127.0.0.1:0", serverFlags...)
	transport := &http.Transport{
		DisableCompression: true,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return new(net.Dialer).DialContext(ctx, "tcp", e.public)
		},
	}
	e.http = &http.Client{Transport: transport, Timeout: 60 * time.Second}
	t.Cleanup(transport.CloseIdleConnections)
	return e
}

func (e *env) startServer(public, control string, flags ...string) {
	e.t.Helper()
	args := append([]string{"serve", "--domain", domain, "--public", public, "--control", control,
		"--cert", filepath.Join(e.dir, "cert.pem"), "--key", filepath.Join(e.dir, "key.pem"),
		"--tokens", filepath.Join(e.dir, "tokens.txt")}, flags...)
	e.server = start(e.t, nil, "tunneld", args...)
	m := e.server.waitFor(`public=(\S+) control=(\S+)`, 1)
	e.public, e.control = m[1], m[2]
}

// startClient runs the client without waiting for it to connect.
func (e *env) startClient(token, server string, port int, flags ...string) *process {
	e.t.Helper()
	args := append([]string{"http", "--server", server, "--ca-file", filepath.Join(e.dir, "ca.pem")}, flags...)
	return start(e.t, []string{"TUNNEL_TOKEN=" + token}, "tunnel", append(args, fmt.Sprint(port))...)
}

// tunnel exposes port at subdomain for alice and waits until it is up.
func (e *env) tunnel(subdomain string, port int, flags ...string) *process {
	e.t.Helper()
	c := e.startClient(e.alice, e.control, port, append([]string{"--subdomain", subdomain}, flags...)...)
	c.waitFor(`Forwarding https://`+subdomain+`\.`, 1)
	return c
}

func (e *env) request(method, host, path string, body io.Reader) *http.Request {
	e.t.Helper()
	req, err := http.NewRequest(method, "http://"+host+path, body)
	if err != nil {
		e.t.Fatal(err)
	}
	return req
}

// get returns the status, headers and body of a GET.
func (e *env) get(host string) (int, http.Header, string) {
	e.t.Helper()
	resp, err := e.http.Do(e.request("GET", host, "/", nil))
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		e.t.Fatal(err)
	}
	return resp.StatusCode, resp.Header, string(body)
}

// app starts a local HTTP application and returns its port.
func app(t testing.TB, h http.HandlerFunc) int {
	t.Helper()
	s := httptest.NewServer(h)
	t.Cleanup(func() { s.CloseClientConnections(); s.Close() })
	return s.Listener.Addr().(*net.TCPAddr).Port
}

func localAddr(port int) string { return net.JoinHostPort("127.0.0.1", strconv.Itoa(port)) }

func hello(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "hello") }

// unusedPort returns a port that nothing listens on.
func unusedPort(t testing.TB) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}
