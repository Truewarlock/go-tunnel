package e2e

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Truewarlock/go-tunnel/internal/testcert"
)

func TestReload(t *testing.T) {
	t.Parallel()
	e := newEnv(t, "--reload-interval", "50ms")
	write := func(name string, content []byte) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(e.dir, name), content, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	port := app(t, hello)
	alice := e.tunnel("alice", port)
	bob := e.startClient(e.bob, e.control, port, "--subdomain", "bob")
	bob.waitFor(forwarding, 1)

	// Unusable files change nothing.
	tokens, err := os.ReadFile(filepath.Join(e.dir, "tokens.txt"))
	if err != nil {
		t.Fatal(err)
	}
	write("tokens.txt", []byte("not a tokens file\n"))
	e.server.waitFor("reload failed.*what=tokens", 1)
	certs := testcert.New(t)
	write("cert.pem", certs.Cert) // does not match the old key
	e.server.waitFor("reload failed.*what=certificate", 1)
	e.wantHello("alice." + domain)
	e.wantHello("bob." + domain)

	// Without bob's line, only bob is disconnected, for good.
	var kept string
	for line := range strings.Lines(string(tokens)) {
		if !strings.HasPrefix(line, "bob ") {
			kept += line
		}
	}
	write("tokens.txt", []byte(kept))
	if code := bob.exitCode(); code != 3 {
		t.Errorf("bob: exit code %d, want 3", code)
	}
	if status, _, _ := e.get("bob." + domain); status != 404 {
		t.Errorf("bob: status %d, want 404", status)
	}
	e.wantHello("alice." + domain)

	// A new certificate serves new connections and leaves open ones alone.
	write("key.pem", certs.Key)
	e.server.waitFor("reloaded.*what=certificate", 1)
	e.wantHello("alice." + domain)
	e.tunnelFails(port)
	write("ca.pem", certs.CA)
	e.tunnel("new-cert", port)
	if strings.Contains(alice.out.String(), "disconnected") {
		t.Error("alice was disconnected by a reload")
	}
}

// tunnelFails checks that a client that trusts only the old CA is refused.
func (e *env) tunnelFails(port int) {
	e.t.Helper()
	c := e.startClient(e.alice, e.control, port, "--subdomain", "old-ca")
	c.waitFor("certificate", 1)
	c.kill()
}
