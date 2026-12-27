// Command tunneld is the tunnel server and token generator.
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/Truewarlock/go-tunnel/internal/server"
)

const (
	exitOK      = 0
	exitRuntime = 1
	exitUsage   = 2
)

const usage = `usage:
  tunneld token --name NAME
  tunneld serve --domain DOMAIN --cert FILE --key FILE --tokens FILE [flags]
`

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) > 0 {
		switch args[0] {
		case "token":
			return token(args[1:], stdout, stderr)
		case "serve":
			return serve(args[1:], stderr)
		}
	}
	fmt.Fprint(stderr, usage)
	return exitUsage
}

func parse(fs *flag.FlagSet, args []string, stderr io.Writer) (code int, ok bool) {
	fs.SetOutput(stderr)
	if err := fs.Parse(args); errors.Is(err, flag.ErrHelp) {
		return exitOK, false
	} else if err != nil {
		return exitUsage, false
	}
	if fs.NArg() > 0 {
		return usageError(stderr, "unexpected argument %q", fs.Arg(0)), false
	}
	return exitOK, true
}

func usageError(stderr io.Writer, format string, args ...any) int {
	fmt.Fprintf(stderr, "tunneld: "+format+"\n", args...)
	return exitUsage
}

func token(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("tunneld token", flag.ContinueOnError)
	name := fs.String("name", "", "`name` that identifies the token in the tokens file and logs")
	if code, ok := parse(fs, args, stderr); !ok {
		return code
	}
	secret, entry, err := server.NewToken(*name)
	if err != nil {
		return usageError(stderr, "%v", err)
	}
	if _, err := fmt.Fprintf(stdout, "%s\n%s\n", secret, entry); err != nil {
		fmt.Fprintln(stderr, "tunneld:", err)
		return exitRuntime
	}
	return exitOK
}

func serve(args []string, stderr io.Writer) int {
	var cfg server.Config
	fs := flag.NewFlagSet("tunneld serve", flag.ContinueOnError)
	fs.StringVar(&cfg.Domain, "domain", "", "tunnels are served at <subdomain>.`domain`")
	public := fs.String("public", ":8080", "`address` for public HTTP requests")
	control := fs.String("control", ":7443", "`address` for tunnel clients (TLS 1.3)")
	cert := fs.String("cert", "", "certificate chain `file` for the control listener (PEM)")
	key := fs.String("key", "", "private key `file` for the control listener (PEM)")
	tokens := fs.String("tokens", "", "tokens `file`")
	fs.Func("trusted-proxy", "comma-separated `CIDRs` whose X-Forwarded-* headers are kept", func(v string) error {
		for _, c := range strings.Split(v, ",") {
			p, err := netip.ParsePrefix(strings.TrimSpace(c))
			if err != nil {
				return err
			}
			cfg.TrustedProxies = append(cfg.TrustedProxies, p.Masked())
		}
		return nil
	})
	fs.DurationVar(&cfg.HandshakeTimeout, "handshake-timeout", 0, "time limit for a client's handshake (default 10s)")
	fs.DurationVar(&cfg.HoldTime, "hold", 0, "how long a disconnected client's subdomain is held (default 1m)")
	fs.DurationVar(&cfg.ShutdownTimeout, "shutdown-timeout", 0, "how long shutdown waits for active requests (default 30s)")
	fs.DurationVar(&cfg.Mux.PingInterval, "ping-interval", 0, "interval between keepalives (default 15s)")
	fs.DurationVar(&cfg.Mux.IdleTimeout, "idle-timeout", 0, "drop a connection that is silent for this long (default 45s)")
	if code, ok := parse(fs, args, stderr); !ok {
		return code
	}
	for _, f := range [][2]string{{"domain", cfg.Domain}, {"cert", *cert}, {"key", *key}, {"tokens", *tokens}} {
		if f[1] == "" {
			return usageError(stderr, "--%s is required", f[0])
		}
	}

	fail := func(err error) int {
		fmt.Fprintln(stderr, "tunneld:", err)
		return exitRuntime
	}
	var err error
	if cfg.Certificate, err = tls.LoadX509KeyPair(*cert, *key); err != nil {
		return fail(err)
	}
	f, err := os.Open(*tokens)
	if err != nil {
		return fail(err)
	}
	cfg.Tokens, err = server.ReadTokens(f)
	f.Close()
	if err != nil {
		return fail(fmt.Errorf("%s: %w", *tokens, err))
	}
	cfg.Logger = slog.New(slog.NewTextHandler(stderr, nil))
	s, err := server.New(cfg)
	if err != nil {
		return usageError(stderr, "%v", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	context.AfterFunc(ctx, stop) // a second signal kills the process
	publicLn, err := net.Listen("tcp", *public)
	if err != nil {
		return fail(err)
	}
	controlLn, err := net.Listen("tcp", *control)
	if err != nil {
		publicLn.Close()
		return fail(err)
	}
	cfg.Logger.Info("listening", "public", publicLn.Addr().String(), "control", controlLn.Addr().String())
	if err := s.Serve(ctx, publicLn, controlLn); err != nil {
		return fail(err)
	}
	return exitOK
}
