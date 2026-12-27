// Command tunneld is the tunnel server and token generator.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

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
	public := fs.String("public", "127.0.0.1:8080", "`address` for public HTTP requests; unencrypted, so keep it behind a reverse proxy")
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
	fs.DurationVar(&cfg.BodyIdleTimeout, "body-idle-timeout", 0, "drop an upload that stalls for this long (default 1m)")
	fs.IntVar(&cfg.MaxVisitorRequests, "max-visitor-requests", 0, "simultaneous requests per visitor address and tunnel (default 128)")
	fs.DurationVar(&cfg.Mux.PingInterval, "ping-interval", 0, "interval between keepalives (default 15s)")
	fs.DurationVar(&cfg.Mux.IdleTimeout, "idle-timeout", 0, "drop a connection that is silent for this long (default 45s)")
	reload := fs.Duration("reload-interval", 10*time.Second, "how often to check the certificate and tokens files for changes")
	if code, ok := parse(fs, args, stderr); !ok {
		return code
	}
	if *reload <= 0 {
		return usageError(stderr, "--reload-interval must be positive")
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
	certFiles := &watched{name: "certificate", paths: []string{*cert, *key}}
	certFiles.apply = func(b [][]byte) (err error) {
		cfg.Certificate, err = parseCertificate(b)
		return err
	}
	tokenFile := &watched{name: "tokens", paths: []string{*tokens}}
	tokenFile.apply = func(b [][]byte) (err error) {
		cfg.Tokens, err = parseTokens(b)
		return err
	}
	for _, w := range []*watched{certFiles, tokenFile} {
		if err := w.load(); err != nil {
			return fail(err)
		}
	}
	// net/http writes some messages, which may quote responses, to the default
	// logger. Everything that tunneld has to say goes to its own.
	log.SetOutput(io.Discard)
	cfg.Logger = slog.New(slog.NewTextHandler(stderr, nil))
	s, err := server.New(cfg)
	if err != nil {
		return usageError(stderr, "%v", err)
	}
	// From now on, changes go to the running server.
	certFiles.apply = func(b [][]byte) error {
		c, err := parseCertificate(b)
		if err == nil {
			s.SetCertificate(c)
		}
		return err
	}
	tokenFile.apply = func(b [][]byte) error {
		t, err := parseTokens(b)
		if err == nil {
			s.SetTokens(t)
		}
		return err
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
	go watch(ctx, *reload, cfg.Logger, certFiles, tokenFile)
	if err := s.Serve(ctx, publicLn, controlLn); err != nil {
		return fail(err)
	}
	return exitOK
}
