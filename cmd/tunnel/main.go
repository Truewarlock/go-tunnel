// Command tunnel exposes a local HTTP port through a tunnel server.
package main

import (
	"context"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"strconv"
	"syscall"

	"github.com/Truewarlock/go-tunnel/internal/client"
	"github.com/Truewarlock/go-tunnel/internal/proto"
)

const (
	exitOK           = 0
	exitRuntime      = 1
	exitUsage        = 2
	exitUnauthorized = 3
)

const usage = `usage: TUNNEL_TOKEN=... tunnel http --server HOST:PORT [flags] LOCAL_PORT

Flags go before the port.
`

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] != "http" {
		fmt.Fprint(stderr, usage)
		return exitUsage
	}
	usageError := func(format string, a ...any) int {
		fmt.Fprintf(stderr, "tunnel: "+format+"\n", a...)
		return exitUsage
	}

	var cfg client.Config
	fs := flag.NewFlagSet("tunnel http", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprint(stderr, usage, "\n"); fs.PrintDefaults() }
	fs.StringVar(&cfg.Server, "server", "", "control `address` of the tunnel server, host:port")
	fs.StringVar(&cfg.Subdomain, "subdomain", "", "subdomain to request (default: assigned by the server)")
	fs.StringVar(&cfg.HostHeader, "host-header", "", "replace the Host header sent to the local app")
	caFile := fs.String("ca-file", "", "also trust the CA certificates in this PEM `file`")
	fs.DurationVar(&cfg.Mux.PingInterval, "ping-interval", 0, "interval between keepalives (default 15s)")
	fs.DurationVar(&cfg.Mux.IdleTimeout, "idle-timeout", 0, "reconnect after this long without data (default 45s)")
	if err := fs.Parse(args[1:]); errors.Is(err, flag.ErrHelp) {
		return exitOK
	} else if err != nil {
		return exitUsage
	}
	if fs.NArg() != 1 {
		return usageError("want exactly one local port, after all flags")
	}
	port, err := strconv.ParseUint(fs.Arg(0), 10, 16)
	if err != nil || port == 0 {
		return usageError("invalid port %q", fs.Arg(0))
	}
	cfg.Port = int(port)
	if _, _, err := net.SplitHostPort(cfg.Server); err != nil {
		return usageError("--server must be host:port")
	}
	// Not a flag, because other users can see process arguments.
	if cfg.Token = os.Getenv("TUNNEL_TOKEN"); cfg.Token == "" {
		return usageError("TUNNEL_TOKEN is not set")
	}

	fail := func(err error) int {
		fmt.Fprintln(stderr, "tunnel:", err)
		return exitRuntime
	}
	if *caFile != "" {
		pem, err := os.ReadFile(*caFile)
		if err != nil {
			return fail(err)
		}
		if cfg.RootCAs, err = x509.SystemCertPool(); err != nil {
			cfg.RootCAs = x509.NewCertPool()
		}
		if !cfg.RootCAs.AppendCertsFromPEM(pem) {
			return fail(fmt.Errorf("%s: no certificates found", *caFile))
		}
	}
	cfg.Logger = slog.New(slog.NewTextHandler(stderr, nil))
	cfg.OnConnect = func(w proto.Welcome) {
		fmt.Fprintf(stdout, "Forwarding %s -> localhost:%d\n", w.URL, port)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := client.Run(ctx, cfg); err != nil {
		var perr *proto.Error
		if errors.As(err, &perr) && perr.Code == proto.CodeUnauthorized {
			fmt.Fprintln(stderr, "tunnel:", err)
			return exitUnauthorized
		}
		return fail(err)
	}
	return exitOK
}
