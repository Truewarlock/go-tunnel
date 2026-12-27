// Package client connects to a tunnel server and forwards its streams to a
// port on this machine.
package client

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"log/slog"
	"math/rand/v2"
	"net"
	"strconv"
	"sync"
	"time"

	"github.com/Truewarlock/go-tunnel/internal/mux"
	"github.com/Truewarlock/go-tunnel/internal/proto"
)

// Config configures Run. Zero durations take their defaults.
type Config struct {
	Server     string // host:port
	Token      string
	Subdomain  string // empty for one assigned by the server
	HostHeader string
	Port       int            // local port
	RootCAs    *x509.CertPool // nil for the system roots
	Logger     *slog.Logger
	OnConnect  func(proto.Welcome) // called after every successful handshake

	HandshakeTimeout time.Duration // default 15s, for TCP, TLS and WELCOME
	LocalDialTimeout time.Duration // default 5s
	BackoffBase      time.Duration // default 500ms
	BackoffMax       time.Duration // default 30s
	BackoffReset     time.Duration // default 60s
	Mux              mux.Config
}

type client struct {
	Config
	log *slog.Logger
}

// Run keeps a tunnel open until ctx is cancelled, when it returns nil, or
// until the server rejects the client for good, when it returns a *proto.Error.
func Run(ctx context.Context, cfg Config) error {
	for _, d := range []struct {
		v   *time.Duration
		def time.Duration
	}{
		{&cfg.HandshakeTimeout, 15 * time.Second},
		{&cfg.LocalDialTimeout, 5 * time.Second},
		{&cfg.BackoffBase, 500 * time.Millisecond},
		{&cfg.BackoffMax, 30 * time.Second},
		{&cfg.BackoffReset, 60 * time.Second},
	} {
		if *d.v <= 0 {
			*d.v = d.def
		}
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.New(slog.DiscardHandler)
	}
	c := &client{cfg, cfg.Logger}

	for attempt := 0; ; attempt++ {
		connected, err := c.connect(ctx)
		if ctx.Err() != nil {
			return nil
		}
		var perr *proto.Error
		if errors.As(err, &perr) && (perr.Code == proto.CodeUnauthorized || perr.Code == proto.CodeSubdomainInvalid) {
			return perr
		}
		if connected >= c.BackoffReset {
			attempt = 0
		}
		delay := rand.N(backoffLimit(c.BackoffBase, c.BackoffMax, attempt) + 1)
		c.log.Warn("disconnected", "err", err, "retry_in", delay.Round(time.Millisecond))
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(delay):
		}
	}
}

// backoffLimit returns min(limit, base * 2^attempt).
func backoffLimit(base, limit time.Duration, attempt int) time.Duration {
	for range attempt {
		if base >= limit {
			break
		}
		base *= 2
	}
	return min(base, limit)
}

// connect runs one session and reports how long it was connected.
func (c *client) connect(ctx context.Context) (time.Duration, error) {
	conn, welcome, err := c.handshake(ctx)
	if err != nil {
		return 0, err
	}
	c.Subdomain = welcome.Subdomain // ask for the same one next time
	start := time.Now()
	session := mux.NewClient(conn, c.Mux)
	defer session.Close()
	c.log.Info("connected", "url", welcome.URL)
	if c.OnConnect != nil {
		c.OnConnect(welcome)
	}
	var streams sync.WaitGroup
	defer streams.Wait()
	defer session.Close() // before Wait, to unblock the streams
	for {
		st, err := session.Accept(ctx)
		if err != nil {
			return time.Since(start), err
		}
		streams.Add(1)
		go func() {
			defer streams.Done()
			c.forward(ctx, st)
		}()
	}
}

func (c *client) handshake(ctx context.Context) (net.Conn, proto.Welcome, error) {
	ctx, cancel := context.WithTimeout(ctx, c.HandshakeTimeout)
	defer cancel()
	d := tls.Dialer{Config: &tls.Config{RootCAs: c.RootCAs, MinVersion: tls.VersionTLS13}}
	conn, err := d.DialContext(ctx, "tcp", c.Server)
	if err != nil {
		return nil, proto.Welcome{}, err
	}
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	hello := proto.Hello{Token: c.Token, Subdomain: c.Subdomain, HostHeader: c.HostHeader}
	var welcome proto.Welcome
	if err = proto.WriteMessage(conn, proto.TypeHello, hello); err == nil {
		welcome, err = proto.ReadReply(conn)
	}
	if !stop() && err == nil {
		err = ctx.Err()
	}
	if err != nil {
		conn.Close()
		return nil, proto.Welcome{}, err
	}
	return conn, welcome, nil
}

// forward connects one stream to the local port.
func (c *client) forward(ctx context.Context, st *mux.Stream) {
	defer st.Close()
	local, err := c.dialLocal(ctx)
	if err != nil {
		c.log.Warn("local application is unreachable", "port", c.Port, "err", err)
		st.Reset()
		return
	}
	defer local.Close()
	results := make(chan error, 2)
	go func() { results <- copyHalf(local, st) }()
	go func() { results <- copyHalf(st, local) }()
	for range 2 {
		if err := <-results; err != nil {
			st.Reset()
			local.Close() // unblocks the other direction
		}
	}
}

// dialLocal tries IPv4 loopback first, then IPv6. The server has no say in
// the address.
func (c *client) dialLocal(ctx context.Context) (*net.TCPConn, error) {
	ctx, cancel := context.WithTimeout(ctx, c.LocalDialTimeout)
	defer cancel()
	var errs []error
	for _, host := range []string{"127.0.0.1", "::1"} {
		conn, err := new(net.Dialer).DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(c.Port)))
		if err == nil {
			return conn.(*net.TCPConn), nil
		}
		errs = append(errs, err)
	}
	return nil, errors.Join(errs...)
}

type halfConn interface {
	io.ReadWriter
	CloseWrite() error
}

func copyHalf(dst, src halfConn) error {
	if _, err := io.Copy(dst, src); err != nil {
		return err
	}
	return dst.CloseWrite()
}
