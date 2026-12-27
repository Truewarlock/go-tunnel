// Package server accepts tunnel clients on a TLS control listener and proxies
// public HTTP requests to them by subdomain.
package server

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Truewarlock/go-tunnel/internal/mux"
	"github.com/Truewarlock/go-tunnel/internal/proto"
)

// Config configures a Server. Zero durations and limits take their defaults.
type Config struct {
	Domain         string
	Certificate    tls.Certificate // see also SetCertificate
	Tokens         []Token         // see also SetTokens
	TrustedProxies []netip.Prefix
	Logger         *slog.Logger

	HandshakeTimeout  time.Duration // default 10s
	HoldTime          time.Duration // default 60s
	ShutdownTimeout   time.Duration // default 30s
	ReadHeaderTimeout time.Duration // default 10s
	BodyIdleTimeout   time.Duration // for request bodies, default 60s

	// Below MaxStreams of the client's mux, which also counts idle streams.
	MaxTunnelRequests  int // simultaneous, per tunnel, default 900
	MaxVisitorRequests int // simultaneous, per visitor address and tunnel, default 128
	MaxHandshakes      int // simultaneous, default 2048
	MaxPeerHandshakes  int // simultaneous, per address, default 32
	MaxSessions        int // per token, default 5; as many more subdomains may be held

	Mux mux.Config
}

// Server is a tunnel server.
type Server struct {
	cfg      Config
	registry *registry
	pending  *limiter // handshakes
	log      *slog.Logger
	cert     atomic.Pointer[tls.Certificate]
	tokens   atomic.Pointer[[]Token]
}

// New validates cfg and returns a server.
func New(cfg Config) (*Server, error) {
	cfg.Domain = strings.ToLower(strings.Trim(cfg.Domain, "."))
	if cfg.Domain == "" || strings.ContainsAny(cfg.Domain, ":/ ") {
		return nil, fmt.Errorf("invalid domain %q", cfg.Domain)
	}
	for _, d := range []struct {
		v   *time.Duration
		def time.Duration
	}{
		{&cfg.HandshakeTimeout, 10 * time.Second},
		{&cfg.HoldTime, 60 * time.Second},
		{&cfg.ShutdownTimeout, 30 * time.Second},
		{&cfg.ReadHeaderTimeout, 10 * time.Second},
		{&cfg.BodyIdleTimeout, 60 * time.Second},
	} {
		if *d.v <= 0 {
			*d.v = d.def
		}
	}
	for _, n := range []struct {
		v   *int
		def int
	}{
		{&cfg.MaxTunnelRequests, 900},
		{&cfg.MaxVisitorRequests, 128},
		{&cfg.MaxHandshakes, 2048},
		{&cfg.MaxPeerHandshakes, 32},
		{&cfg.MaxSessions, 5},
	} {
		if *n.v <= 0 {
			*n.v = n.def
		}
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.New(slog.DiscardHandler)
	}
	s := &Server{
		cfg:     cfg,
		log:     cfg.Logger,
		pending: newLimiter(cfg.MaxHandshakes, cfg.MaxPeerHandshakes),
		registry: &registry{
			hold:        cfg.HoldTime,
			maxSessions: cfg.MaxSessions,
			entries:     make(map[string]*entry),
		},
	}
	s.SetCertificate(cfg.Certificate)
	s.SetTokens(cfg.Tokens)
	return s, nil
}

// SetCertificate replaces the certificate for new control connections.
func (s *Server) SetCertificate(c tls.Certificate) { s.cert.Store(&c) }

// SetTokens replaces the accepted tokens and closes the sessions of tokens
// that are no longer among them.
func (s *Server) SetTokens(tokens []Token) {
	// Store first: a client that claims after revoke checks its token again.
	s.tokens.Store(&tokens)
	valid := make(map[owner]bool)
	for _, t := range tokens {
		valid[t.Hash] = true
	}
	for _, t := range s.registry.revoke(valid) {
		s.log.Info("token removed, closing its session", "subdomain", t.subdomain)
		t.close()
	}
}

// Serve runs until ctx is cancelled and shutdown has completed, or a listener
// fails. It closes both listeners.
func (s *Server) Serve(ctx context.Context, public, control net.Listener) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	hs := &http.Server{
		Handler:           s,
		ReadHeaderTimeout: s.cfg.ReadHeaderTimeout,
		IdleTimeout:       2 * time.Minute,
		ErrorLog:          slog.NewLogLogger(s.log.Handler(), slog.LevelWarn),
	}
	errc := make(chan error, 2)
	var clients sync.WaitGroup
	go func() { errc <- fmt.Errorf("public listener: %w", hs.Serve(public)) }()
	clients.Add(1)
	go func() {
		defer clients.Done()
		if err := s.acceptClients(ctx, control, &clients); err != nil {
			errc <- fmt.Errorf("control listener: %w", err)
		}
	}()

	var err error
	select {
	case <-ctx.Done():
	case err = <-errc:
		cancel()
	}

	// Stop accepting, let requests finish, then close the sessions. That also
	// ends WebSockets, which Shutdown does not track.
	s.log.Info("shutting down")
	control.Close()
	drain, stop := context.WithTimeout(context.Background(), s.cfg.ShutdownTimeout)
	defer stop()
	if hs.Shutdown(drain) != nil {
		s.log.Warn("closing requests that are still active")
	}
	for _, t := range s.registry.close() {
		t.close()
	}
	hs.Close()
	clients.Wait()
	return err
}

func (s *Server) acceptClients(ctx context.Context, ln net.Listener, clients *sync.WaitGroup) error {
	for {
		conn, err := ln.Accept()
		if ctx.Err() != nil {
			if err == nil {
				conn.Close()
			}
			return nil
		}
		if errors.Is(err, net.ErrClosed) {
			return err
		}
		if err != nil { // for example, too many open files
			s.log.Error("accept failed", "err", err)
			select {
			case <-ctx.Done():
			case <-time.After(100 * time.Millisecond):
			}
			continue
		}
		// Drop excess connections without logging, which would cost more than
		// the connection did. Real clients try again.
		peer := limitKey(peerAddr(conn.RemoteAddr().String()))
		if s.pending.acquire(peer) != admitted {
			conn.Close()
			continue
		}
		clients.Add(1)
		go func() {
			defer clients.Done()
			handshakeDone := sync.OnceFunc(func() { s.pending.release(peer) })
			defer handshakeDone()
			s.handleClient(ctx, conn, handshakeDone)
		}()
	}
}

// handleClient runs one control connection from handshake to disconnect.
func (s *Server) handleClient(ctx context.Context, raw net.Conn, handshakeDone func()) {
	defer raw.Close()
	log := s.log.With("remote", raw.RemoteAddr().String())
	stopAbort := context.AfterFunc(ctx, func() { raw.Close() }) // only during the handshake
	defer stopAbort()
	raw.SetDeadline(time.Now().Add(s.cfg.HandshakeTimeout))
	conn := tls.Server(raw, &tls.Config{
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return s.cert.Load(), nil },
		MinVersion:     tls.VersionTLS13,
	})

	hello, err := proto.ReadHello(conn)
	if err != nil {
		log.Warn("handshake failed", "err", err)
		var ne net.Error
		if !errors.As(err, &ne) && !errors.Is(err, io.EOF) {
			reject(conn, &proto.Error{Code: proto.CodeBadRequest, Message: "malformed handshake"})
		}
		return
	}
	token, ok := authenticate(*s.tokens.Load(), hello.Token)
	if !ok {
		log.Warn("client rejected", "code", proto.CodeUnauthorized)
		reject(conn, &proto.Error{Code: proto.CodeUnauthorized, Message: "invalid token"})
		return
	}
	log = log.With("token_name", token.Name)
	if !validHostHeader(hello.HostHeader) {
		log.Warn("client rejected", "code", proto.CodeBadRequest)
		reject(conn, &proto.Error{Code: proto.CodeBadRequest, Message: "invalid host header"})
		return
	}
	t := newTunnel(hello.HostHeader, &s.cfg)
	old, perr := s.registry.claim(token.Hash, strings.ToLower(hello.Subdomain), t)
	if perr != nil {
		log.Warn("client rejected", "code", perr.Code)
		reject(conn, perr)
		return
	}
	defer t.transport.CloseIdleConnections()
	defer s.registry.release(t)
	defer t.close()
	if old != nil { // first of all, because the registry no longer knows it
		log.Info("replacing the previous session", "subdomain", t.subdomain)
		old.close()
	}
	if _, ok := authenticate(*s.tokens.Load(), hello.Token); !ok { // removed since the check above
		log.Warn("client rejected", "code", proto.CodeUnauthorized)
		reject(conn, &proto.Error{Code: proto.CodeUnauthorized, Message: "invalid token"})
		return
	}

	welcome := proto.Welcome{URL: "https://" + t.subdomain + "." + s.cfg.Domain, Subdomain: t.subdomain}
	if err := proto.WriteMessage(conn, proto.TypeWelcome, welcome); err != nil {
		log.Warn("handshake failed", "err", err)
		return
	}
	if !stopAbort() {
		return
	}
	handshakeDone()
	raw.SetDeadline(time.Time{})
	session := mux.NewServer(conn, s.cfg.Mux)
	defer session.Close()
	t.start(session)
	log.Info("client connected", "subdomain", t.subdomain)
	select {
	case <-session.Done():
		log.Info("client disconnected", "subdomain", t.subdomain, "err", session.Err())
	case <-t.closed:
		log.Info("session closed", "subdomain", t.subdomain)
	}
}

// reject sends ERROR, then waits briefly for the client to close first, so
// that unread input does not make the kernel discard the message.
func reject(conn *tls.Conn, e *proto.Error) {
	if proto.WriteMessage(conn, proto.TypeError, e) != nil || conn.CloseWrite() != nil {
		return
	}
	conn.SetReadDeadline(time.Now().Add(time.Second))
	io.CopyN(io.Discard, conn, 2*proto.MaxPayload)
}

func validHostHeader(h string) bool {
	if len(h) > 255 {
		return false
	}
	for _, c := range []byte(h) {
		if c <= ' ' || c >= 0x7f || strings.IndexByte("/\\@?#\"", c) >= 0 {
			return false
		}
	}
	return true
}
