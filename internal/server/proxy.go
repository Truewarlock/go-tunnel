package server

import (
	"context"
	"log"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/Truewarlock/go-tunnel/internal/mux"
)

// tunnel is one connected client and the proxy that reaches it.
type tunnel struct {
	subdomain string
	transport *http.Transport
	proxy     *httputil.ReverseProxy

	ready     chan struct{} // closed once session is set
	session   *mux.Session
	closed    chan struct{}
	closeOnce sync.Once
}

func newTunnel(hostHeader string, trusted []netip.Prefix, logger *slog.Logger, errorLog *log.Logger) *tunnel {
	t := &tunnel{ready: make(chan struct{}), closed: make(chan struct{})}
	t.transport = &http.Transport{
		Proxy:               nil,
		DisableCompression:  true,
		DialContext:         t.dial,
		MaxIdleConnsPerHost: 64,
		IdleConnTimeout:     90 * time.Second,
	}
	t.proxy = &httputil.ReverseProxy{
		Transport:     t.transport,
		FlushInterval: -1,
		ErrorLog:      errorLog,
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.Out.URL.Scheme = "http"
			pr.Out.URL.Host = "tunnel" // only a connection pool key; dial ignores it
			pr.Out.URL.RawQuery = pr.In.URL.RawQuery
			if hostHeader != "" {
				pr.Out.Host = hostHeader
			}
			setForwarded(pr, trusted)
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			if r.Context().Err() == nil {
				logger.Warn("request failed", "subdomain", t.subdomain, "method", r.Method, "err", err)
			}
			http.Error(w, "The local application is unreachable.", http.StatusBadGateway)
		},
	}
	return t
}

// setForwarded sets X-Forwarded-*. ReverseProxy has already removed the
// incoming values, which are restored only for a trusted peer.
func setForwarded(pr *httputil.ProxyRequest, trusted []netip.Prefix) {
	in, out := pr.In.Header, pr.Out.Header
	keep := isTrusted(pr.In.RemoteAddr, trusted)
	if keep {
		out["X-Forwarded-For"] = in["X-Forwarded-For"]
	}
	pr.SetXForwarded() // appends the peer to X-Forwarded-For
	if keep {
		for _, h := range []string{"X-Forwarded-Host", "X-Forwarded-Proto"} {
			if v := in.Get(h); v != "" {
				out.Set(h, v)
			}
		}
	}
}

func isTrusted(remoteAddr string, trusted []netip.Prefix) bool {
	ap, err := netip.ParseAddrPort(remoteAddr)
	if err != nil {
		return false
	}
	addr := ap.Addr().Unmap().WithZone("")
	for _, p := range trusted {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// dial opens a stream. A request may arrive just after WELCOME was sent and
// before the session exists, so it waits for that.
func (t *tunnel) dial(ctx context.Context, _, _ string) (net.Conn, error) {
	select {
	case <-t.ready:
	case <-t.closed:
		return nil, mux.ErrSessionClosed
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	st, err := t.session.Open(ctx)
	if err != nil {
		return nil, err // not a typed nil in the interface
	}
	return st, nil
}

// start attaches the session. It must be called at most once.
func (t *tunnel) start(s *mux.Session) {
	t.session = s
	close(t.ready)
}

func (t *tunnel) close() {
	t.closeOnce.Do(func() { close(t.closed) })
}

// ServeHTTP routes a public request by its Host.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	subdomain, ok := s.subdomainOf(r.Host)
	if !ok {
		http.Error(w, "Unknown host.", http.StatusNotFound)
		return
	}
	t, held := s.registry.lookup(subdomain)
	switch {
	case t != nil:
		// Let the app answer while the request body is still being sent.
		http.NewResponseController(w).EnableFullDuplex()
		t.proxy.ServeHTTP(w, r)
	case held:
		w.Header().Set("Retry-After", "5")
		http.Error(w, "The tunnel is reconnecting.", http.StatusServiceUnavailable)
	default:
		http.Error(w, "Unknown host.", http.StatusNotFound)
	}
}

// subdomainOf returns the single label of host under the server's domain.
func (s *Server) subdomainOf(host string) (string, bool) {
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	label, ok := strings.CutSuffix(host, "."+s.cfg.Domain)
	return label, ok && subdomainRE.MatchString(label)
}
