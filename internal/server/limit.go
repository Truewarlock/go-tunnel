package server

import (
	"io"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"
)

// limiter caps how many things happen at once, in total and per address.
type limiter struct {
	maxTotal, maxEach int

	mu    sync.Mutex
	total int
	each  map[netip.Addr]int
}

func newLimiter(maxTotal, maxEach int) *limiter {
	return &limiter{maxTotal: maxTotal, maxEach: maxEach, each: make(map[netip.Addr]int)}
}

type verdict int

const (
	admitted    verdict = iota
	addressFull         // this address has reached its limit
	allFull             // the total limit is reached
)

// acquire takes a slot. If it is admitted, the caller must release it.
func (l *limiter) acquire(addr netip.Addr) verdict {
	l.mu.Lock()
	defer l.mu.Unlock()
	switch {
	case l.each[addr] >= l.maxEach:
		return addressFull
	case l.total >= l.maxTotal:
		return allFull
	}
	l.total++
	l.each[addr]++
	return admitted
}

func (l *limiter) release(addr netip.Addr) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.total--
	if l.each[addr]--; l.each[addr] == 0 {
		delete(l.each, addr)
	}
}

// limitKey normalises an address for a limiter. One IPv6 user usually has a
// whole /64, so that counts as one address.
func limitKey(addr netip.Addr) netip.Addr {
	addr = addr.Unmap().WithZone("")
	if addr.Is6() {
		if p, err := addr.Prefix(64); err == nil {
			return p.Addr()
		}
	}
	return addr
}

func peerAddr(remoteAddr string) netip.Addr {
	ap, err := netip.ParseAddrPort(remoteAddr)
	if err != nil {
		return netip.Addr{}
	}
	return ap.Addr()
}

// visitorAddr returns the address a request really comes from: the peer or,
// behind trusted proxies, the last X-Forwarded-For entry that is not one.
func visitorAddr(r *http.Request, trusted []netip.Prefix) netip.Addr {
	addr := peerAddr(r.RemoteAddr)
	hops := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
	for i := len(hops) - 1; i >= 0 && isTrusted(addr, trusted); i-- {
		hop, err := netip.ParseAddr(strings.TrimSpace(hops[i]))
		if err != nil {
			break
		}
		addr = hop
	}
	return addr
}

// idleBody fails a request body when the visitor sends nothing for the
// timeout. It never leaves a deadline behind, because the connection may stay
// in use: for a slow response or for the next request.
type idleBody struct {
	io.ReadCloser
	conn    *http.ResponseController
	timeout time.Duration

	mu     sync.Mutex
	closed bool
}

func (b *idleBody) setDeadline(t time.Time) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return false
	}
	b.conn.SetReadDeadline(t)
	return true
}

func (b *idleBody) Read(p []byte) (int, error) {
	if !b.setDeadline(time.Now().Add(b.timeout)) {
		return 0, http.ErrBodyReadAfterClose
	}
	defer b.setDeadline(time.Time{})
	return b.ReadCloser.Read(p)
}

// Close may read what is left of the body, so it needs the deadline as well.
func (b *idleBody) Close() error {
	if !b.setDeadline(time.Now().Add(b.timeout)) {
		return nil
	}
	err := b.ReadCloser.Close()
	b.setDeadline(time.Time{})
	b.mu.Lock()
	b.closed = true
	b.mu.Unlock()
	return err
}
