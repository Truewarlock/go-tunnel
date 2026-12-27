package server

import (
	"crypto/rand"
	"crypto/sha256"
	"math/big"
	"regexp"
	"sync"
	"time"

	"github.com/Truewarlock/go-tunnel/internal/proto"
)

var (
	subdomainRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	reserved    = map[string]bool{"www": true, "api": true, "admin": true, "mail": true}
)

type owner = [sha256.Size]byte

// entry is a claimed subdomain. Its tunnel is nil during the hold.
type entry struct {
	owner     owner
	tunnel    *tunnel
	holdUntil time.Time
}

func (e *entry) expired(now time.Time) bool { return e.tunnel == nil && !now.Before(e.holdUntil) }

// registry maps subdomains to tunnels.
type registry struct {
	hold        time.Duration
	maxSessions int // per token

	mu      sync.Mutex
	closed  bool
	entries map[string]*entry
}

// claim assigns subdomain, or a random one if it is empty, to t. It returns
// the tunnel that t replaces, which the caller must close.
func (r *registry) claim(who owner, subdomain string, t *tunnel) (old *tunnel, err *proto.Error) {
	if subdomain != "" && (!subdomainRE.MatchString(subdomain) || reserved[subdomain]) {
		return nil, &proto.Error{Code: proto.CodeSubdomainInvalid, Message: "subdomain is invalid or reserved"}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return nil, &proto.Error{Code: proto.CodeLimitExceeded, Message: "server is shutting down"}
	}
	now := time.Now()
	active := 0
	for name, e := range r.entries {
		if e.expired(now) {
			delete(r.entries, name)
		} else if e.tunnel != nil && e.owner == who {
			active++
		}
	}
	for subdomain == "" {
		if name := randomSubdomain(); r.entries[name] == nil {
			subdomain = name
		}
	}
	if e := r.entries[subdomain]; e != nil {
		if e.owner != who {
			return nil, &proto.Error{Code: proto.CodeSubdomainTaken, Message: "subdomain is in use"}
		}
		old = e.tunnel
	}
	if old == nil && active >= r.maxSessions {
		return nil, &proto.Error{Code: proto.CodeLimitExceeded, Message: "too many sessions for this token"}
	}
	t.subdomain = subdomain
	r.entries[subdomain] = &entry{owner: who, tunnel: t}
	return old, nil
}

// release starts the hold of a subdomain, unless another tunnel has already replaced t.
func (r *registry) release(t *tunnel) {
	r.mu.Lock()
	defer r.mu.Unlock()
	e := r.entries[t.subdomain]
	if e == nil || e.tunnel != t {
		return
	}
	e.tunnel = nil
	e.holdUntil = time.Now().Add(r.hold)

	// A token may hold as many subdomains as it may have sessions. Otherwise,
	// it could block any number of them by reconnecting under new names.
	held, oldest := 0, ""
	for name, h := range r.entries {
		if h.tunnel == nil && h.owner == e.owner {
			held++
			if oldest == "" || h.holdUntil.Before(r.entries[oldest].holdUntil) {
				oldest = name
			}
		}
	}
	if held > r.maxSessions {
		delete(r.entries, oldest)
	}
}

// lookup returns the tunnel for a subdomain, or whether it is being held.
func (r *registry) lookup(subdomain string) (t *tunnel, held bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	e := r.entries[subdomain]
	if e == nil || e.expired(time.Now()) {
		return nil, false
	}
	return e.tunnel, e.tunnel == nil
}

// revoke returns the active tunnels whose owner is not valid and frees the
// subdomains held for such owners.
func (r *registry) revoke(valid map[owner]bool) []*tunnel {
	r.mu.Lock()
	defer r.mu.Unlock()
	var ts []*tunnel
	for name, e := range r.entries {
		if valid[e.owner] {
			continue
		}
		delete(r.entries, name)
		if e.tunnel != nil {
			ts = append(ts, e.tunnel)
		}
	}
	return ts
}

// close refuses further claims and returns the active tunnels.
func (r *registry) close() []*tunnel {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.closed = true
	var ts []*tunnel
	for _, e := range r.entries {
		if e.tunnel != nil {
			ts = append(ts, e.tunnel)
		}
	}
	return ts
}

func randomSubdomain() string {
	const alphabet = "abcdefghijklmnopqrstuvwxyz0123456789"
	b := make([]byte, 8)
	for i := range b {
		n, err := rand.Int(rand.Reader, big.NewInt(int64(len(alphabet))))
		if err != nil {
			panic(err) // crypto/rand does not fail on supported platforms
		}
		b[i] = alphabet[n.Int64()]
	}
	return string(b)
}
