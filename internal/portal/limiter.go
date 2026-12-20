package portal

import (
	"net"
	"net/http"
	"sync"
	"time"
)

// Public connect endpoints (preview, token) need no session, so each client
// address gets a small fixed-window budget. The table is bounded: when it is
// full of live windows, new addresses are refused (429) until a window ends;
// memory never grows with the number of attackers.
const (
	connectRateLimit   = 10
	connectRateWindow  = time.Minute
	connectRateEntries = 4096
)

// Ceremony starts (login, enrollment) are anonymous and each one writes a
// short-lived ceremony row. A per-address budget bounds what one client can
// make the state write. When the table is full, unknown addresses share one
// overflow budget instead of being refused outright, so an attacker spread
// over many addresses can saturate that shared budget but cannot lock every
// user out of signing in for the window.
const (
	ceremonyRateLimit    = 60
	ceremonyRateWindow   = time.Minute
	ceremonyRateEntries  = 16384
	ceremonyRateOverflow = 120
)

type rateWindow struct {
	start time.Time
	count int
}

type rateLimiter struct {
	mu      sync.Mutex
	limit   int
	window  time.Duration
	max     int
	entries map[string]*rateWindow
	now     func() time.Time
	// overflow, when positive, is the budget shared by new keys while the
	// table is full; zero refuses them (connect endpoints).
	overflow int
	spill    rateWindow
}

func newRateLimiter(limit int, window time.Duration, max int) *rateLimiter {
	return &rateLimiter{limit: limit, window: window, max: max, entries: make(map[string]*rateWindow), now: time.Now}
}

// newOverflowRateLimiter is newRateLimiter whose full table admits new keys
// against one shared budget instead of refusing them.
func newOverflowRateLimiter(limit int, window time.Duration, max, overflow int) *rateLimiter {
	l := newRateLimiter(limit, window, max)
	l.overflow = overflow
	return l
}

// allow records one attempt for key and reports whether it is within budget.
func (l *rateLimiter) allow(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	entry := l.entries[key]
	if entry != nil && now.Sub(entry.start) >= l.window {
		delete(l.entries, key)
		entry = nil
	}
	if entry == nil {
		if len(l.entries) >= l.max {
			for k, e := range l.entries {
				if now.Sub(e.start) >= l.window {
					delete(l.entries, k)
				}
			}
			if len(l.entries) >= l.max {
				return l.allowOverflow(now)
			}
		}
		entry = &rateWindow{start: now}
		l.entries[key] = entry
	}
	if entry.count >= l.limit {
		return false
	}
	entry.count++
	return true
}

// allowOverflow charges the shared budget of keys the full table cannot hold.
func (l *rateLimiter) allowOverflow(now time.Time) bool {
	if l.overflow <= 0 {
		return false
	}
	if now.Sub(l.spill.start) >= l.window {
		l.spill = rateWindow{start: now}
	}
	if l.spill.count >= l.overflow {
		return false
	}
	l.spill.count++
	return true
}

// remoteAddress is the default client address: the TCP peer. In Caddy the
// app installs the server's client IP, which honours trusted_proxies.
func remoteAddress(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// rateKey groups IPv6 clients by /64 (one host usually owns the prefix).
func rateKey(address string) string {
	ip := net.ParseIP(address)
	if ip == nil {
		return "invalid"
	}
	if v4 := ip.To4(); v4 != nil {
		return v4.String()
	}
	return ip.Mask(net.CIDRMask(64, 128)).String() + "/64"
}

// SetClientAddress installs how the client address of a request is found
// (Caddy's client IP after trusted_proxies). Call before serving requests.
func (s *Service) SetClientAddress(address func(*http.Request) string) {
	if address != nil {
		s.clientAddress = address
	}
}

func (s *Service) limited(w http.ResponseWriter, r *http.Request, limiter *rateLimiter) bool {
	if limiter.allow(rateKey(s.clientAddress(r))) {
		return false
	}
	w.Header().Set("Retry-After", "60")
	fail(w, http.StatusTooManyRequests, "rate_limited", "Too many attempts; retry in a minute.")
	return true
}
