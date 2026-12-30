package app

import (
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/hzcht/protator/proxy"
)

// adminMaxBodyBytes bounds JSON bodies on mutating admin routes. The handlers
// already cap their own decoders; the middleware makes the limit a property of
// the route table so a future handler cannot forget it.
const adminMaxBodyBytes = 1 << 16

// adminRateWindow is the fixed window the per-IP budget resets on.
const adminRateWindow = time.Minute

// ipRateLimiter is a fixed-window counter keyed by the TCP peer address.
// X-Forwarded-For is deliberately ignored: a client-supplied header would let
// anyone reset their own budget. Deployments behind a reverse proxy should
// point admin_listen at loopback and let the proxy do its own rate limiting.
type ipRateLimiter struct {
	mu      sync.Mutex
	limit   int
	entries map[string]*adminRateEntry
	now     func() time.Time
}

type adminRateEntry struct {
	start time.Time
	count int
}

func newIPRateLimiter(limit int) *ipRateLimiter {
	if limit < 1 {
		limit = 1
	}
	return &ipRateLimiter{limit: limit, entries: make(map[string]*adminRateEntry), now: time.Now}
}

// allow consumes one token for key. Expired windows are replaced, and the map
// is pruned when it grows past a few thousand stale peers (scanners hitting a
// non-loopback listener must not grow it forever).
func (l *ipRateLimiter) allow(key string) bool {
	now := l.now()
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.entries) > 4096 {
		for k, e := range l.entries {
			if now.Sub(e.start) >= adminRateWindow {
				delete(l.entries, k)
			}
		}
		// Hard cap: if rotating peers still fill the map, evict one entry so
		// memory stays bounded.
		if len(l.entries) >= 4096 {
			if _, exists := l.entries[key]; !exists {
				for k := range l.entries {
					delete(l.entries, k)
					break
				}
			}
		}
	}
	e := l.entries[key]
	if e == nil || now.Sub(e.start) >= adminRateWindow {
		e = &adminRateEntry{start: now}
		l.entries[key] = e
	}
	if e.count >= l.limit {
		return false
	}
	e.count++
	return true
}

// limitMutating wraps only state-changing methods: the admin page polls
// /api/proxies and /api/metrics every couple of seconds and must not share a
// budget with the occasional operator action.
func (a *admin) limitMutating(next http.HandlerFunc) http.HandlerFunc {
	a.rateOnce.Do(func() {
		if a.rateLimiter == nil {
			a.rateLimiter = newIPRateLimiter(a.config().Server.AdminRatePerMinute)
		}
	})
	limiter := a.rateLimiter
	return func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		default:
			next(w, r)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, adminMaxBodyBytes)
		if !limiter.allow(clientIP(r.RemoteAddr)) {
			proxy.Stats.AdminRateLimited.Add(1)
			w.Header().Set("Retry-After", "60")
			writeError(w, http.StatusTooManyRequests, "too many admin requests from this address")
			return
		}
		next(w, r)
	}
}

func clientIP(remoteAddr string) string {
	if host, _, err := net.SplitHostPort(remoteAddr); err == nil {
		return host
	}
	return remoteAddr
}
