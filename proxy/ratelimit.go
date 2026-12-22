package proxy

import (
	"net"
	"net/http"
	"sync"
	"time"
)

// RateLimiter is a fixed-window per-client-IP limiter for the forward fronts.
// It guards the pool against one client exhausting the rotation; unlike the
// admin limiter it protects a hot path, so the bookkeeping is intentionally
// small: one bucket per seen IP in the current minute, lazily swept.
type RateLimiter struct {
	limit  int64
	window time.Duration
	now    func() time.Time

	mu        sync.Mutex
	buckets   map[string]*rateBucket
	lastSweep time.Time
}

type rateBucket struct {
	count int64
	reset time.Time
}

// rateLimiterMaxBuckets bounds the per-IP map. Past it an over-cap insert
// sweeps expired entries; a client-chosen key space (one IP per connection)
// must not turn the limiter into an unbounded allocation.
const rateLimiterMaxBuckets = 16384

// NewRateLimiter builds a limiter allowing perMinute units per client IP in a
// one-minute window. A non-positive limit disables it and returns nil.
func NewRateLimiter(perMinute int) *RateLimiter {
	if perMinute <= 0 {
		return nil
	}
	return &RateLimiter{
		limit:   int64(perMinute),
		window:  time.Minute,
		now:     time.Now,
		buckets: make(map[string]*rateBucket),
	}
}

// Allow reports whether ip may proceed in the current window.
func (l *RateLimiter) Allow(ip string) bool {
	if l == nil {
		return true
	}
	now := l.now()
	l.mu.Lock()
	defer l.mu.Unlock()
	if now.Sub(l.lastSweep) > l.window {
		l.lastSweep = now
		if len(l.buckets) > rateLimiterMaxBuckets {
			for k, b := range l.buckets {
				if !now.Before(b.reset) {
					delete(l.buckets, k)
				}
			}
		}
	}
	b := l.buckets[ip]
	if b == nil {
		if len(l.buckets) >= rateLimiterMaxBuckets {
			l.sweepExpiredLocked(now)
		}
		b = &rateBucket{reset: now.Add(l.window)}
		l.buckets[ip] = b
	}
	if !now.Before(b.reset) {
		b.count = 0
		b.reset = now.Add(l.window)
	}
	if b.count >= l.limit {
		return false
	}
	b.count++
	return true
}

func (l *RateLimiter) sweepExpiredLocked(now time.Time) {
	for k, b := range l.buckets {
		if !now.Before(b.reset) {
			delete(l.buckets, k)
		}
	}
}

// clientHost extracts the host portion of a net.Addr / remote address string.
func clientHost(remoteAddr string) string {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		return remoteAddr
	}
	return host
}

// RateLimitHTTP wraps an HTTP handler with the client-IP limiter. Rejected
// requests get 429 and a counted FrontRateLimited increment.
func RateLimitHTTP(l *RateLimiter, next http.Handler) http.Handler {
	if l == nil {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !l.Allow(clientHost(r.RemoteAddr)) {
			Stats.FrontRateLimited.Add(1)
			w.Header().Set("Connection", "close")
			http.Error(w, "Too Many Requests", http.StatusTooManyRequests)
			return
		}
		next.ServeHTTP(w, r)
	})
}
