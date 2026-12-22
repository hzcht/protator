package proxy

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestRateLimiterAllowAndReset(t *testing.T) {
	l := NewRateLimiter(2)
	if l == nil {
		t.Fatal("NewRateLimiter(2) returned nil")
	}
	now := time.Unix(1_700_000_000, 0)
	l.now = func() time.Time { return now }

	for i := 0; i < 2; i++ {
		if !l.Allow("1.2.3.4") {
			t.Fatalf("call %d must be allowed", i+1)
		}
	}
	if l.Allow("1.2.3.4") {
		t.Fatal("third call within the window must be limited")
	}
	if !l.Allow("5.6.7.8") {
		t.Fatal("a different IP must have its own bucket")
	}
	now = now.Add(61 * time.Second)
	if !l.Allow("1.2.3.4") {
		t.Fatal("after the window expires the IP must be allowed again")
	}
}

func TestRateLimiterDisabled(t *testing.T) {
	if NewRateLimiter(0) != nil {
		t.Fatal("NewRateLimiter(0) must return nil (disabled)")
	}
	var l *RateLimiter // nil limiter allows everything
	if !l.Allow("1.2.3.4") {
		t.Fatal("nil limiter must allow")
	}
}

func TestRateLimitHTTPMiddleware(t *testing.T) {
	Stats.Reset()
	defer Stats.Reset()
	l := NewRateLimiter(2)
	h := RateLimitHTTP(l, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	// Same RemoteAddr (httptest default 192.0.2.1:1234): third call is 429.
	for i := 0; i < 2; i++ {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("call %d status = %d, want 200", i, rec.Code)
		}
	}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("3rd call status = %d, want 429", rec.Code)
	}
	if got := Stats.FrontRateLimited.Load(); got != 1 {
		t.Fatalf("front_rate_limited_total = %d, want 1", got)
	}
}

func TestRateLimitHTTPNilPassthrough(t *testing.T) {
	h := RateLimitHTTP(nil, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://example.com/", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("nil limiter must pass through, got %d", rec.Code)
	}
}

func TestClientHost(t *testing.T) {
	for in, want := range map[string]string{
		"1.2.3.4:5678": "1.2.3.4",
		"[::1]:8080":   "::1",
		"1.2.3.4":      "1.2.3.4",
		"not-an-addr":  "not-an-addr",
	} {
		if got := clientHost(in); got != want {
			t.Errorf("clientHost(%q) = %q, want %q", in, got, want)
		}
	}
}
