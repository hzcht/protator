package app

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/hzcht/protator/proxy"
)

func TestIPRateLimiter(t *testing.T) {
	l := newIPRateLimiter(2)
	now := time.Now()
	l.now = func() time.Time { return now }

	tests := []struct {
		name string
		ip   string
		want bool
	}{
		{name: "first", ip: "192.0.2.1", want: true},
		{name: "second", ip: "192.0.2.1", want: true},
		{name: "budget exhausted", ip: "192.0.2.1", want: false},
		{name: "other ip", ip: "192.0.2.2", want: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := l.allow(tc.ip); got != tc.want {
				t.Fatalf("allow(%s) = %v, want %v", tc.ip, got, tc.want)
			}
		})
	}
	if got := clientIP("192.0.2.7:54321"); got != "192.0.2.7" {
		t.Fatalf("clientIP = %q, want host only", got)
	}
	if got := clientIP("192.0.2.7"); got != "192.0.2.7" {
		t.Fatalf("clientIP without port = %q", got)
	}
	now = now.Add(2 * time.Minute)
	if !l.allow("192.0.2.1") {
		t.Fatal("budget was not replenished after the window elapsed")
	}
}

func TestLimitMutating(t *testing.T) {
	a := &admin{
		cfg:         &proxy.Config{Server: proxy.ServerConfig{AdminRatePerMinute: 2}},
		rateLimiter: newIPRateLimiter(2),
	}
	calls := 0
	var bodyErr error
	h := a.limitMutating(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		_, bodyErr = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusOK)
	}))

	send := func(method, remote, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, "http://admin/api/sites", strings.NewReader(body))
		req.RemoteAddr = remote
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	limitedBefore := proxy.Stats.AdminRateLimited.Load()

	if rec := send(http.MethodGet, "192.0.2.10:1234", ""); rec.Code != http.StatusOK {
		t.Fatalf("GET status = %d, want 200 (reads must be free)", rec.Code)
	}
	if rec := send(http.MethodPost, "192.0.2.10:1234", "ok"); rec.Code != http.StatusOK {
		t.Fatalf("first POST status = %d, want 200", rec.Code)
	}
	if rec := send(http.MethodPost, "192.0.2.10:1234", "ok"); rec.Code != http.StatusOK {
		t.Fatalf("second POST status = %d, want 200", rec.Code)
	}
	if rec := send(http.MethodPost, "192.0.2.10:1234", "ok"); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("third POST status = %d, want 429", rec.Code)
	}
	if rec := send(http.MethodPost, "192.0.2.11:1234", "ok"); rec.Code != http.StatusOK {
		t.Fatalf("other IP status = %d, want 200", rec.Code)
	}
	if calls != 4 {
		t.Fatalf("handler called %d times, want 4 (GET + 3 allowed POSTs)", calls)
	}
	if delta := proxy.Stats.AdminRateLimited.Load() - limitedBefore; delta != 1 {
		t.Fatalf("admin_rate_limited delta = %d, want 1", delta)
	}

	// The cap is a property of the route, not of one handler's decoder.
	rec := send(http.MethodPost, "192.0.2.12:1234", strings.Repeat("x", adminMaxBodyBytes+1))
	if rec.Code != http.StatusOK {
		t.Fatalf("oversized body status = %d, want handler status", rec.Code)
	}
	if bodyErr == nil {
		t.Fatal("handler read an oversized body without a MaxBytesError")
	}
	if _, ok := bodyErr.(*http.MaxBytesError); !ok {
		t.Fatalf("body error = %T, want *http.MaxBytesError", bodyErr)
	}
}
