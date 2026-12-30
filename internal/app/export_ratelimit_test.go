package app

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/hzcht/protator/proxy"
)

func TestExportRateLimitPerIP(t *testing.T) {
	p := &proxy.Proxy{Schema: "http", Host: "1.1.1.1", Port: 8080}
	svc := &exportService{listSize: 10, limiter: newIPRateLimiter(2)}
	svc.snap.Store(&exportSnapshot{list: []*proxy.Proxy{p}})
	before := proxy.Stats.ExportRateLimited.Load()
	for i := 0; i < 2; i++ {
		rec := httptest.NewRecorder()
		svc.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://example.test/", nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("request %d status %d, want 200", i, rec.Code)
		}
	}
	rec := httptest.NewRecorder()
	svc.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://example.test/", nil))
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("third request status %d, want 429", rec.Code)
	}
	if rec.Header().Get("Retry-After") != "60" {
		t.Errorf("Retry-After = %q", rec.Header().Get("Retry-After"))
	}
	if got := proxy.Stats.ExportRateLimited.Load(); got != before+1 {
		t.Errorf("ExportRateLimited delta = %d, want 1", got-before)
	}
}
