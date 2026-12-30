package app

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/hzcht/protator/proxy"
)

func TestExportTokenAuth(t *testing.T) {
	p := &proxy.Proxy{Schema: "http", Host: "1.1.1.1", Port: 8080}
	svc := &exportService{listSize: 10, token: "s3cret"}
	svc.snap.Store(&exportSnapshot{list: []*proxy.Proxy{p}})

	do := func(method, target, bearer string) int {
		req := httptest.NewRequest(method, target, nil)
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		rec := httptest.NewRecorder()
		svc.ServeHTTP(rec, req)
		return rec.Code
	}
	if got := do(http.MethodGet, "http://example.test/", ""); got != http.StatusUnauthorized {
		t.Fatalf("no token status %d, want 401", got)
	}
	if got := do(http.MethodGet, "http://example.test/", "wrong"); got != http.StatusUnauthorized {
		t.Fatalf("wrong token status %d, want 401", got)
	}
	if got := do(http.MethodGet, "http://example.test/", "s3cret"); got != http.StatusOK {
		t.Fatalf("bearer token status %d, want 200", got)
	}
	if got := do(http.MethodGet, "http://example.test/?token=s3cret", ""); got != http.StatusOK {
		t.Fatalf("query token status %d, want 200", got)
	}
	if got := do(http.MethodGet, "http://example.test/proxy.pac", ""); got != http.StatusUnauthorized {
		t.Fatalf("PAC without token status %d, want 401", got)
	}
	if got := do(http.MethodGet, "http://example.test/proxy.pac?token=s3cret", ""); got != http.StatusOK {
		t.Fatalf("PAC with query token status %d, want 200", got)
	}

	// Empty token keeps the endpoint open (existing behaviour).
	open := &exportService{listSize: 10}
	open.snap.Store(&exportSnapshot{})
	rec := httptest.NewRecorder()
	open.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://example.test/", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("open export status %d, want 200", rec.Code)
	}
}
