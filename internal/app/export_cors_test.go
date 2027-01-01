package app

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestExportCORSAllowlist(t *testing.T) {
	svc := &exportService{
		listSize: 100,
		corsOrigins: map[string]struct{}{
			"http://localhost:3000": {},
		},
	}
	svc.snap.Store(exportTestSnapshot(t))

	// Allowed origin on GET gets explicit ACAO and no wildcard.
	req := httptest.NewRequest(http.MethodGet, "/?format=json", nil)
	req.Header.Set("Origin", "http://localhost:3000")
	rec := httptest.NewRecorder()
	svc.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("allowed GET = %d", rec.Code)
	}
	if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "http://localhost:3000" {
		t.Fatalf("ACAO = %q", got)
	}
	if v := rec.Header().Get("Vary"); !strings.Contains(v, "Origin") || !strings.Contains(v, "Accept-Encoding") {
		t.Fatalf("Vary = %q", v)
	}

	// Preflight from allowed origin succeeds without auth.
	req = httptest.NewRequest(http.MethodOptions, "/?format=json", nil)
	req.Header.Set("Origin", "http://localhost:3000")
	rec = httptest.NewRecorder()
	svc.ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("allowed preflight = %d", rec.Code)
	}
	if got := rec.Header().Get("Access-Control-Allow-Methods"); !strings.Contains(got, "OPTIONS") {
		t.Fatalf("ACAM = %q", got)
	}

	// Unlisted origin gets no CORS headers and preflight is refused.
	req = httptest.NewRequest(http.MethodGet, "/?format=json", nil)
	req.Header.Set("Origin", "http://evil.example")
	rec = httptest.NewRecorder()
	svc.ServeHTTP(rec, req)
	if rec.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatalf("unlisted origin got ACAO %q", rec.Header().Get("Access-Control-Allow-Origin"))
	}
	req = httptest.NewRequest(http.MethodOptions, "/?format=json", nil)
	req.Header.Set("Origin", "http://evil.example")
	rec = httptest.NewRecorder()
	svc.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("unlisted preflight = %d, want 403", rec.Code)
	}

	// Wildcard is never honored even if written in config; empty allowlist
	// means no CORS headers at all.
	wild := &exportService{listSize: 100, corsOrigins: map[string]struct{}{"*": {}}}
	wild.snap.Store(exportTestSnapshot(t))
	req = httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("Origin", "http://localhost:3000")
	rec = httptest.NewRecorder()
	wild.ServeHTTP(rec, req)
	if rec.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatal("wildcard origin applied")
	}
}
