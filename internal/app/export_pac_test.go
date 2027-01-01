package app

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestExportPAC(t *testing.T) {
	svc := &exportService{proxyListen: "0.0.0.0:8888"}
	req := httptest.NewRequest(http.MethodGet, "http://192.168.1.5:8899/proxy.pac", nil)
	rec := httptest.NewRecorder()
	svc.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/x-ns-proxy-autoconfig" {
		t.Errorf("Content-Type = %q", ct)
	}
	body := rec.Body.String()
	if !strings.Contains(body, "PROXY 192.168.1.5:8888; DIRECT") {
		t.Fatalf("PAC body = %q", body)
	}

	// Explicit pac_proxy wins and is validated against script injection.
	svc.pacProxy = "10.0.0.2:3128"
	rec = httptest.NewRecorder()
	svc.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://example.test/proxy.pac", nil))
	if !strings.Contains(rec.Body.String(), "PROXY 10.0.0.2:3128; DIRECT") {
		t.Fatalf("explicit PAC = %q", rec.Body.String())
	}
	svc.pacProxy = `bad"; alert(1)//`
	rec = httptest.NewRecorder()
	svc.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://192.168.1.5:8899/proxy.pac", nil))
	if strings.Contains(rec.Body.String(), "alert") || !strings.Contains(rec.Body.String(), "PROXY 192.168.1.5:8888; DIRECT") {
		t.Fatalf("unsafe pac_proxy leaked into PAC: %q", rec.Body.String())
	}

	rec = httptest.NewRecorder()
	svc.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "http://example.test/proxy.pac", nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST status = %d, want 405", rec.Code)
	}

	// With a token protected wildcard listener, the request Host header is not
	// trusted for the PAC address; an explicit pac_proxy must be configured.
	svc.token = "secret"
	req = httptest.NewRequest(http.MethodGet, "http://attacker.example:8899/proxy.pac", nil)
	req.Header.Set("Authorization", "Bearer secret")
	rec = httptest.NewRecorder()
	svc.ServeHTTP(rec, req)
	if strings.Contains(rec.Body.String(), "attacker.example") {
		t.Fatalf("PAC trusted Host with token set: %q", rec.Body.String())
	}
	svc.pacProxy = "10.0.0.2:3128"
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "http://attacker.example:8899/proxy.pac", nil)
	req.Header.Set("Authorization", "Bearer secret")
	svc.ServeHTTP(rec, req)
	if !strings.Contains(rec.Body.String(), "PROXY 10.0.0.2:3128; DIRECT") {
		t.Fatalf("explicit PAC with token = %q", rec.Body.String())
	}
}
