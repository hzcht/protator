package app

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/hzcht/protator/proxy"
)

func TestResolveAdminBase(t *testing.T) {
	cfg := &proxy.Config{}
	cfg.Server.AdminListen = "127.0.0.1:9090"
	if got := resolveAdminBase("", cfg); got != "http://127.0.0.1:9090" {
		t.Errorf("loopback = %q", got)
	}
	cfg.Server.AdminListen = "0.0.0.0:9091"
	if got := resolveAdminBase("", cfg); got != "http://127.0.0.1:9091" {
		t.Errorf("wildcard = %q", got)
	}
	if got := resolveAdminBase("http://x:1/", cfg); got != "http://x:1" {
		t.Errorf("override = %q", got)
	}
	if got := resolveAdminBase("", &proxy.Config{}); got != "" {
		t.Errorf("empty listen = %q", got)
	}
}

// The CLI actions talk to the admin API: status reads /health and /ready,
// sources decodes /api/sources, reload POSTs /api/config/reload with the
// bearer token.
func TestCLIClientActions(t *testing.T) {
	var gotAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		switch r.URL.Path {
		case "/health":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"version": "0.2.0", "commit": "abc", "queue_live": 10, "queue_proven": 5,
				"beats": map[string]any{"collector_age_s": 1.0},
			})
		case "/ready":
			w.WriteHeader(http.StatusOK)
		case "/api/sources":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"tracked": 2, "live_proxies": 3,
				"sources": []map[string]any{
					{"url": "https://u:p@site.example/list", "fails": 0, "cooling": false, "excluded": false, "yield_pct": 1.5, "alive": 2, "total": 10},
					{"url": "https://dead.example/", "fails": 3, "cooling": true, "fail_kind": "captcha", "cool_until": "2026-12-23T00:00:00Z"},
				},
			})
		case "/api/config/reload":
			if r.Method != http.MethodPost {
				t.Errorf("reload method = %s, want POST", r.Method)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "applied": []string{"collector.proven_low_water"}})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	cfg := &proxy.Config{}
	cfg.Server.AdminToken = "secret-token"

	if code := runCLI(cliReload, cfg, srv.URL, ""); code != 0 {
		t.Fatalf("reload exit code = %d", code)
	}
	if gotAuth != "Bearer secret-token" {
		t.Errorf("Authorization header = %q, want Bearer token from config", gotAuth)
	}
	if code := runCLI(cliStatus, cfg, srv.URL, ""); code != 0 {
		t.Errorf("status exit code = %d", code)
	}
	if code := runCLI(cliSources, cfg, srv.URL, ""); code != 0 {
		t.Errorf("sources exit code = %d", code)
	}
}

// Source URLs may embed credentials; operator display output must drop userinfo.
func TestSanitizeURLForDisplay(t *testing.T) {
	if got := sanitizeURLForDisplay("https://user:pass@site.example/list?x=1"); strings.Contains(got, "pass") || strings.Contains(got, "user") {
		t.Errorf("credentials leaked in %q", got)
	}
	if got := sanitizeURLForDisplay("https://site.example/list"); got != "https://site.example/list" {
		t.Errorf("plain URL modified: %q", got)
	}
	if got := sanitizeURLForDisplay("not a url %"); got != "not a url %" {
		t.Errorf("bad parse = %q", got)
	}
}

// A failing ready (503) must still let status succeed and report not-ready.
func TestCLIStatusNotReady(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/health":
			_ = json.NewEncoder(w).Encode(map[string]any{"version": "0.2.0"})
		case "/ready":
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = fmt.Fprint(w, `{"ok":false}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	if code := runCLI(cliStatus, &proxy.Config{}, srv.URL, "t"); code != 0 {
		t.Errorf("status exit code = %d with 503 ready, want 0", code)
	}
}
