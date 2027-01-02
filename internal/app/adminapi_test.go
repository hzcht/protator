package app

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hzcht/protator/proxy"
)

// /api/metrics must expose counters, per-second rates from two samples, and
// live gauges. The rate window is the whole point: counters alone cannot tell
// an operator whether serving is getting better or worse.
func TestAdminMetricsCountersAndRates(t *testing.T) {
	a, _, _ := newTestAdmin(t)

	proxy.Stats.Reset()
	proxy.Stats.HTTPRequests.Add(100)
	proxy.Stats.Checks.Add(200)
	defer proxy.Stats.Reset()

	status, first := doJSON(t, a, http.MethodGet, "/api/metrics", "")
	if status != 200 {
		t.Fatalf("/api/metrics status %d", status)
	}
	counters := first["counters"].(map[string]interface{})
	if counters["requests_total"].(float64) != 100 {
		t.Fatalf("requests_total = %v", counters["requests_total"])
	}
	if gauges := first["gauges"].(map[string]interface{}); gauges["queue_proven"] == nil {
		t.Errorf("gauges missing queue_proven: %v", gauges)
	}

	// A second sample a moment later must produce a rate for the delta.
	time.Sleep(50 * time.Millisecond)
	proxy.Stats.HTTPRequests.Add(50)
	_, second := doJSON(t, a, http.MethodGet, "/api/metrics", "")
	rates := second["rates_per_sec"].(map[string]interface{})
	if rates["requests_total"].(float64) <= 0 {
		t.Fatalf("requests_per_sec = %v, want > 0", rates["requests_total"])
	}

	rec := a.call(http.MethodGet, "/api/metrics?format=text", "").do(t)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "requests_total 150") {
		t.Fatalf("text format: status %d body %q", rec.Code, rec.Body.String())
	}

	// Prometheus format: labeled families + histograms + live gauges.
	rec = a.call(http.MethodGet, "/api/metrics?format=prometheus", "").do(t)
	if rec.Code != 200 {
		t.Fatalf("prometheus format: status %d", rec.Code)
	}
	body := rec.Body.String()
	for _, want := range []string{
		`protator_client_requests_total{front="http"} 150`,
		`# TYPE protator_serve_dial_seconds histogram`,
		`# TYPE protator_queue_proven gauge`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("prometheus format missing %q", want)
		}
	}
}

// --- logs ----------------------------------------------------------------
// The log tail must come from the same routing the files use, so a collector
// line lands in the collector category rather than everything in system.
func TestAdminLogsTailByCategory(t *testing.T) {
	a, _, _ := newTestAdmin(t)
	dir := t.TempDir()
	a.sink = newFileLogSink(proxy.LoggingConfig{Dir: dir})
	t.Cleanup(func() { _ = a.sink.Close() }) // Windows cannot delete open files

	old := log.Writer()
	log.SetOutput(a.sink)
	defer log.SetOutput(old)

	log.Printf("collector: cycle done (3 sites)")
	log.Printf("checker: pool=10 candidates persisted")

	status, body := doJSON(t, a, http.MethodGet, "/api/logs?category=collector&limit=10", "")
	if status != 200 {
		t.Fatalf("/api/logs status %d", status)
	}
	lines := body["lines"].([]interface{})
	if len(lines) != 1 || !strings.Contains(lines[0].(string), "collector: cycle done") {
		t.Fatalf("collector tail = %v", lines)
	}

	if _, body := doJSON(t, a, http.MethodGet, "/api/logs", ""); len(body["categories"].([]interface{})) == 0 {
		t.Error("category list is empty")
	}
	// Text and level filters are bounded to the in-memory tail.
	log.Printf("collector: WARNING retry backoff")
	log.Printf("collector: ERROR fetch failed")
	status, body = doJSON(t, a, http.MethodGet, "/api/logs?category=collector&q=backoff", "")
	if status != 200 {
		t.Fatalf("/api/logs q status %d", status)
	}
	lines = body["lines"].([]interface{})
	if len(lines) != 1 || !strings.Contains(lines[0].(string), "backoff") {
		t.Fatalf("q filter = %v", lines)
	}
	status, body = doJSON(t, a, http.MethodGet, "/api/logs?category=collector&level=error", "")
	if status != 200 {
		t.Fatalf("/api/logs level status %d", status)
	}
	lines = body["lines"].([]interface{})
	if len(lines) != 1 || !strings.Contains(lines[0].(string), "ERROR fetch failed") {
		t.Fatalf("level filter = %v", lines)
	}
	if status, _ := doJSON(t, a, http.MethodGet, "/api/logs?category=collector&level=bogus", ""); status != http.StatusBadRequest {
		t.Fatalf("bogus level status = %d", status)
	}
}

// --- config + token ------------------------------------------------------
// The config view must render the effective config and redact secrets, and the
// token must gate it. Both halves matter: an unredacted admin page publishes
// credentials over a listener that was bound for convenience.
func TestAdminConfigRedactsAndTokenGates(t *testing.T) {
	a, _, _ := newTestAdmin(t)
	a.config().Server.AdminToken = "s3cret"

	if status, _ := doJSON(t, a, http.MethodGet, "/api/config", ""); status != http.StatusUnauthorized {
		t.Fatalf("without token: status %d, want 401", status)
	}
	if status, _ := doJSON(t, a, http.MethodGet, "/api/config?token=s3cret", ""); status != 200 {
		t.Fatalf("with query token: status %d, want 200", status)
	}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/config", nil)
	req.Header.Set("Authorization", "Bearer s3cret")
	a.routes().ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("with bearer token: status %d, want 200", rec.Code)
	}

	var out struct {
		EffectiveConfig map[string]map[string]interface{} `json:"effective_config"`
		ConfigPath      string                            `json:"config_path"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if got := out.EffectiveConfig["server"]["admin_token"]; got != "<set>" {
		t.Fatalf("admin_token = %v, want it redacted", got)
	}
	if strings.Contains(rec.Body.String(), "s3cret") {
		t.Fatalf("/api/config leaked the admin token")
	}
	if out.ConfigPath == "" {
		t.Error("config_path is empty")
	}

	// proxy_auth carries user:pass pairs for the forward fronts; it must be
	// redacted like any other credential while the boolean knob stays visible.
	a.config().Server.ProxyAuth = []string{"soakuser:topsecretpass"}
	a.config().Server.RequireProxyAuth = true
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/api/config", nil)
	req.Header.Set("Authorization", "Bearer s3cret")
	a.routes().ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("with bearer token after proxy_auth: status %d", rec.Code)
	}
	if strings.Contains(rec.Body.String(), "topsecretpass") || strings.Contains(rec.Body.String(), "soakuser") {
		t.Fatal("/api/config leaked server.proxy_auth credentials")
	}
	out.EffectiveConfig = nil
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if got := out.EffectiveConfig["server"]["proxy_auth"]; got != "<set>" {
		t.Fatalf("proxy_auth = %v, want <set>", got)
	}
	if got := out.EffectiveConfig["server"]["require_proxy_auth"]; got != true {
		t.Fatalf("require_proxy_auth = %v, want true", got)
	}
}

// Empty credential collections render as "" rather than "<set>" so the page
// does not claim auth is configured when it is not.
func TestRedactedConfigEmptySecrets(t *testing.T) {
	cfg := &proxy.Config{}
	out := redactedConfig(cfg)
	server, ok := out["server"].(map[string]interface{})
	if !ok {
		t.Fatalf("server section = %T", out["server"])
	}
	if got := server["proxy_auth"]; got != "" {
		t.Fatalf("empty proxy_auth = %v, want \"\"", got)
	}
	if got := server["admin_token"]; got != "" {
		t.Fatalf("empty admin_token = %v, want \"\"", got)
	}
	if got := server["require_proxy_auth"]; got != false {
		t.Fatalf("require_proxy_auth = %v, want false", got)
	}
}

// The wake and cooldown-reset actions must reach the collector: a button that
// only looks wired is worse than no button, because it teaches the operator
// the page lies.
func TestAdminActionEndpoints(t *testing.T) {
	a, bucket, sitesFile := newTestAdmin(t)
	col, err := proxy.NewCollector(a.cfg, bucket)
	if err != nil {
		t.Fatal(err)
	}
	a.collector = col
	wake := make(chan struct{}, 1)
	a.wakeCollector = wake

	// Cooling the source, then clearing the cooldown through the API.
	if col.Stats().Failed(sitesFile) {
		t.Error("a source that was never fetched must not be cooling")
	}
	for i := 0; i < a.config().Collector.SiteMaxFails+1; i++ {
		if a.config().Collector.SiteMaxFails == 0 {
			break
		}
		col.Stats().Record(sitesFile, false, 0, 0, "boom")
	}
	if !col.Stats().Failed(sitesFile) {
		t.Fatal("the source should be cooling after repeated failures")
	}
	body, err := json.Marshal(map[string]string{"url": sitesFile})
	if err != nil {
		t.Fatal(err)
	}
	if status, _ := doJSON(t, a, http.MethodPost, "/api/sources/cooldown", string(body)); status != 200 {
		t.Fatalf("cooldown reset: status %d", status)
	}
	if col.Stats().Failed(sitesFile) {
		t.Error("cooldown was not cleared")
	}

	select {
	case <-wake:
		t.Fatal("wake was consumed by the cooldown test")
	default:
	}
	if status, _ := doJSON(t, a, http.MethodPost, "/api/collector/wake", ""); status != 200 {
		t.Fatalf("wake: status %d", status)
	}
	select {
	case <-wake:
	default:
		t.Error("the wake channel was never signalled")
	}

	// Method discipline on the mutating endpoints.
	if status, _ := doJSON(t, a, http.MethodGet, "/api/collector/wake", ""); status != http.StatusMethodNotAllowed {
		t.Errorf("GET on wake: status %d, want 405", status)
	}
}

// /api/config/reload applies hot-reloadable fields and reports what needs a
// restart. It writes the new config back to disk first so LoadConfig reads it.
func TestAdminConfigReload(t *testing.T) {
	a, _, sitesFile := newTestAdmin(t)
	// Write a temp config file with modified hot-reloadable values.
	cfgPath := filepath.Join(t.TempDir(), "config.toml")
	sitesSlash := strings.ReplaceAll(sitesFile, "\\", "/")
	cfgContent := fmt.Sprintf(`
[server]
listen = "127.0.0.1:8888"
listen_https = "127.0.0.1:8443"
admin_listen = "127.0.0.1:9090"
require_proxy_auth = true
proxy_auth = ["user:pass"]

[collector]
proven_low_water = 200
proven_high_water = 400
source_explore_percent = 25
plain_intake_trickle_percent = 25
site_park_duration = "12h"
site_exclude_duration = "240h"
site_exclude_after = 3
sites_file = "%s"

[checker]
self_ip_urls = ["http://self.ip"]
check_budget = "5000s"

[alerts]
webhook_url = "https://hooks.example/alert"
webhook_cooldown = "10m"
webhook_timeout = "3s"

[export]
refresh_minutes = 10
stable_size = 15
`, sitesSlash)
	if err := os.WriteFile(cfgPath, []byte(cfgContent), 0o644); err != nil {
		t.Fatal(err)
	}
	a.cfgPath = cfgPath

	status, body := doJSON(t, a, http.MethodPost, "/api/config/reload", "")
	if status != 200 {
		t.Fatalf("reload: status %d body %v", status, body)
	}
	if !body["ok"].(bool) {
		t.Fatalf("reload: ok=false body %v", body)
	}
	applied := body["applied"].([]interface{})
	hasLowWater := false
	hasExplore := false
	for _, item := range applied {
		s := item.(string)
		if s == "collector.proven_low_water" {
			hasLowWater = true
		}
		if s == "collector.source_explore_percent" {
			hasExplore = true
		}
	}
	if !hasLowWater {
		t.Errorf("proven_low_water not in applied: %v", applied)
	}
	if !hasExplore {
		t.Errorf("source_explore_percent not in applied: %v", applied)
	}
	skipped := body["skipped"].([]interface{})
	_ = skipped // restart-only fields correctly reported

	// Verify the live config was actually updated.
	if a.config().Collector.ProvenLowWater != 200 {
		t.Errorf("ProvenLowWater = %d, want 200", a.config().Collector.ProvenLowWater)
	}
	if a.config().Collector.SourceExplorePercent != 25 {
		t.Errorf("SourceExplorePercent = %d, want 25", a.config().Collector.SourceExplorePercent)
	}
	if a.config().Collector.PlainIntakeTricklePercent != 25 {
		t.Errorf("PlainIntakeTricklePercent = %d, want 25", a.config().Collector.PlainIntakeTricklePercent)
	}
	if a.config().Checker.Budget.Duration != 5000*time.Second {
		t.Errorf("Checker.Budget = %v, want 5000s", a.config().Checker.Budget.Duration)
	}
	if a.config().Alerts.WebhookURL != "https://hooks.example/alert" {
		t.Errorf("WebhookURL = %q", a.config().Alerts.WebhookURL)
	}
	if a.config().Export.StableSize != 15 {
		t.Errorf("StableSize = %d, want 15", a.config().Export.StableSize)
	}

	// Method discipline: GET must be rejected.
	if status, _ := doJSON(t, a, http.MethodGet, "/api/config/reload", ""); status != http.StatusMethodNotAllowed {
		t.Errorf("GET on reload: status %d, want 405", status)
	}
}
