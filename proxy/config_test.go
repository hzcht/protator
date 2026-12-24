package proxy

import (
	"strings"
	"testing"
	"time"
)

// The export defaults are filled unconditionally (the service is opt-in via
// enabled, but a later enabled=true must not boot with zero/empty knobs), and
// explicit values must survive the fill.
func TestExportDefaults(t *testing.T) {
	// SelfIPURLs satisfies the one hard validation that would otherwise abort
	// fillDefaults before its tail; nothing else in a bare config errors.
	c := Config{Checker: CheckerConfig{SelfIPURLs: []string{"http://self.ip"}}}
	if err := c.fillDefaults(); err != nil {
		t.Fatalf("fillDefaults: %v", err)
	}
	if c.Export.Listen != "127.0.0.1:8899" || c.Export.RefreshMinutes != 5 || c.Export.ListSize != 1000 || c.Export.StableSize != 12 {
		t.Fatalf("export defaults wrong: %+v", c.Export)
	}

	c2 := Config{
		Checker: CheckerConfig{SelfIPURLs: []string{"http://self.ip"}},
		Export:  ExportConfig{Enabled: true, Listen: "0.0.0.0:9", RefreshMinutes: 30, ListSize: 2000, StableSize: 20},
	}
	if err := c2.fillDefaults(); err != nil {
		t.Fatalf("fillDefaults: %v", err)
	}
	if c2.Export.Listen != "0.0.0.0:9" || c2.Export.RefreshMinutes != 30 || c2.Export.ListSize != 2000 || c2.Export.StableSize != 20 {
		t.Fatalf("explicit export values were overwritten: %+v", c2.Export)
	}
}

// Forward fronts default to loopback: a minimal config must never become an
// open relay on every interface. Exposing one is an explicit decision, and
// require_proxy_auth turns an unauthenticated non-loopback bind into an error.
func TestDefaultFrontListenersLoopback(t *testing.T) {
	c := Config{Checker: CheckerConfig{SelfIPURLs: []string{"http://self.ip"}}}
	if err := c.fillDefaults(); err != nil {
		t.Fatalf("fillDefaults: %v", err)
	}
	for name, addr := range map[string]string{
		"server.listen":       c.Server.Listen,
		"server.listen_https": c.Server.ListenHTTPS,
		"socks5.listen":       c.Socks5.Listen,
	} {
		if !ListenAddrLoopback(addr) {
			t.Errorf("%s default %q is not loopback", name, addr)
		}
	}

	open := Config{
		Checker: CheckerConfig{SelfIPURLs: []string{"http://self.ip"}},
		Server:  ServerConfig{Listen: "0.0.0.0:8888", ListenHTTPS: "0.0.0.0:8443", RequireProxyAuth: true},
		Socks5:  Socks5Config{Enabled: true, Listen: "0.0.0.0:1080"},
	}
	if err := open.fillDefaults(); err == nil {
		t.Fatal("require_proxy_auth accepted an unauthenticated non-loopback front")
	}
	open.Server.ProxyAuth = []string{"user:pass"}
	if err := open.fillDefaults(); err != nil {
		t.Fatalf("require_proxy_auth rejected an authenticated non-loopback front: %v", err)
	}
	if open.Server.Listen != "0.0.0.0:8888" || open.Socks5.Listen != "0.0.0.0:1080" {
		t.Fatalf("explicit listen addresses were overwritten: %q / %q", open.Server.Listen, open.Socks5.Listen)
	}
}

// SLO intake defaults: low water at 220 and a 15% trickle while paused.
func TestSLOIntakeDefaults(t *testing.T) {
	c := Config{Checker: CheckerConfig{SelfIPURLs: []string{"http://self.ip"}}}
	if err := c.fillDefaults(); err != nil {
		t.Fatalf("fillDefaults: %v", err)
	}
	if c.Collector.ProvenLowWater != 220 || c.Collector.ProvenHighWater != 350 {
		t.Fatalf("water marks = %d/%d, want 220/350", c.Collector.ProvenLowWater, c.Collector.ProvenHighWater)
	}
	if c.Collector.PlainIntakeTricklePercent != 15 {
		t.Fatalf("PlainIntakeTricklePercent = %d, want 15", c.Collector.PlainIntakeTricklePercent)
	}
	c.Collector.PlainIntakeTricklePercent = 150
	if err := c.fillDefaults(); err != nil {
		t.Fatalf("fillDefaults clamp: %v", err)
	}
	if c.Collector.PlainIntakeTricklePercent != 100 {
		t.Fatalf("clamped trickle = %d, want 100", c.Collector.PlainIntakeTricklePercent)
	}
}

// The webhook is opt-in, but its knobs must be usable as soon as a URL is
// set. A bad URL fails loudly (and without echoing the token it may carry).
func TestAlertsDefaultsAndValidation(t *testing.T) {
	c := Config{Checker: CheckerConfig{SelfIPURLs: []string{"http://self.ip"}}}
	if err := c.fillDefaults(); err != nil {
		t.Fatalf("fillDefaults: %v", err)
	}
	if c.Alerts.WebhookCooldown.Duration != 15*time.Minute || c.Alerts.WebhookTimeout.Duration != 5*time.Second {
		t.Fatalf("alert defaults wrong: %+v", c.Alerts)
	}
	c.Alerts.WebhookURL = "https://chat.example/hook?token=supersecret"
	if err := c.fillDefaults(); err != nil {
		t.Fatalf("fillDefaults with URL: %v", err)
	}
	if c.Alerts.WebhookURL != "https://chat.example/hook?token=supersecret" {
		t.Fatalf("explicit webhook URL was overwritten: %q", c.Alerts.WebhookURL)
	}

	for _, bad := range []string{"ftp://chat.example/hook", "http://", "://nope"} {
		c.Alerts.WebhookURL = bad
		err := c.fillDefaults()
		if err == nil {
			t.Fatalf("bad webhook URL %q was accepted", bad)
		}
		if strings.Contains(err.Error(), "supersecret") {
			t.Fatalf("error leaked a configured secret: %v", err)
		}
	}
}

// Source hygiene and queue-retention defaults from fillDefaults.
func TestSourceHygieneAndDemoteDefaults(t *testing.T) {
	c := Config{Checker: CheckerConfig{SelfIPURLs: []string{"http://self.ip"}}}
	if err := c.fillDefaults(); err != nil {
		t.Fatalf("fillDefaults: %v", err)
	}
	if c.Collector.SiteNotFoundExcludeAfter != 3 {
		t.Errorf("SiteNotFoundExcludeAfter = %d, want 3", c.Collector.SiteNotFoundExcludeAfter)
	}
	if c.Collector.SiteZeroYieldParkCycles != 6 {
		t.Errorf("SiteZeroYieldParkCycles = %d, want 6", c.Collector.SiteZeroYieldParkCycles)
	}
	if c.Collector.LowYieldCandidatesPerSite != 100 {
		t.Errorf("LowYieldCandidatesPerSite = %d, want 100", c.Collector.LowYieldCandidatesPerSite)
	}
	if c.Storage.DemoteAfterFails != 3 {
		t.Errorf("DemoteAfterFails = %d, want 3", c.Storage.DemoteAfterFails)
	}

	// Explicit values survive.
	c2 := Config{
		Checker: CheckerConfig{SelfIPURLs: []string{"http://self.ip"}},
		Collector: CollectorConfig{
			SiteNotFoundExcludeAfter:  2,
			SiteZeroYieldParkCycles:   9,
			LowYieldCandidatesPerSite: 40,
		},
		Storage: StorageConfig{DemoteAfterFails: 2},
	}
	if err := c2.fillDefaults(); err != nil {
		t.Fatalf("fillDefaults: %v", err)
	}
	if c2.Collector.SiteNotFoundExcludeAfter != 2 || c2.Collector.SiteZeroYieldParkCycles != 9 ||
		c2.Collector.LowYieldCandidatesPerSite != 40 || c2.Storage.DemoteAfterFails != 2 {
		t.Fatalf("explicit values overwritten: %+v %+v", c2.Collector, c2.Storage)
	}
}

// ACME is opt-in: disabled requires nothing; enabled requires email and is
// mutually exclusive with static TLS cert files. Defaults fill acme_dir and
// acme_ca_server when enabled.
func TestACMEDefaultsAndValidation(t *testing.T) {
	base := Config{Checker: CheckerConfig{SelfIPURLs: []string{"http://self.ip"}}}

	// Disabled ACME needs nothing.
	if err := base.fillDefaults(); err != nil {
		t.Fatalf("fillDefaults: %v", err)
	}
	if base.Server.ACMEDir != "" || base.Server.ACMECAServer != "" {
		t.Errorf("disabled ACME should not fill dir/ca: %+v", base.Server)
	}

	// Enabled without email fails.
	c := Config{
		Checker: CheckerConfig{SelfIPURLs: []string{"http://self.ip"}},
		Server:  ServerConfig{ACMEEnabled: true},
	}
	err := c.fillDefaults()
	if err == nil {
		t.Fatal("acme_enabled without email was accepted")
	}
	if strings.Contains(err.Error(), "supersecret") {
		t.Fatalf("error leaked a configured secret: %v", err)
	}

	// Enabled with email fills defaults.
	c.Server.ACMEEmail = "ops@example.com"
	if err := c.fillDefaults(); err != nil {
		t.Fatalf("fillDefaults: %v", err)
	}
	if c.Server.ACMEDir != "data/acme" {
		t.Errorf("acme_dir default = %q, want data/acme", c.Server.ACMEDir)
	}
	if c.Server.ACMECAServer != "https://acme-v02.api.letsencrypt.org/directory" {
		t.Errorf("acme_ca_server default = %q, want letsencrypt", c.Server.ACMECAServer)
	}

	// ACME + static cert files conflict.
	c.Server.TLSCertFile = "cert.pem"
	if err := c.fillDefaults(); err == nil {
		t.Fatal("acme_enabled + tls_cert_file was accepted")
	}
	c.Server.TLSCertFile = ""
	c.Server.TLSKeyFile = "key.pem"
	if err := c.fillDefaults(); err == nil {
		t.Fatal("acme_enabled + tls_key_file was accepted")
	}
}

// server.chain_proxy must be a parseable http/https/socks5 proxy URL; other
// schemes or garbage fail config validation instead of silently disabling the
// chain at runtime.
func TestChainProxyConfigValidation(t *testing.T) {
	c := Config{Checker: CheckerConfig{SelfIPURLs: []string{"http://self.ip"}}}
	c.Server.ChainProxy = "socks4://1.2.3.4:1080"
	if err := c.fillDefaults(); err == nil {
		t.Fatal("socks4 chain_proxy was accepted")
	}
	c.Server.ChainProxy = "not a url %"
	if err := c.fillDefaults(); err == nil {
		t.Fatal("garbage chain_proxy was accepted")
	}
	c.Server.ChainProxy = "socks5://1.2.3.4:1080"
	if err := c.fillDefaults(); err != nil {
		t.Fatalf("socks5 chain_proxy rejected: %v", err)
	}
	c.Server.ChainProxy = "http://user:pass@1.2.3.4:8080"
	if err := c.fillDefaults(); err != nil {
		t.Fatalf("http credentialed chain_proxy rejected: %v", err)
	}
}
