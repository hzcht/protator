package proxy

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestEmbeddedDefaultsInEmptyDir(t *testing.T) {
	t.Chdir(t.TempDir())
	cfg, err := LoadConfig("config/config.toml")
	if err != nil {
		t.Fatalf("LoadConfig from embedded defaults: %v", err)
	}
	if cfg.Collector.SitesFile != "config/sites.txt" || cfg.Collector.RegexFile != "config/regexp.txt" {
		t.Fatalf("default paths = %q / %q", cfg.Collector.SitesFile, cfg.Collector.RegexFile)
	}
	sites, err := LoadSites(cfg.Collector.SitesFile)
	if err != nil || len(sites) == 0 {
		t.Fatalf("LoadSites embedded = %d, %v", len(sites), err)
	}
	regexes, err := LoadRegexLines(cfg.Collector.RegexFile)
	if err != nil || len(regexes) == 0 {
		t.Fatalf("LoadRegexLines embedded = %d, %v", len(regexes), err)
	}
	tests, err := LoadTests(cfg.Checker.TestsFile)
	if err != nil || len(tests) == 0 {
		t.Fatalf("LoadTests embedded = %d, %v", len(tests), err)
	}
	list, err := LoadSiteList("config/sites.txt")
	if err != nil || len(list.Entries) == 0 {
		t.Fatalf("LoadSiteList embedded = %d, %v", len(list.Entries), err)
	}
	def, err := DefaultConfig()
	if err != nil || def.Server.Listen == "" {
		t.Fatalf("DefaultConfig = %+v, %v", def, err)
	}
	if !IsEmbeddedDefaultPath("config/sites.txt") || IsEmbeddedDefaultPath("config/custom.txt") {
		t.Fatal("IsEmbeddedDefaultPath mismatch")
	}
}

func TestValidateAndDialThroughFacade(t *testing.T) {
	self := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("203.0.113.7"))
	}))
	defer self.Close()
	cfg := &Config{}
	cfg.Checker.SelfIPURLs = []string{self.URL}
	cfg.Checker.TCPTimeout = Duration{Duration: 150 * time.Millisecond}
	cfg.Checker.Budget = Duration{Duration: 500 * time.Millisecond}
	if err := cfg.fillDefaults(); err != nil {
		t.Fatal(err)
	}
	results := Validate(context.Background(), cfg, []string{"not a proxy", "127.0.0.1:1"})
	if len(results) != 2 {
		t.Fatalf("results = %d, want 2", len(results))
	}
	if results[0].Err == nil || results[1].Err == nil {
		t.Fatalf("invalid/dead lines unexpectedly validated: %+v", results)
	}
	// DialThrough parses the proxy URL and dials via a local CONNECT proxy.
	addr := startTestConnectProxy(t)
	conn, err := DialThrough(context.Background(), "http://"+addr, "tcp", "127.0.0.1:1")
	if err == nil {
		_ = conn.Close()
	}
	// A malformed proxy URL must fail before any dial.
	if _, err := DialThrough(context.Background(), "://bad", "tcp", "example.com:443"); err == nil {
		t.Fatal("bad proxy URL accepted")
	}
}
