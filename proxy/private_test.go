package proxy

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPrivateDefaultsAndValidation(t *testing.T) {
	cfg := Config{Checker: CheckerConfig{SelfIPURLs: []string{"http://self.ip"}}}
	if err := cfg.fillDefaults(); err != nil {
		t.Fatal(err)
	}
	if cfg.Private.File != "config/private.txt" || cfg.Private.ListFile != "data/private.lst" ||
		cfg.Private.Mode != "fallback" || cfg.Private.MinPublicProven != 40 || cfg.Private.ResumePublicProven != 80 ||
		cfg.Private.QuotaFile != "data/private_quota.json" || cfg.Private.MonthlyQuota != 0 {
		t.Fatalf("private defaults = %+v", cfg.Private)
	}
	neg := Config{Checker: CheckerConfig{SelfIPURLs: []string{"http://self.ip"}}}
	neg.Private.MonthlyQuota = -1
	if err := neg.fillDefaults(); err == nil {
		t.Fatal("negative private.monthly_quota accepted")
	}
	bad := Config{Checker: CheckerConfig{SelfIPURLs: []string{"http://self.ip"}}}
	bad.Private.Mode = "sometimes"
	if err := bad.fillDefaults(); err == nil {
		t.Fatal("invalid private.mode accepted")
	}
}

func TestCollectPrivateMarksAndBypassesPause(t *testing.T) {
	path := filepath.Join(t.TempDir(), "private.txt")
	if err := os.WriteFile(path, []byte("1.2.3.4:8080\n5.6.7.8:3128\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	b, _ := provenTestBucket(t, 2) // proven 2 >= high water: plain would be paused
	cfg := &Config{}
	cfg.Private.Enabled = true
	cfg.Private.File = path
	cfg.Collector.ProvenLowWater = 1
	cfg.Collector.ProvenHighWater = 2
	c := &Collector{cfg: cfg, bucket: b, ext: liveExtractor(t), seen: make(map[string]time.Time)}
	out := make(chan Candidate, 8)
	if n := c.collectPrivate(context.Background(), out); n != 2 {
		t.Fatalf("collectPrivate = %d, want 2 (private bypasses SLO pause)", n)
	}
	for i := 0; i < 2; i++ {
		cand := <-out
		if !cand.Private || !strings.HasPrefix(cand.Source, "private://") {
			t.Fatalf("candidate not marked private: %+v", cand)
		}
	}
}

func TestBucketPrivateStickyProtectedAndPolicy(t *testing.T) {
	b := NewBucket(2)
	p1 := &Proxy{Schema: "http", Host: "1.1.1.1", Port: 80}
	p2 := &Proxy{Schema: "http", Host: "1.1.1.2", Port: 80}
	priv := &Proxy{Schema: "http", Host: "2.2.2.2", Port: 80}
	priv.SetPrivate(true)
	b.Add(p1)
	b.Add(p2)
	b.Add(priv)
	if b.Get(priv.Key()) == nil {
		t.Fatal("private proxy missing after capacity eviction")
	}
	if n := len(b.private); n != 1 {
		t.Fatalf("private index len = %d, want 1", n)
	}
	// Same URL arriving from a public list later must stay private.
	dup := &Proxy{Schema: "http", Host: "2.2.2.2", Port: 80}
	if b.Add(dup) {
		t.Fatal("duplicate key inserted")
	}
	if res := b.Get(priv.Key()); res == nil || !res.IsPrivate() {
		t.Fatal("private class did not stick across dedup hit")
	}
	// Fallback policy picks private when public proven is below the threshold.
	priv.MarkAlive(10 * time.Millisecond)
	priv.MarkAlive(10 * time.Millisecond)
	b.SetFreshnessWindows(time.Hour, time.Hour)
	b.SetPrivatePolicy("fallback", 5, 10)
	got, err := b.PickHealthy(context.Background(), 8, nil)
	if err != nil || got == nil || !got.IsPrivate() {
		t.Fatalf("fallback pick = %v, %v; want private", got, err)
	}
	// Priority picks private even when public has plenty.
	b.SetPrivatePolicy("priority", 1, 2)
	got, err = b.PickHealthy(context.Background(), 8, nil)
	if err != nil || got == nil || !got.IsPrivate() {
		t.Fatalf("priority pick = %v, %v; want private", got, err)
	}
}

func TestSavePrivateListRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "private.lst")
	pub := &Proxy{Schema: "http", Host: "1.1.1.1", Port: 80}
	priv := &Proxy{Schema: "http", Host: "2.2.2.2", Port: 80}
	priv.SetPrivate(true)
	if err := SavePrivateListAtomic(path, []*Proxy{pub, priv}); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(raw)) != "http://2.2.2.2:80" {
		t.Fatalf("private list = %q", raw)
	}
}
