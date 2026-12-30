package proxy

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestPrivateQuotaChargeExhaustAndRollover(t *testing.T) {
	path := filepath.Join(t.TempDir(), "quota.json")
	cur := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	q := NewPrivateQuota(path, 3)
	q.now = func() time.Time { return cur }
	q.month = "2026-12"

	if q.Exhausted() {
		t.Fatal("fresh quota exhausted")
	}
	if !q.ChargeCheck() || !q.ChargeServe() || !q.ChargeServe() {
		t.Fatal("charges under the limit refused")
	}
	if !q.Exhausted() {
		t.Fatal("quota should be exhausted at the limit")
	}
	if q.ChargeCheck() || q.ChargeServe() {
		t.Fatal("charges past the limit accepted")
	}
	month, checks, served, limit := q.Usage()
	if month != "2026-12" || checks != 1 || served != 2 || limit != 3 {
		t.Fatalf("usage = %s %d %d %d", month, checks, served, limit)
	}
	if err := q.Save(); err != nil {
		t.Fatal(err)
	}

	// Reload in the same month: usage and exhaustion survive a restart.
	loaded := NewPrivateQuota(path, 3)
	loaded.now = func() time.Time { return cur }
	loaded.month = "2026-12"
	if _, c, s, _ := loaded.Usage(); c != 1 || s != 2 {
		t.Fatalf("reloaded usage = %d/%d, want 1/2", c, s)
	}
	if !loaded.Exhausted() {
		t.Fatal("reloaded quota not exhausted")
	}

	// UTC month rollover resets usage and lifts the exhausted latch.
	cur = time.Date(2027, 1, 1, 0, 0, 1, 0, time.UTC)
	if loaded.Exhausted() {
		t.Fatal("quota still exhausted after month rollover")
	}
	month, checks, served, _ = loaded.Usage()
	if month != "2027-01" || checks != 0 || served != 0 {
		t.Fatalf("rolled usage = %s %d/%d", month, checks, served)
	}
	if !loaded.ChargeCheck() {
		t.Fatal("charge after rollover refused")
	}
}

func TestPrivateQuotaUnlimitedAndMalformedFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "bad.json")
	if err := os.WriteFile(path, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	q := NewPrivateQuota(path, 0)
	for i := 0; i < 50; i++ {
		if !q.ChargeServe() {
			t.Fatal("unlimited quota refused a charge")
		}
	}
	if q.Exhausted() {
		t.Fatal("unlimited quota reported exhausted")
	}
	if _, _, served, limit := q.Usage(); served != 50 || limit != 0 {
		t.Fatalf("usage = served %d limit %d, want 50/0", served, limit)
	}
}

func TestBucketPrivateQuotaExcludesAndFallsBack(t *testing.T) {
	b := NewBucket(10)
	priv := &Proxy{Schema: "http", Host: "2.2.2.2", Port: 80}
	priv.SetPrivate(true)
	pub := &Proxy{Schema: "http", Host: "1.1.1.1", Port: 80}
	for _, p := range []*Proxy{priv, pub} {
		p.MarkAlive(10 * time.Millisecond)
		p.MarkAlive(10 * time.Millisecond)
		b.Add(p)
	}
	b.SetFreshnessWindows(time.Hour, time.Hour)
	b.SetPrivatePolicy("priority", 1, 2)

	q := NewPrivateQuota("", 1)
	if !q.ChargeServe() {
		t.Fatal("first charge refused")
	}
	b.SetPrivateQuota(q)
	if !b.PrivateQuotaExhausted() {
		t.Fatal("bucket did not see exhausted quota")
	}
	for i := 0; i < 10; i++ {
		got, err := b.PickHealthy(context.Background(), 16, nil)
		if err != nil || got == nil || got.IsPrivate() {
			t.Fatalf("pick %d = %v, %v; want public fallback", i, got, err)
		}
	}
}

func TestCheckerPrivateQuotaBlocksChecksAndRevalidation(t *testing.T) {
	q := NewPrivateQuota("", 1)
	if !q.ChargeCheck() {
		t.Fatal("first charge refused")
	}
	c := &Checker{privateQuota: q}
	before := Stats.Checks.Load()
	cand := Candidate{Host: "192.0.2.10", Port: 8080, Schema: "http", Source: "private://paid.txt", Private: true}
	if _, err := c.Check(cand); !errors.Is(err, ErrPrivateQuotaExhausted) {
		t.Fatalf("Check err = %v, want ErrPrivateQuotaExhausted", err)
	}
	if Stats.Checks.Load() != before {
		t.Fatal("blocked private check must not count as a check")
	}
	p := &Proxy{Schema: "http", Host: "192.0.2.10", Port: 8080}
	p.SetPrivate(true)
	if err := c.Revalidate(p); !errors.Is(err, ErrPrivateQuotaExhausted) {
		t.Fatalf("Revalidate err = %v, want ErrPrivateQuotaExhausted", err)
	}
}
