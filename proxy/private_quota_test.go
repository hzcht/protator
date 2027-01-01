package proxy

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestPrivateQuotaSeparateBudgetsAndRollover(t *testing.T) {
	path := filepath.Join(t.TempDir(), "quota.json")
	now0 := time.Now().UTC()
	cur := time.Date(now0.Year(), now0.Month(), 15, 10, 0, 0, 0, time.UTC)
	q := NewPrivateQuota(path, 2, 1) // serve limit 2, check limit 1
	q.now = func() time.Time { return cur }
	q.month = cur.Format("2006-01")

	if q.Exhausted() || q.ChecksExhausted() {
		t.Fatal("fresh quota exhausted")
	}
	if !q.ChargeCheck() {
		t.Fatal("first check charge refused")
	}
	if q.ChargeCheck() || !q.ChecksExhausted() {
		t.Fatal("check budget not exhausted after its limit")
	}
	// Check exhaustion must not consume or block the serving budget.
	if q.Exhausted() {
		t.Fatal("serving budget exhausted by checks")
	}
	if !q.ChargeServe() {
		t.Fatal("first serve charge refused")
	}
	if !q.ChargeServe() {
		t.Fatal("second serve charge refused")
	}
	if q.ChargeServe() || !q.Exhausted() {
		t.Fatal("serving budget not exhausted after its limit")
	}
	wantMonth := cur.Format("2006-01")
	month, checks, served, limitServe, limitCheck := q.Usage()
	if month != wantMonth || checks != 1 || served != 2 || limitServe != 2 || limitCheck != 1 {
		t.Fatalf("usage = %s checks=%d served=%d limits=%d/%d", month, checks, served, limitServe, limitCheck)
	}
	if err := q.Save(); err != nil {
		t.Fatal(err)
	}

	// Reload in the same month: usage and exhaustion survive a restart.
	loaded := NewPrivateQuota(path, 2, 1)
	loaded.now = func() time.Time { return cur }
	loaded.month = wantMonth
	if _, c, s, _, _ := loaded.Usage(); c != 1 || s != 2 {
		t.Fatalf("reloaded usage = %d/%d, want 1/2", c, s)
	}
	if !loaded.Exhausted() || !loaded.ChecksExhausted() {
		t.Fatal("reloaded quota not exhausted")
	}

	// UTC month rollover resets usage and lifts both exhausted latches.
	cur = time.Date(cur.Year(), cur.Month()+1, 1, 0, 0, 1, 0, time.UTC)
	rolledMonth := cur.Format("2006-01")
	if loaded.Exhausted() || loaded.ChecksExhausted() {
		t.Fatal("quota still exhausted after month rollover")
	}
	month, checks, served, _, _ = loaded.Usage()
	if month != rolledMonth || checks != 0 || served != 0 {
		t.Fatalf("rolled usage = %s %d/%d", month, checks, served)
	}
	if !loaded.ChargeCheck() || !loaded.ChargeServe() {
		t.Fatal("charges after rollover refused")
	}
}

func TestPrivateQuotaUnlimitedAndMalformedFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "bad.json")
	if err := os.WriteFile(path, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	q := NewPrivateQuota(path, 0, 0)
	for i := 0; i < 50; i++ {
		if !q.ChargeServe() || !q.ChargeCheck() {
			t.Fatal("unlimited quota refused a charge")
		}
	}
	if q.Exhausted() || q.ChecksExhausted() {
		t.Fatal("unlimited quota reported exhausted")
	}
	if _, _, served, limit, checkLimit := q.Usage(); served != 50 || limit != 0 || checkLimit != 0 {
		t.Fatalf("usage = served %d limits %d/%d, want 50/0/0", served, limit, checkLimit)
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

	q := NewPrivateQuota("", 1, 100)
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

func TestRevalidationSnapshotDropsPrivateWhenCheckQuotaExhausted(t *testing.T) {
	b := NewBucket(10)
	b.SetFreshnessWindows(time.Hour, time.Hour)
	priv := &Proxy{Schema: "http", Host: "2.2.2.2", Port: 80}
	priv.SetPrivate(true)
	priv.MarkAlive(10 * time.Millisecond)
	pub := &Proxy{Schema: "http", Host: "1.1.1.1", Port: 80}
	pub.MarkAlive(10 * time.Millisecond)
	b.Add(priv)
	b.Add(pub)

	q := NewPrivateQuota("", 100, 1)
	if !q.ChargeCheck() {
		t.Fatal("first check charge refused")
	}
	b.SetPrivateQuota(q)
	cfg := &Config{}
	snap := revalidationSnapshot(cfg, b, 10)
	if len(snap) != 1 || snap[0] != pub {
		t.Fatalf("snapshot = %v, want only the public proxy", snap)
	}
	// With check quota available, both entries stay in the snapshot.
	q2 := NewPrivateQuota("", 100, 10)
	b.SetPrivateQuota(q2)
	if snap := revalidationSnapshot(cfg, b, 10); len(snap) != 2 {
		t.Fatalf("snapshot with quota = %d entries, want 2", len(snap))
	}
}

func TestCheckerPrivateQuotaBlocksChecksAndRevalidation(t *testing.T) {
	q := NewPrivateQuota("", 100, 1)
	if !q.ChargeCheck() {
		t.Fatal("first check charge refused")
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
	// Check exhaustion leaves the serving budget usable.
	if !q.ChargeServe() {
		t.Fatal("check exhaustion blocked serving budget")
	}
}
