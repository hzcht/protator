package proxy

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"
)

// The state after a restart with a large persisted queue: thousands of entries
// seeded from proxy.lst that carry no proof *in this process lifetime*, plus the
// few hundred that revalidation has already re-proved. This is the picker test
// that matters most, because it is the state the pool spends most of its life
// in: the queue is huge and the working tail is a rounding error in it.
func TestPickerPrefersProvenOverSeededBulk(t *testing.T) {
	const (
		seeded   = 20000
		proven   = 300
		picks    = 2000
		validAge = 10 * time.Minute // validated once, ten minutes ago
	)
	b := NewBucket(seeded)
	// Proven entries are created first, so the dedup in Add keeps them (and
	// the stamp that proves them) instead of dropping the stamp on a duplicate.
	for i := 0; i < proven; i++ {
		p := &Proxy{Schema: "http", Host: hostAt(i), Port: 8080}
		b.Add(p)
		// Revalidation has been through them, ten minutes ago.
		p.stampCheck(time.Now().Add(-validAge).UnixNano())
	}
	for i := proven; i < seeded; i++ {
		b.Add(&Proxy{Schema: "http", Host: hostAt(i), Port: 8080})
	}

	ctx := context.Background()
	hits := 0
	for i := 0; i < picks; i++ {
		p, err := b.PickHealthy(ctx, 8, nil)
		if err != nil {
			t.Fatal(err)
		}
		if !p.LastCheck().IsZero() {
			hits++
		}
	}
	rate := float64(hits) / float64(picks)
	t.Logf("picked a re-proved proxy in %.1f%% of %d picks (proven share of the queue: %.2f%%)",
		rate*100, picks, float64(proven)/float64(seeded)*100)
	// The seeded bulk has no proof at all: a pick that lands there sends the
	// client's request through an unvalidated proxy. Rejection sampling over a
	// 1.5% minority cannot fix that, so the picker has to be told where to look.
	if rate < 0.9 {
		t.Errorf("only %.1f%% of picks hit a proven proxy; the pool is serving the unproven bulk", rate*100)
	}
}

// The proven tier is a cached snapshot (freshPool rebuilds at most once per
// freshRebuildInterval), so for up to two seconds it can still name an entry
// that has already left the queue. rankPick's verifyLive flag is what stops
// such an entry from winning a pick: the live slices are consistent under the
// read lock and never need the check, the cache always does. The flag is the
// difference between "failed dial" and "ErrNoProven", and this test is what
// makes removing it visible instead of silent.
func TestPickerRefusesRemovedProvenEntries(t *testing.T) {
	b := NewBucket(0)
	// Two entries that carry proof and will be removed, plus one stale entry
	// that stays: the queue has to stay non-empty or PickHealthy blocks
	// waiting for signal instead of reaching the picker at all.
	var doomed [2]*Proxy
	for i := range doomed {
		p := &Proxy{Schema: "http", Host: hostAt(i), Port: 8080}
		doomed[i] = p
		b.Add(p)
		p.MarkServeOK(time.Second)
	}
	b.Add(&Proxy{Schema: "http", Host: hostAt(99), Port: 8080})

	// Build the cache while both proven entries are still queued. Anything
	// slower than freshRebuildInterval would rebuild it as empty and assert
	// nothing, so check its contents here.
	if got := b.freshPool(time.Now()); len(got) != 2 {
		t.Fatalf("proven cache holds %d entries, want 2", len(got))
	}
	for _, p := range doomed {
		b.Remove(p)
	}
	if b.Len() != 1 {
		t.Fatalf("queue holds %d entries, want 1", b.Len())
	}

	// Fail closed: with nothing proven *and live* left, the honest answer is
	// ErrNoProven, not a proxy the queue threw away.
	b.SetRequireProven(true)
	if _, err := b.PickHealthy(context.Background(), 8, nil); !errors.Is(err, ErrNoProven) {
		t.Fatalf("pick returned %v, want ErrNoProven: a removed entry must never win a pick", err)
	}
}

// A pick must never return a proxy that is already carrying the configured
// number of tunnels, unless there is nothing else: a burst of client requests
// concentrated on one flaky proxy is exactly the instability to avoid.
func hostAt(i int) string {
	return fmt.Sprintf("10.%d.%d.%d", i/65536, i/256%256, i%256)
}

// At max capacity addLocked evicts proxies[0] (oldest insertion) to make room.
// That slot can hold a freshly proven hot entry, so the eviction must demote
// it from the hot tail and notify subscribers — otherwise the tail keeps a
// pointer the queue no longer owns, and the dialer's loop set and pins never
// hear about the removal.
func TestBucketEvictionAtMaxDemotesAndNotifies(t *testing.T) {
	const max = 4
	b := NewBucket(max)
	var removed []string
	b.Subscribe(func(p *Proxy, added bool) {
		if !added {
			removed = append(removed, p.Key())
		}
	})
	// Fill to capacity, then prove the oldest: it now sits in hot AND in the
	// eviction slot. The promoted pointer must be the resident Add stored,
	// not an equal-valued copy: the hot index is keyed by pointer.
	residents := make([]*Proxy, max)
	for i := range residents {
		residents[i] = &Proxy{Schema: "http", Host: hostAt(i), Port: 8080}
		b.Add(residents[i])
	}
	victim := residents[0]
	b.Promote(victim)
	if b.HotLen() != 1 {
		t.Fatalf("HotLen = %d, want 1", b.HotLen())
	}
	// One more add evicts proxies[0].
	fresh := &Proxy{Schema: "http", Host: hostAt(100), Port: 8080}
	if !b.Add(fresh) {
		t.Fatal("Add at max refused")
	}
	if b.Len() != max {
		t.Fatalf("Len = %d, want %d", b.Len(), max)
	}
	if b.HotLen() != 0 {
		t.Fatalf("HotLen = %d, want 0 (evicted entry must leave the tail)", b.HotLen())
	}
	if len(removed) != 1 || removed[0] != victim.Key() {
		t.Fatalf("removed = %v, want [%s]", removed, victim.Key())
	}
	// The evicted proxy must not be pickable anymore.
	for i := 0; i < 50; i++ {
		p, err := b.PickHealthy(context.Background(), 8, nil)
		if err != nil {
			t.Fatal(err)
		}
		if p.Key() == victim.Key() {
			t.Fatalf("evicted proxy %s still pickable", victim.Key())
		}
	}
}

// With nothing proven at all — a cold start before revalidation has reached
// anything — the picker must still return something. Refusing to serve would
// turn a thin pool into a hard outage, and an unproven proxy is still a
// legitimate last resort.
func TestPickerFallsBackWhenNothingIsProven(t *testing.T) {
	b := NewBucket(100)
	for i := 0; i < 20; i++ {
		b.Add(&Proxy{Schema: "http", Host: fmt.Sprintf("3.3.3.%d", i+1), Port: 80})
	}
	ctx := context.Background()
	seen := map[string]bool{}
	for i := 0; i < 50; i++ {
		p, err := b.PickHealthy(ctx, 8, nil)
		if err != nil {
			t.Fatalf("picker refused to serve from a 20-entry unproven queue: %v", err)
		}
		if p == nil {
			t.Fatal("nil proxy")
		}
		seen[p.Host] = true
	}
	if len(seen) < 2 {
		t.Errorf("fallback is not random: %d distinct proxies in 50 picks", len(seen))
	}
}

// An expired proof must stop counting. A window that never closes is just as
// wrong as one that is too short: it keeps the picker aiming at proxies that
// were proven once and are dead now.
func TestPickerIgnoresExpiredProof(t *testing.T) {
	b := NewBucket(100)
	b.SetFreshnessWindows(time.Minute, 2*time.Minute)
	old := &Proxy{Schema: "http", Host: "4.4.4.1", Port: 80}
	b.Add(old)
	old.stampCheck(time.Now().Add(-30 * time.Minute).UnixNano())
	for i := 0; i < 50; i++ {
		b.Add(&Proxy{Schema: "http", Host: fmt.Sprintf("5.5.5.%d", i+1), Port: 80})
	}
	// Nothing qualifies: the proven pool must be empty, so the picker falls
	// back rather than preferring the long-dead entry.
	if got := b.freshPool(time.Now()); len(got) != 0 {
		t.Errorf("freshPool returned %d entries, want 0 (the only proof is 30m old, window is 2m)", len(got))
	}
}

// A freshly served proxy outranks one that merely validated, and the hot tail
// is preferred over both.
func TestPickerRanksProofStrength(t *testing.T) {
	b := NewBucket(100)
	green := &Proxy{Schema: "http", Host: "6.6.6.1", Port: 80}
	green.MarkServeOK(10 * time.Millisecond)
	warm := &Proxy{Schema: "http", Host: "6.6.6.2", Port: 80}
	warm.MarkAlive(10 * time.Millisecond)
	quiet := &Proxy{Schema: "http", Host: "6.6.6.3", Port: 80}
	b.Add(green)
	b.Add(warm)
	b.Add(quiet)
	now := time.Now().UnixNano()
	if r := b.freshnessRank(now, green); r != freshGreen {
		t.Errorf("served proxy rank = %d, want freshGreen(%d)", r, freshGreen)
	}
	if r := b.freshnessRank(now, warm); r != freshWarm {
		t.Errorf("validated proxy rank = %d, want freshWarm(%d)", r, freshWarm)
	}
	if r := b.freshnessRank(now, quiet); r != freshStale {
		t.Errorf("unproven proxy rank = %d, want freshStale(%d)", r, freshStale)
	}
	// Real traffic inside the fresh window remains proof of life after the
	// short green window: revalidation skips recently-served entries.
	if r := b.freshnessRank(now+int64(5*time.Minute), green); r != freshWarm {
		t.Errorf("served proxy rank after green window = %d, want freshWarm", r)
	}
	if r := b.freshnessRank(now+int64(30*time.Minute), green); r != freshStale {
		t.Errorf("served proxy rank after fresh window = %d, want freshStale", r)
	}
	pool := b.freshPool(time.Now())
	if len(pool) != 2 {
		t.Fatalf("freshPool = %d entries, want 2 (green + warm)", len(pool))
	}
	for _, p := range pool {
		if p == quiet {
			t.Error("freshPool included an unproven entry")
		}
	}
	// Anything already carrying proof enters the hot tail on Add. The tail is
	// ordered by recency of proof (newest first), not by proof strength; the
	// strength ranking is applied at pick time by freshnessRank.
	if got := hosts(b.hot); len(got) != 2 {
		t.Fatalf("hot = %v, want both proven entries", got)
	}
	quietNow := &Proxy{Schema: "http", Host: "6.6.6.4", Port: 80}
	b.Add(quietNow)
	if got := hosts(b.hot); len(got) != 2 {
		t.Errorf("adding an unproven entry changed the hot tail: %v", got)
	}
}

func TestPickerSpreadsLoadAcrossProvenPool(t *testing.T) {
	b := NewBucket(10)
	var proven []*Proxy
	for i := 0; i < 5; i++ {
		p := &Proxy{Schema: "http", Host: fmt.Sprintf("2.2.2.%d", i+1), Port: 80}
		p.MarkAlive(10 * time.Millisecond)
		b.Add(p)
		proven = append(proven, p)
	}
	ctx := context.Background()
	// Load one proxy up; the picker should route around it.
	busy := proven[0]
	for i := 0; i < 8; i++ {
		busy.MarkInFlight()
	}
	hits := 0
	for i := 0; i < 100; i++ {
		p, err := b.PickHealthy(ctx, 8, nil)
		if err != nil {
			t.Fatal(err)
		}
		if p == busy {
			hits++
		}
	}
	t.Logf("picked the saturated proxy %d/100 times", hits)
	if hits > 5 {
		t.Errorf("kept picking a saturated proxy (%d/100); load is not being spread", hits)
	}
}

// TestPickHealthyPrefersLowestLoad verifies the load-aware term of the picker:
// among equal-health proxies the one with fewer open tunnels wins.
func TestPickHealthyPrefersLowestLoad(t *testing.T) {
	p1 := mustProxy(t, "http://10.1.0.1:3128")
	p2 := mustProxy(t, "http://10.1.0.2:3128")
	b := NewBucket(16)
	b.Add(p1)
	b.Add(p2)
	// identical health, but p1 already carries 3 tunnels
	p1.MarkInFlight()
	p1.MarkInFlight()
	p1.MarkInFlight()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	for i := 0; i < 20; i++ {
		p, err := b.PickHealthy(ctx, 64, nil)
		if err != nil {
			t.Fatal(err)
		}
		if p != p2 {
			t.Fatalf("pick %d = %q, want p2 (under load)", i, p.Addr())
		}
	}
}
