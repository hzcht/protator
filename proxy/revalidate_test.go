package proxy

import (
	"context"
	"sync/atomic"
	"testing"
	"time"
)

// revalidateChecker returns a checker whose revalidation can only fail at the
// pre-dial stage (the test entries point at closed loopback ports), so these
// tests exercise RevalidateMany's own logic — filtering, sorting, capping,
// worker fan-out, counting, dropping — without any network traffic.
//
// Revalidate skips the bogon filter (preDial only dials), so no allowBogon is
// needed even though the entries are loopback addresses.
func revalidateChecker() *Checker {
	return testChecker(nil, "9.9.9.9")
}

// deadProxies builds n distinct queue entries, each on its own closed loopback
// port. Ports are allocated until unique because the bucket dedups by Key():
// two entries sharing host:port would collapse into one and quietly shrink the
// queue under the test.
func deadProxies(t *testing.T, n int) []*Proxy {
	t.Helper()
	used := make(map[int]struct{}, n)
	out := make([]*Proxy, 0, n)
	for len(out) < n {
		port := closedPort(t)
		if _, dup := used[port]; dup {
			continue
		}
		used[port] = struct{}{}
		// keyCache must be set before the bucket sees the proxy (AGENTS.md:
		// every construction site fills it), and meta is allocated up front so
		// no later SetGeoIP can race an admin read.
		p := &Proxy{Schema: "http", Host: "127.0.0.1", Port: port, meta: &ProxyMeta{}}
		p.keyCache = p.URL()
		out = append(out, p)
	}
	return out
}

// RevalidateMany must count what it actually checked, not what it planned: the
// pass budget sizes the next one from this number, and a cancelled pass that
// reported the planned length over-stated throughput forever.
func TestRevalidateManyCountsChecked(t *testing.T) {
	proxies := deadProxies(t, 8)
	bucket := NewBucket(1000)
	if n := bucket.Seed(proxies); n != len(proxies) {
		t.Fatalf("seeded %d of %d", n, len(proxies))
	}

	got := RevalidateMany(context.Background(), revalidateChecker(), bucket, bucket.Snapshot(), 4, 0, 0, nil)
	if got != len(proxies) {
		t.Fatalf("checked = %d, want %d (every entry was attempted)", got, len(proxies))
	}
	// Every entry failed its pre-dial, so all of them must be gone.
	if n := bucket.Len(); n != 0 {
		t.Errorf("bucket still holds %d dead entries", n)
	}
}

// The per-pass cap is what makes a huge queue converge: without it a pass over
// a million entries never reaches the stale tail twice.
func TestRevalidateManyCapsPass(t *testing.T) {
	proxies := deadProxies(t, 10)
	bucket := NewBucket(1000)
	bucket.Seed(proxies)

	got := RevalidateMany(context.Background(), revalidateChecker(), bucket, bucket.Snapshot(), 3, 0, 4, nil)
	if got != 4 {
		t.Fatalf("checked = %d, want the pass cap 4", got)
	}
	if n := bucket.Len(); n != 6 {
		t.Errorf("bucket holds %d entries, want 6 left after dropping the 4 checked", n)
	}
}

// Stale-first ordering: the cap must take the entries checked longest ago, or
// the tail never rotates and the same freshest entries are re-checked on every
// pass.
func TestRevalidateManyChecksStalestFirst(t *testing.T) {
	now := time.Now()
	proxies := deadProxies(t, 5)
	for i, p := range proxies {
		// i=0 is the stalest; each later entry is one minute fresher.
		atomic.StoreInt64(&p.lastCheck, now.Add(time.Duration(i)*time.Minute).UnixNano())
	}
	bucket := NewBucket(1000)
	bucket.Seed(proxies)

	// Snapshot order is internal; swap two entries so the sort is what decides,
	// not the seed order.
	snap := bucket.Snapshot()
	snap[0], snap[4] = snap[4], snap[0]

	if got := RevalidateMany(context.Background(), revalidateChecker(), bucket, snap, 1, 0, 2, nil); got != 2 {
		t.Fatalf("checked = %d, want 2", got)
	}
	// The two stalest were checked and dropped; the three freshest survive.
	if n := bucket.Len(); n != 3 {
		t.Fatalf("bucket holds %d, want 3 remaining", n)
	}
	for _, p := range bucket.Snapshot() {
		if d := p.LastCheck().Sub(now); d < 2*time.Minute {
			t.Errorf("a fresher entry was re-checked before an older one: lastCheck=+%s", d)
		}
	}
}

// Recently-served proxies are alive by real traffic, so a pass skips them:
// re-checking costs a full validation per entry, and live traffic is stronger
// evidence than a probe.
func TestRevalidateManySkipsRecentlyServed(t *testing.T) {
	proxies := deadProxies(t, 2)
	served, idle := proxies[0], proxies[1]
	served.MarkServeOK(time.Millisecond) // stamps lastOK

	bucket := NewBucket(1000)
	bucket.Seed(proxies)

	got := RevalidateMany(context.Background(), revalidateChecker(), bucket, bucket.Snapshot(), 1, time.Hour, 0, nil)
	if got != 1 {
		t.Fatalf("checked = %d, want 1 (the recently-served entry must be skipped)", got)
	}
	if n := bucket.Len(); n != 1 {
		t.Fatalf("bucket holds %d entries, want 1", n)
	}
	if bucket.Get(served.Key()) == nil {
		t.Error("recently-served entry was dropped")
	}
	if bucket.Get(idle.Key()) != nil {
		t.Error("the unserved entry survived a failed revalidation")
	}
}

// A cancelled context must check nothing: the pass is abandoned, not acted on
// (acting outlives the shutdown budget).
func TestRevalidateManyCancelledChecksNothing(t *testing.T) {
	proxies := deadProxies(t, 1)
	bucket := NewBucket(1000)
	bucket.Seed(proxies)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	start := time.Now()
	if got := RevalidateMany(ctx, revalidateChecker(), bucket, bucket.Snapshot(), 2, 0, 0, nil); got != 0 {
		t.Errorf("checked = %d after cancel, want 0", got)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Errorf("cancelled pass took %s", elapsed)
	}
	if n := bucket.Len(); n != 1 {
		t.Errorf("cancelled pass dropped an entry: %d left", n)
	}
}

// RevalidateNow backs the admin action: it re-checks exactly the selected
// entries and leaves the rest of the queue alone.
func TestRevalidateNowOnlyTouchesSelection(t *testing.T) {
	proxies := deadProxies(t, 2)
	selected, untouched := proxies[0], proxies[1]
	bucket := NewBucket(1000)
	bucket.Seed(proxies)

	RevalidateNow(context.Background(), revalidateChecker(), bucket, []*Proxy{selected}, 1, nil)

	if bucket.Get(selected.Key()) != nil {
		t.Error("selected dead proxy survived the forced revalidation")
	}
	if bucket.Get(untouched.Key()) == nil {
		t.Error("forced revalidation touched an unselected proxy")
	}
}

// Empty selection is a no-op, not a full-queue sweep: the admin action sends
// the rows the operator picked.
func TestRevalidateNowEmptyIsNoop(t *testing.T) {
	proxies := deadProxies(t, 1)
	bucket := NewBucket(1000)
	bucket.Seed(proxies)

	RevalidateNow(context.Background(), revalidateChecker(), bucket, nil, 1, nil)
	if n := bucket.Len(); n != 1 {
		t.Errorf("empty selection removed entries: %d left", n)
	}
}

// A nil *DebugProxies must be tolerated: the admin action and every test here
// run without one. A proxy that fails its pre-dial never reaches debug.Add, so
// this pins the drop path; the success path is covered by the pipeline test,
// which builds a real DebugProxies.
func TestRevalidateManyNilDebug(t *testing.T) {
	proxies := deadProxies(t, 1)
	bucket := NewBucket(10)
	bucket.Seed(proxies)
	if got := RevalidateMany(context.Background(), revalidateChecker(), bucket, bucket.Snapshot(), 1, 0, 0, nil); got != 1 {
		t.Fatalf("checked = %d, want 1", got)
	}
	if n := bucket.Len(); n != 0 {
		t.Errorf("dead entry survived: %d left", n)
	}
}

// strikeChecker is revalidateChecker with an explicit demotion threshold.
func strikeChecker(strikes int) *Checker {
	c := revalidateChecker()
	c.cfg.Storage.DemoteAfterFails = strikes
	return c
}

// One failed pass is the wire, not the proxy: with demote_after_fails = 2 the
// entry survives its first strike (and stays unstamped, so the stalest-first
// sort retries it next pass) and is removed only on the second. The old
// behaviour dropped it immediately, which is how a throttled test server
// emptied the queue.
func TestRevalidateDemotesOnlyAfterStrikes(t *testing.T) {
	proxies := deadProxies(t, 1)
	bucket := NewBucket(10)
	bucket.Seed(proxies)
	checker := strikeChecker(2)

	doubtBefore := Stats.RevalDoubt.Load()
	droppedBefore := Stats.RevalDropped.Load()

	RevalidateMany(context.Background(), checker, bucket, bucket.Snapshot(), 1, 0, 0, nil)
	if n := bucket.Len(); n != 1 {
		t.Fatalf("entry dropped on the first strike: %d left, want 1", n)
	}
	if got := proxies[0].CheckFails(); got != 1 {
		t.Errorf("strikes = %d, want 1", got)
	}
	if got := Stats.RevalDoubt.Load() - doubtBefore; got != 1 {
		t.Errorf("reval_doubt delta = %d, want 1 (the retained failure must be visible)", got)
	}

	RevalidateMany(context.Background(), checker, bucket, bucket.Snapshot(), 1, 0, 0, nil)
	if n := bucket.Len(); n != 0 {
		t.Fatalf("second strike did not demote: %d left", n)
	}
	if got := Stats.RevalDropped.Load() - droppedBefore; got != 1 {
		t.Errorf("reval_dropped delta = %d, want 1", got)
	}
}

// A cancelled pass must not read as a verdict: the in-flight check fails
// because we cancelled it, so the entry keeps its queue slot and its strikes.
func TestRevalidateOneIgnoresCancelledCheck(t *testing.T) {
	proxies := deadProxies(t, 1)
	bucket := NewBucket(10)
	bucket.Seed(proxies)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := revalidateOne(ctx, revalidateChecker(), bucket, nil, proxies[0]); err != nil {
		t.Fatalf("revalidateOne: %v", err)
	}
	if n := bucket.Len(); n != 1 {
		t.Fatalf("entry removed on a cancelled pass: %d left", n)
	}
	if got := proxies[0].CheckFails(); got != 0 {
		t.Errorf("strikes = %d, want 0 after a cancelled check", got)
	}
}

// demoteAfter is the config gate for the strike policy. Unset (the literal
// Config{} every in-test checker gets) must mean one strike, i.e. the old
// drop-on-first-failure behaviour, not "never demote".
func TestDemoteAfter(t *testing.T) {
	cases := []struct {
		name  string
		set   int
		nilCk bool
		want  int64
	}{
		{"unset means one strike", 0, false, 1},
		{"explicit one", 1, false, 1},
		{"negative", -3, false, 1},
		{"three strikes", 3, false, 3},
		{"nil checker", 0, true, 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.nilCk {
				if got := demoteAfter(nil); got != tc.want {
					t.Fatalf("demoteAfter(nil) = %d, want %d", got, tc.want)
				}
				return
			}
			if got := demoteAfter(strikeChecker(tc.set)); got != tc.want {
				t.Fatalf("demoteAfter(%d) = %d, want %d", tc.set, got, tc.want)
			}
		})
	}
}

// The periodic revalidation snapshot is hot-focused: every hot entry is
// included, then only storage.revalidate_cold_per_pass cold entries, oldest
// checked first. Revalidating the whole cold queue every interval wasted the
// checker budget on entries the picker rarely reaches.
func TestRevalidationSnapshotHotFirstAndColdBudget(t *testing.T) {
	now := time.Now()
	mk := func(host string, port int, stamp time.Time) *Proxy {
		p := &Proxy{Schema: "http", Host: host, Port: port, meta: &ProxyMeta{}}
		p.keyCache = p.URL()
		if !stamp.IsZero() {
			p.RestoreProof(stamp.UnixNano(), stamp.UnixNano(), 0)
		}
		return p
	}
	b := NewBucket(1000)
	hot := make([]*Proxy, 0, 3)
	for i := 0; i < 3; i++ {
		p := mk("192.0.2.1", 20001+i, time.Time{})
		p.MarkAlive(time.Millisecond)
		if !b.Add(p) {
			t.Fatalf("failed to add hot proxy %d", i)
		}
		hot = append(hot, p)
	}
	cold := make([]*Proxy, 0, 4)
	for i, age := range []time.Duration{4 * time.Hour, 3 * time.Hour, 2 * time.Hour, time.Hour} {
		p := mk("192.0.2.2", 21001+i, now.Add(-age))
		if !b.Add(p) {
			t.Fatalf("failed to add cold proxy %d", i)
		}
		cold = append(cold, p)
	}
	cfg := &Config{}
	cfg.Storage.RevalidateColdPerPass = 2
	snap := revalidationSnapshot(cfg, b, 0)
	if len(snap) != len(hot)+2 {
		t.Fatalf("snapshot = %d proxies, want %d hot + 2 cold", len(snap), len(hot))
	}
	in := make(map[*Proxy]bool, len(snap))
	for _, p := range snap {
		in[p] = true
	}
	for _, p := range hot {
		if !in[p] {
			t.Error("snapshot dropped a hot proxy")
		}
	}
	if !in[cold[0]] || !in[cold[1]] {
		t.Error("snapshot must include the two oldest cold proxies")
	}
	if in[cold[2]] || in[cold[3]] {
		t.Error("snapshot exceeded the cold budget")
	}

	// A tight pass budget is spent on the hot tail first; cold entries only
	// take what is left, and hot entries beyond the budget still win over
	// older cold ones.
	tight := revalidationSnapshot(cfg, b, len(hot)+1)
	if len(tight) != len(hot)+1 {
		t.Fatalf("tight snapshot = %d proxies, want %d hot + 1 cold", len(tight), len(hot))
	}
	if !containsProxy(tight, hot[0]) || !containsProxy(tight, cold[0]) || containsProxy(tight, cold[1]) {
		t.Fatal("tight snapshot must keep every hot proxy and only the oldest cold one")
	}
	onlyHot := revalidationSnapshot(cfg, b, 2)
	if len(onlyHot) != 2 {
		t.Fatalf("budget=2 snapshot = %d proxies, want 2 hot", len(onlyHot))
	}
	for _, p := range onlyHot {
		if !containsProxy(hot, p) {
			t.Fatal("budget=2 snapshot included a cold proxy ahead of hot")
		}
	}
}

// Adaptive revalidation: a proxy with lifetime failure evidence or check
// strikes is advanced ahead of an older but healthy entry, while equal health
// keeps strict oldest-first ordering.
func TestRevalPriorityAdaptive(t *testing.T) {
	now := time.Now()
	mk := func(host string, port int, age time.Duration, ok, fail int64, strikes int64) *Proxy {
		p := &Proxy{Schema: "http", Host: host, Port: port, meta: &ProxyMeta{}}
		p.keyCache = p.URL()
		atomic.StoreInt64(&p.lastCheck, now.Add(-age).UnixNano())
		atomic.StoreInt64(&p.okTotal, ok)
		atomic.StoreInt64(&p.failTotal, fail)
		for i := int64(0); i < strikes; i++ {
			p.MarkCheckFail()
		}
		return p
	}
	stable := mk("1.1.1.1", 80, 10*time.Minute, 100, 0, 0)
	risky := mk("1.1.1.2", 80, 5*time.Minute, 5, 10, 3)
	if !revalPriorityBefore(risky, stable, now) {
		t.Fatalf("risky priority %.1f should beat older stable %.1f", revalPriority(risky, now), revalPriority(stable, now))
	}
	older := mk("1.1.1.3", 80, 20*time.Minute, 100, 0, 0)
	if !revalPriorityBefore(older, stable, now) {
		t.Fatal("equal health must keep oldest-first ordering")
	}
	never := mk("1.1.1.4", 80, 0, 0, 0, 0)
	atomic.StoreInt64(&never.lastCheck, 0)
	if !revalPriorityBefore(never, risky, now) {
		t.Fatal("never-checked entry must be first")
	}
}

func TestRevalidationSnapshotRiskAwareColdSelection(t *testing.T) {
	now := time.Now()
	mk := func(host string, port int, stamp time.Time) *Proxy {
		p := &Proxy{Schema: "http", Host: host, Port: port, meta: &ProxyMeta{}}
		p.keyCache = p.URL()
		p.RestoreProof(stamp.UnixNano(), stamp.UnixNano(), 0)
		return p
	}
	b := NewBucket(1000)
	// One hot proxy keeps the snapshot hot/cold split meaningful.
	hot := mk("192.0.2.1", 20001, time.Time{})
	hot.MarkAlive(time.Millisecond)
	if !b.Add(hot) {
		t.Fatal("add hot failed")
	}
	stable := mk("192.0.2.2", 21001, now.Add(-4*time.Hour))
	risky := mk("192.0.2.3", 21002, now.Add(-2*time.Hour))
	risky.MarkCheckFail()
	risky.MarkCheckFail()
	risky.MarkCheckFail()
	for _, p := range []*Proxy{stable, risky} {
		if !b.Add(p) {
			t.Fatal("add cold failed")
		}
	}
	cfg := &Config{}
	cfg.Storage.RevalidateColdPerPass = 1
	snap := revalidationSnapshot(cfg, b, 0)
	if len(snap) != 2 || !containsProxy(snap, risky) || containsProxy(snap, stable) {
		t.Fatalf("snapshot = %d entries; expected risky cold proxy ahead of older stable one", len(snap))
	}
}

func containsProxy(list []*Proxy, want *Proxy) bool {
	for _, p := range list {
		if p == want {
			return true
		}
	}
	return false
}
