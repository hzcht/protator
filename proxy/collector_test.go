package proxy

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// rotateWindow must hand the cycle at most max_sites_per_cycle sources: the
// window advances by n each cycle and wraps, so consecutive windows cover the
// whole list. Returning the entire tail (the old bug) made cycle sizes swing
// from 60 to 632 sources and turned one cycle into a candidate flood.
func TestRotateWindowCapsAndWraps(t *testing.T) {
	sites := make([]string, 10)
	for i := range sites {
		sites[i] = fmt.Sprintf("site-%02d", i)
	}
	const n = 4
	cfg := &Config{}
	cfg.Collector.MaxSitesPerCycle = n
	c := &Collector{cfg: cfg}

	seen := make(map[string]bool, len(sites))
	windows := (len(sites) + n - 1) / n
	for call := 0; call < windows; call++ {
		win := c.rotateWindow(sites)
		if len(win) != n {
			t.Fatalf("call %d: window size = %d, want %d", call, len(win), n)
		}
		inWindow := make(map[string]bool, n)
		for _, site := range win {
			if inWindow[site] {
				t.Fatalf("call %d: duplicate %q inside one window", call, site)
			}
			inWindow[site] = true
			seen[site] = true
		}
	}
	for _, site := range sites {
		if !seen[site] {
			t.Fatalf("%q not covered by %d consecutive windows", site, windows)
		}
	}
}

// n <= 0 means "no cap" and a list that already fits must come back untouched.
func TestRotateWindowNoCapReturnsAll(t *testing.T) {
	sites := []string{"a", "b", "c"}
	for _, n := range []int{0, -1, len(sites)} {
		cfg := &Config{}
		cfg.Collector.MaxSitesPerCycle = n
		c := &Collector{cfg: cfg}
		got := c.rotateWindow(sites)
		if len(got) != len(sites) {
			t.Fatalf("n=%d: got %d sites, want all %d", n, len(got), len(sites))
		}
	}
}

// cycle must fetch only its rotateWindow slice. This exercises the real fetch
// path (worker semaphore, per-site goroutines, registry) instead of the pure
// window function: the old bug handed cycle the whole tail, so this test sees
// the difference as extra HTTP requests.
func TestCycleFetchesConfiguredWindow(t *testing.T) {
	// 7 sites, window 3: the second window starts at offset 3, exactly the
	// case where the old code returned the 4-site tail instead of 3.
	const total, n = 7, 3
	var mu sync.Mutex
	hits := make(map[string]int)
	bodies := make(map[string]string, total)
	for i := 0; i < total; i++ {
		bodies[fmt.Sprintf("/s%d", i)] = fmt.Sprintf("192.0.2.%d:8080", i+1)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits[r.URL.Path]++
		body := bodies[r.URL.Path]
		mu.Unlock()
		_, _ = w.Write([]byte(body))
	}))
	defer srv.Close()

	urls := make([]string, total)
	for i := range urls {
		urls[i] = fmt.Sprintf("%s/s%d", srv.URL, i)
	}
	cfg := &Config{}
	cfg.Collector.MaxSitesPerCycle = n
	cfg.Collector.FetchWorkers = n
	cfg.Collector.HTTPTimeout = Duration{5 * time.Second}
	cfg.Collector.SiteMaxFails = 3
	cfg.Collector.SiteCooldown = Duration{time.Minute}
	col, err := NewCollector(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	out := make(chan Candidate, total*n)
	seen := make(map[string]bool, total)
	cycles := (total + n - 1) / n
	for c := 0; c < cycles; c++ {
		mu.Lock()
		before := make(map[string]int, len(hits))
		for path, count := range hits {
			before[path] = count
		}
		mu.Unlock()

		col.cycle(ctx, urls, out)

		mu.Lock()
		fetched := make(map[string]int)
		for path, count := range hits {
			if delta := count - before[path]; delta > 0 {
				fetched[path] = delta
			}
		}
		mu.Unlock()

		if len(fetched) != n {
			t.Fatalf("cycle %d fetched %d sites, want %d: %v", c, len(fetched), n, fetched)
		}
		for path, count := range fetched {
			if count != 1 {
				t.Fatalf("cycle %d fetched %s %d times, want 1", c, path, count)
			}
			seen[path] = true
		}
	}
	if len(seen) != total {
		t.Fatalf("covered %d of %d sites in %d cycles", len(seen), total, cycles)
	}
}

func TestCollectorRunSchedulesAndWakeForces(t *testing.T) {
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte("192.0.2.20:8080\n"))
	}))
	defer srv.Close()

	dir := t.TempDir()
	sites := filepath.Join(dir, "sites.txt")
	if err := os.WriteFile(sites, []byte(srv.URL+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg := &Config{}
	cfg.Collector.SitesFile = sites
	cfg.Collector.StateFile = filepath.Join(dir, "sites.idx")
	cfg.Collector.CycleSleep = Duration{10 * time.Millisecond}
	cfg.Collector.HTTPTimeout = Duration{5 * time.Second}
	cfg.Collector.SiteMaxFails = 3
	cfg.Collector.SiteCooldown = Duration{time.Minute}
	cfg.Collector.FetchWorkers = 1
	col, err := NewCollector(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	// Keep the source fetched once, then not due for an hour; the loop's
	// 10ms sleep must not re-fetch it, while a wake forces an emergency pass.
	col.stats.SetBaseInterval(time.Hour)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	out := make(chan Candidate, 8)
	wake := make(chan struct{}, 1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		col.Run(ctx, out, wake)
	}()

	waitHits := func(want int64) {
		t.Helper()
		deadline := time.Now().Add(3 * time.Second)
		for hits.Load() < want {
			if time.Now().After(deadline) {
				t.Fatalf("server hits = %d, want %d", hits.Load(), want)
			}
			time.Sleep(5 * time.Millisecond)
		}
	}
	waitHits(1)
	time.Sleep(120 * time.Millisecond)
	if got := hits.Load(); got != 1 {
		t.Fatalf("not-due source was re-fetched: hits = %d, want 1", got)
	}
	wake <- struct{}{}
	waitHits(2)
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not return after cancel")
	}
	if _, err := os.Stat(cfg.Collector.StateFile); err != nil {
		t.Fatalf("state file not saved: %v", err)
	}
}

// A panicking cycle must cost that cycle, not the collector: Run's per-cycle
// RecoverPanic is what keeps the only producer of fresh candidates alive when
// something inside a cycle blows up. Without it the collector dies silently
// and the queue starves over days.
//
// The panic source is a stand-in: a negative fetch_workers panics at
// make(chan) before any site is touched, so the test stays network-free while
// exercising the real recover site (the cycle closure in Run).
func TestCollectorRunSurvivesPanickingCycle(t *testing.T) {
	sites := filepath.Join(t.TempDir(), "sites.txt")
	if err := os.WriteFile(sites, []byte("https://example.org/list.html\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	cfg := &Config{}
	cfg.Collector.SitesFile = sites
	cfg.Collector.CycleSleep = Duration{5 * time.Millisecond}
	cfg.Collector.SiteMaxFails = 3
	cfg.Collector.SiteCooldown = Duration{time.Minute}
	cfg.Collector.FetchWorkers = -1 // panics inside the cycle body

	col, err := NewCollector(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}

	before := Stats.RecoverPanics.Load()
	out := make(chan Candidate, 4)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		col.Run(ctx, out, nil)
	}()

	time.Sleep(200 * time.Millisecond) // many panicking cycles at 5ms
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not return after cancel")
	}

	if n := Stats.RecoverPanics.Load() - before; n < 2 {
		t.Fatalf("RecoverPanics delta = %d, want >= 2: the first panicking cycle must not kill the loop", n)
	}
}

// provenTestBucket builds n proxies with fresh validation proof and returns
// the bucket plus the proxies so tests can evict/remove them.
func provenTestBucket(t *testing.T, n int) (*Bucket, []*Proxy) {
	t.Helper()
	b := NewBucket(1000)
	ps := make([]*Proxy, 0, n)
	for i := 0; i < n; i++ {
		p := &Proxy{Schema: "http", Host: "192.0.2.9", Port: 31000 + i, meta: &ProxyMeta{}}
		p.keyCache = p.URL()
		p.MarkAlive(time.Millisecond)
		if !b.Add(p) {
			t.Fatalf("failed to add proven proxy %d", i)
		}
		ps = append(ps, p)
	}
	if got := b.ProvenCount(); got != n {
		t.Fatalf("ProvenCount = %d, want %d", got, n)
	}
	return b, ps
}

// At/above proven_high_water the SLO intake controller archives plain
// candidates to the persisted pool (the IP is kept, not discarded) and stops
// spending checker budget on them; encrypted candidates keep flowing for the
// stable slice. Dropping below proven_low_water resumes plain intake.
func TestEmitSLOGateArchivesPlainAndKeepsEncrypted(t *testing.T) {
	b, proved := provenTestBucket(t, 2)
	cp := newTestPool(t)
	cfg := &Config{}
	cfg.Collector.ProvenLowWater = 1
	cfg.Collector.ProvenHighWater = 2
	c := &Collector{cfg: cfg, bucket: b, pool: cp, seen: make(map[string]time.Time)}

	before := Stats.CollectorIntakeDeferred.Load()
	out := make(chan Candidate, 4)
	cands := []Candidate{
		{Host: "192.0.2.50", Port: 8080, Schema: "http"},
		{Host: "192.0.2.51", Port: 8443, Schema: "vless"},
	}
	if n := c.emit(context.Background(), "http://site.example/", cands, out); n != 1 {
		t.Fatalf("emit = %d, want 1 (only encrypted)", n)
	}
	if len(out) != 1 {
		t.Fatalf("channel got %d candidates, want 1", len(out))
	}
	if got := (<-out).Schema; got != "vless" {
		t.Fatalf("emitted schema = %q, want vless", got)
	}
	if cp.Len() != 1 {
		t.Fatalf("pool Len = %d, want 1 archived plain candidate", cp.Len())
	}
	if delta := Stats.CollectorIntakeDeferred.Load() - before; delta != 1 {
		t.Fatalf("collector_intake_deferred delta = %d, want 1", delta)
	}
	if !c.intakeSaturated {
		t.Fatal("intake must be latched saturated at high water")
	}
	// Hysteresis: dropping to low water clears the latch.
	if !b.Remove(proved[0]) {
		t.Fatal("failed to remove proven proxy")
	}
	if got := b.ProvenCount(); got != 1 {
		t.Fatalf("ProvenCount after remove = %d, want 1", got)
	}
	if c.intakeIsSaturated() {
		t.Fatal("saturated must clear at/below low water")
	}
	// With the latch cleared, a plain candidate flows to the checker again.
	out2 := make(chan Candidate, 4)
	if n := c.emit(context.Background(), "http://site.example/", []Candidate{{Host: "192.0.2.52", Port: 8080, Schema: "http"}}, out2); n != 1 {
		t.Fatalf("resumed emit = %d, want 1", n)
	}
}

// With plain intake open, a resumed cycle must not dump its whole list into
// the checker channel: once the channel holds its plain share of the
// capacity, the rest is archived to the persisted pool instead of blocking.
func TestEmitPlainBacklogArchivesInsteadOfBlocking(t *testing.T) {
	b, _ := provenTestBucket(t, 1)
	cp := newTestPool(t)
	cfg := &Config{}
	cfg.Collector.ProvenLowWater = 5
	cfg.Collector.ProvenHighWater = 10
	c := &Collector{cfg: cfg, bucket: b, pool: cp, seen: make(map[string]time.Time)}

	out := make(chan Candidate, 64) // plain backlog limit = 64/8 = 8
	cands := make([]Candidate, 20)
	for i := range cands {
		cands[i] = Candidate{Host: "192.0.2.60", Port: 9000 + i, Schema: "http"}
	}
	before := Stats.CollectorIntakeDeferred.Load()
	if n := c.emit(context.Background(), "http://fast.test/", cands, out); n != 8 {
		t.Fatalf("emit = %d, want 8 (channel plain backlog limit)", n)
	}
	if len(out) != 8 {
		t.Fatalf("channel got %d candidates, want 8", len(out))
	}
	if cp.Len() != 12 {
		t.Fatalf("pool Len = %d, want 12 archived plain candidates", cp.Len())
	}
	if delta := Stats.CollectorIntakeDeferred.Load() - before; delta != 12 {
		t.Fatalf("collector_intake_deferred delta = %d, want 12", delta)
	}
}

// When plain intake is paused at high water and proven then drops below low
// water mid-stream, the SLO latch re-evaluates at each plainRecheckBatch and
// plain candidates start flowing to the checker channel again instead of being
// archived to the pool. This is the burst-resume bound: a resumed cycle must
// not dump its whole list past high water, and once below low water it must
// not keep archiving.
func TestEmitResumeAtLowWaterAdmitsPlainAgain(t *testing.T) {
	b, proved := provenTestBucket(t, 5)
	cp := newTestPool(t)
	cfg := &Config{}
	cfg.Collector.ProvenLowWater = 2
	cfg.Collector.ProvenHighWater = 5
	c := &Collector{cfg: cfg, bucket: b, pool: cp, seen: make(map[string]time.Time)}

	// Phase 1: at high water, plain intake is paused — every plain candidate
	// is archived to the pool, nothing enters the channel.
	out1 := make(chan Candidate, 4)
	cands1 := make([]Candidate, 5)
	for i := range cands1 {
		cands1[i] = Candidate{Host: "192.0.2.70", Port: 9000 + i, Schema: "http"}
	}
	if n := c.emit(context.Background(), "http://site1/", cands1, out1); n != 0 {
		t.Fatalf("phase 1 emit = %d, want 0 (paused: all plain archived)", n)
	}
	if cp.Len() != 5 {
		t.Fatalf("phase 1 pool Len = %d, want 5 archived", cp.Len())
	}
	if !c.intakeSaturated {
		t.Fatal("phase 1: intake must be latched saturated at high water")
	}

	// Drop below low water: remove 4 of 5 proven.
	for i := 0; i < 4; i++ {
		b.Remove(proved[i])
	}
	if got := b.ProvenCount(); got != 1 {
		t.Fatalf("ProvenCount = %d, want 1", got)
	}
	if c.intakeIsSaturated() {
		t.Fatal("phase 2: saturated must clear at/below low water")
	}

	// Phase 2: plain intake open again, channel empty — plain candidates flow
	// to the checker instead of being archived. Channel cap 64 → plainBacklog 8,
	// so all 3 fit.
	out2 := make(chan Candidate, 64)
	cands2 := make([]Candidate, 3)
	for i := range cands2 {
		cands2[i] = Candidate{Host: "192.0.2.80", Port: 9000 + i, Schema: "http"}
	}
	if n := c.emit(context.Background(), "http://site2/", cands2, out2); n != 3 {
		t.Fatalf("phase 2 emit = %d, want 3 (plain intake open)", n)
	}
	if cp.Len() != 5 {
		t.Fatalf("phase 2 pool Len = %d, want 5 (unchanged, nothing archived)", cp.Len())
	}
}

// While the latch is paused below high water a deterministic trickle of plain
// candidates (plain_intake_trickle_percent) is admitted so a long pause between
// low and high water does not starve the serving tier; at/above high water the
// pause stays total for plain candidates.
func TestEmitPausedTrickleAdmitsFraction(t *testing.T) {
	b, proved := provenTestBucket(t, 5)
	cp := newTestPool(t)
	cfg := &Config{}
	cfg.Collector.ProvenLowWater = 2
	cfg.Collector.ProvenHighWater = 5
	cfg.Collector.PlainIntakeTricklePercent = 15
	c := &Collector{cfg: cfg, bucket: b, pool: cp, seen: make(map[string]time.Time)}
	if !c.intakeIsSaturated() {
		t.Fatal("bucket at high water must latch saturated")
	}
	// Step into the paused band (below high, above low) without clearing the latch.
	if !b.Remove(proved[0]) {
		t.Fatal("failed to remove a proven proxy")
	}
	if got := b.ProvenCount(); got != 4 {
		t.Fatalf("ProvenCount = %d, want 4", got)
	}
	if !c.intakeIsSaturated() {
		t.Fatal("latch must stay saturated between low and high water")
	}
	out := make(chan Candidate, 1000)
	cands := make([]Candidate, 100)
	for i := range cands {
		cands[i] = Candidate{Host: "192.0.2.100", Port: 10000 + i, Schema: "http"}
	}
	if n := c.emit(context.Background(), "http://trickle.test/", cands, out); n != 15 {
		t.Fatalf("paused trickle emit = %d, want 15 of 100", n)
	}
	if len(out) != 15 {
		t.Fatalf("channel got %d candidates, want 15", len(out))
	}
	if cp.Len() != 85 {
		t.Fatalf("pool Len = %d, want 85 archived", cp.Len())
	}

	// At/above high water the pause is total: no trickle even when configured.
	b2, _ := provenTestBucket(t, 5)
	cp2 := newTestPool(t)
	c2 := &Collector{cfg: cfg, bucket: b2, pool: cp2, seen: make(map[string]time.Time)}
	if !c2.intakeIsSaturated() {
		t.Fatal("bucket at high water must latch saturated")
	}
	out2 := make(chan Candidate, 1000)
	cands2 := make([]Candidate, 20)
	for i := range cands2 {
		cands2[i] = Candidate{Host: "192.0.2.101", Port: 11000 + i, Schema: "http"}
	}
	if n := c2.emit(context.Background(), "http://high.test/", cands2, out2); n != 0 {
		t.Fatalf("at high water emit = %d, want 0 (total pause)", n)
	}
	if cp2.Len() != 20 {
		t.Fatalf("pool Len = %d, want all 20 archived", cp2.Len())
	}
}

// A low-yield source is capped to low_yield_candidates_per_site per cycle
// instead of the global max_candidates_per_site.
func TestEmitLowYieldCandidateCap(t *testing.T) {
	const site = "http://low-yield.example/"
	r := NewSiteRegistry(3, time.Minute)
	r.recordFetchKind(site, true, 0, 0, true, "", 0, 0, "200 0 cands", "", 0)
	cfg := &Config{}
	cfg.Collector.MaxCandidatesPerSite = 10
	cfg.Collector.LowYieldCandidatesPerSite = 2
	c := &Collector{cfg: cfg, stats: r, seen: make(map[string]time.Time)}
	out := make(chan Candidate, 10)
	cands := make([]Candidate, 5)
	for i := range cands {
		cands[i] = Candidate{Host: "192.0.2.90", Port: 9000 + i, Schema: "http"}
	}
	if n := c.emit(context.Background(), site, cands, out); n != 2 {
		t.Fatalf("low-yield emit = %d, want 2 (low-yield cap)", n)
	}
}

// via-proxy attempts that failed on the proxy itself must not charge their
// status class or Retry-After to the target source; target-side answers still
// feed the aggregate classification.
func TestNoteViaFailureIgnoresProxyFault(t *testing.T) {
	var kinds []failKind
	var retry time.Duration
	noteViaFailure(fetchResult{proxyFault: true, kind: failKindBlocked, retryAfter: time.Hour}, &kinds, &retry)
	if len(kinds) != 0 || retry != 0 {
		t.Fatalf("proxy fault polluted source classification: kinds=%v retry=%v", kinds, retry)
	}
	noteViaFailure(fetchResult{kind: failKindCaptcha}, &kinds, &retry)
	noteViaFailure(fetchResult{kind: failKindRateLimited, retryAfter: 2 * time.Minute}, &kinds, &retry)
	if len(kinds) != 2 || kinds[0] != failKindCaptcha || kinds[1] != failKindRateLimited || retry != 2*time.Minute {
		t.Fatalf("target-side answers not aggregated: kinds=%v retry=%v", kinds, retry)
	}
}

// Below low water (or with no bucket in tests) plain intake is open from the
// first call: the controller only latches at high water.
func TestEmitIntakeOpenBelowLowWater(t *testing.T) {
	b, _ := provenTestBucket(t, 1)
	cfg := &Config{}
	cfg.Collector.ProvenLowWater = 1
	cfg.Collector.ProvenHighWater = 2
	c := &Collector{cfg: cfg, bucket: b, seen: make(map[string]time.Time)}
	out := make(chan Candidate, 2)
	if n := c.emit(context.Background(), "http://site.example/", []Candidate{{Host: "192.0.2.53", Port: 8080, Schema: "http"}}, out); n != 1 {
		t.Fatalf("emit below low water = %d, want 1", n)
	}
	if c.intakeSaturated {
		t.Fatal("intake must stay open below high water")
	}
}

// An excluded source is skipped before any HTTP request, even on a forced
// wake; only the admin reset or the exclusion window expiring revives it.
func TestFetchSkipsExcludedSource(t *testing.T) {
	r := NewSiteRegistry(3, time.Minute)
	r.SetFailurePolicy(time.Hour, time.Hour, 1)
	const site = "http://dead.example/"
	r.recordFetchKind(site, false, 0, 0, true, "", 0, 0, "status 404", failKindNotFound, 0)
	if !r.Excluded(site) {
		t.Fatal("test setup: source must be excluded")
	}
	c := &Collector{cfg: &Config{}, stats: r, seen: make(map[string]time.Time)}
	if n := c.fetch(context.Background(), site, make(chan Candidate, 1)); n != 0 {
		t.Fatalf("excluded fetch returned %d, want 0", n)
	}
}

// extractHTTP classifies failures for the source policy: 404 is not_found,
// an anti-bot page is captcha, and Retry-After is parsed with the park cap.
func TestExtractHTTPClassifiesFailures(t *testing.T) {
	cfg := &Config{}
	cfg.Collector.SiteParkDuration = Duration{time.Hour}
	c := &Collector{cfg: cfg, stats: NewSiteRegistry(3, time.Minute), client: &http.Client{Timeout: 5 * time.Second}}

	notFound := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "gone", http.StatusNotFound)
	}))
	defer notFound.Close()
	if r := c.extractHTTP(context.Background(), notFound.URL); r.kind != failKindNotFound {
		t.Fatalf("404 kind = %q, want %q", r.kind, failKindNotFound)
	}

	captcha := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(strings.Repeat("x", 600) + " please solve the captcha"))
	}))
	defer captcha.Close()
	if r := c.extractHTTP(context.Background(), captcha.URL); r.kind != failKindCaptcha {
		t.Fatalf("captcha kind = %q, want %q", r.kind, failKindCaptcha)
	}

	if got := c.retryAfterHint("120"); got != 2*time.Minute {
		t.Fatalf("retryAfterHint(120) = %v, want 2m", got)
	}
	if got := c.retryAfterHint("999999"); got != time.Hour {
		t.Fatalf("retryAfterHint cap = %v, want park duration 1h", got)
	}
}

// A raw proxy/config list served as text/plain sometimes contains words like
// "captcha" or a hostname like "hcaptcha.com". Treating that as an anti-bot
// page parked healthy sources for 24h; captcha classification must be limited
// to HTML responses.
func TestCaptchaClassifierRequiresHTML(t *testing.T) {
	htmlCases := []struct {
		ct, body, note string
		want           bool
	}{
		{"text/html; charset=utf-8", "<html>please solve the captcha</html>", "html captcha", true},
		{"text/html", "<html><script src='/cdn-cgi/challenge-platform/scripts/jsd/main.js'></script></html>", "html cf challenge", true},
		{"TEXT/HTML", "<html>captcha</html>", "uppercase ct", true},
		{"", "<!doctype html><html>captcha</html>", "empty ct html sniff", true},
		{"application/xhtml+xml", "<html>captcha</html>", "xhtml", true},
		{"", "captcha host:port list", "empty ct plain body", false},
		{"text/plain; charset=utf-8", "captcha host:port list", "plain captcha", false},
		{"text/css", "captcha", "css", false},
		{"application/json", `{"note":"hcaptcha.com"}`, "json", false},
	}
	for _, tc := range htmlCases {
		if got := isHTMLResponse(tc.ct, []byte(tc.body)); got != tc.want {
			t.Errorf("%s: isHTMLResponse(%q, %q) = %v, want %v", tc.note, tc.ct, tc.body, got, tc.want)
		}
	}

	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		body := "# gemini answers 404 to captcha-flagged ones\n" +
			"vless://00000000-0000-0000-0000-000000000000@sni.example:443?sni=hcaptcha.com#001\n" +
			strings.Repeat("# filler\n", 100)
		_, _ = w.Write([]byte(body))
	}))
	defer plain.Close()
	ext, err := NewExtractor(nil)
	if err != nil {
		t.Fatal(err)
	}
	c := &Collector{cfg: &Config{}, ext: ext, stats: NewSiteRegistry(3, time.Minute), client: &http.Client{Timeout: 5 * time.Second}}
	if r := c.extractHTTP(context.Background(), plain.URL); r.kind == failKindCaptcha {
		t.Fatalf("text/plain list with captcha/hcaptcha text classified as captcha: %+v", r)
	}
}

func TestAggregateFailKind(t *testing.T) {
	cases := []struct {
		name   string
		direct failKind
		via    []failKind
		want   failKind
	}{
		{"direct 404 wins", failKindNotFound, []failKind{failKindNetwork}, failKindNotFound},
		{"captcha via proxy", failKindNetwork, []failKind{failKindCaptcha}, failKindCaptcha},
		{"all network", failKindNetwork, []failKind{failKindNetwork}, failKindNetwork},
		{"via 404", failKindOther, []failKind{failKindNotFound}, failKindNotFound},
		{"rate limit", failKindRateLimited, []failKind{failKindNetwork}, failKindRateLimited},
		{"blocked", failKindBlocked, nil, failKindBlocked},
		{"other", failKindOther, nil, failKindOther},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := aggregateFailKind(tc.direct, tc.via); got != tc.want {
				t.Fatalf("aggregateFailKind(%q, %v) = %q, want %q", tc.direct, tc.via, got, tc.want)
			}
		})
	}
	if got := statusFailKind(http.StatusNotFound); got != failKindNotFound {
		t.Errorf("404 kind = %q", got)
	}
	if got := statusFailKind(http.StatusTooManyRequests); got != failKindRateLimited {
		t.Errorf("429 kind = %q", got)
	}
	if got := statusFailKind(http.StatusServiceUnavailable); got != failKindRateLimited {
		t.Errorf("503 kind = %q, want rate_limited (Retry-After aware)", got)
	}
	if got := statusFailKind(http.StatusForbidden); got != failKindBlocked {
		t.Errorf("403 kind = %q", got)
	}
	if got := statusFailKind(http.StatusBadGateway); got != failKindNetwork {
		t.Errorf("502 kind = %q", got)
	}
}
