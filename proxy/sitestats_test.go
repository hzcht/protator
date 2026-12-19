package proxy

import (
	"path/filepath"
	"testing"
	"time"
)

func TestSiteRegistryRecordAndCooldown(t *testing.T) {
	r := NewSiteRegistry(2, time.Minute)
	const url = "http://a.example/list"

	if cooled := r.Failed(url); cooled {
		t.Fatal("an unknown site must not be in cooldown")
	}

	r.Record(url, true, 10, 4, "200")
	s := r.Site(url)
	if s == nil {
		t.Fatal("Record must create the site")
	}
	if s.Total != 4 || s.Found != 10 || s.Cycles != 1 || !s.OK {
		t.Fatalf("after a good cycle: %+v", s)
	}
	if s.LastOK.IsZero() {
		t.Error("a good cycle must stamp LastOK")
	}

	// The first failure is below the limit: remembered, but not cooling.
	if armed := r.Record(url, false, 0, 0, "500"); armed {
		t.Error("one failure must not arm the cooldown")
	}
	if r.Failed(url) {
		t.Error("one failure must not cool the site down")
	}

	// The second one reaches the limit and arms it.
	if armed := r.Record(url, false, 0, 0, "500"); !armed {
		t.Error("reaching the fail limit must arm the cooldown")
	}
	if !r.Failed(url) {
		t.Error("the site must be in cooldown")
	}
	if s = r.Site(url); s.Fails != 2 {
		t.Errorf("Fails = %d, want 2", s.Fails)
	}

	// A success clears it.
	r.Record(url, true, 3, 3, "200")
	if r.Failed(url) {
		t.Error("a success must clear the cooldown")
	}
}

func TestSiteRegistryPersistsFingerprintsAndSchedule(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sites.idx")
	r := NewSiteRegistry(3, time.Minute)
	r.SetBaseInterval(10 * time.Minute)
	const url = "http://persist.example/list"
	r.RecordFetch(url, true, 5, 2, true, "bodyhash", 42, 5, "200")
	r.SetAlive(map[string]int{url: 2})
	r.UpdateValidators(url, `"v1"`, "Mon, 01 Jan 2026 00:00:00 GMT")
	want := r.Site(url)
	if want == nil || want.NextDue.IsZero() {
		t.Fatalf("record did not stamp schedule: %+v", want)
	}
	if err := r.Save(path); err != nil {
		t.Fatalf("Save: %v", err)
	}

	gotReg := NewSiteRegistry(3, time.Minute)
	if err := gotReg.Load(path); err != nil {
		t.Fatalf("Load: %v", err)
	}
	got := gotReg.Site(url)
	if got == nil {
		t.Fatal("Load lost the source")
	}
	if got.BodyHash != "bodyhash" || got.CandHash != 42 || got.CandCount != 5 ||
		got.ETag != `"v1"` || got.LastModified == "" || got.Cycles != 1 ||
		got.Total != 2 || got.Found != 5 || got.Emitted != 2 ||
		got.WinEmitted != 2 || got.WinLive != 2 || got.WinCycles != 1 ||
		got.LastLive.IsZero() {
		t.Fatalf("loaded stat mismatch: %+v", got)
	}
	if !got.NextDue.Equal(want.NextDue) {
		t.Fatalf("NextDue = %v, want %v", got.NextDue, want.NextDue)
	}

	// Unknown/removed sources are pruned; missing state is not an error.
	gotReg.Track([]string{"http://other.example/"})
	gotReg.Prune([]string{"http://other.example/"})
	if gotReg.Site(url) != nil {
		t.Fatal("Prune kept a source outside sites.txt")
	}
	if err := gotReg.Load(filepath.Join(t.TempDir(), "missing.idx")); err != nil {
		t.Fatalf("missing state must not be an error: %v", err)
	}
}

func TestSiteRegistryExtractorChangeInvalidatesFingerprints(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sites.idx")
	const url = "http://extractor.example/list"

	r := NewSiteRegistry(3, time.Minute)
	r.SetBaseInterval(10 * time.Minute)
	r.SetExtractorFingerprint("extractor-v1")
	r.RecordFetch(url, true, 5, 2, false, "bodyhash", 42, 5, "200")
	r.UpdateValidators(url, `"v1"`, "Mon, 01 Jan 2026 00:00:00 GMT")
	if err := r.Save(path); err != nil {
		t.Fatalf("Save: %v", err)
	}

	// Same extractor: every persisted field survives.
	same := NewSiteRegistry(3, time.Minute)
	same.SetExtractorFingerprint("extractor-v1")
	if err := same.Load(path); err != nil {
		t.Fatalf("Load same: %v", err)
	}
	if s := same.Site(url); s == nil || s.BodyHash != "bodyhash" || s.CandHash != 42 ||
		s.CandCount != 5 || s.ETag != `"v1"` || s.LastModified == "" || s.Unchanged == 0 ||
		s.NextDue.IsZero() {
		t.Fatalf("same extractor changed persisted state: %+v", s)
	}

	// New extractor behavior: content fingerprints and validators are dropped,
	// the source is due now, and quality/lifetime telemetry stays.
	changed := NewSiteRegistry(3, time.Minute)
	changed.SetExtractorFingerprint("extractor-v2")
	if err := changed.Load(path); err != nil {
		t.Fatalf("Load changed: %v", err)
	}
	s := changed.Site(url)
	if s == nil {
		t.Fatal("Load lost the source")
	}
	if s.BodyHash != "" || s.CandHash != 0 || s.CandCount != 0 || s.ETag != "" ||
		s.LastModified != "" || s.Unchanged != 0 || !s.NextDue.IsZero() || !s.LastChange.IsZero() {
		t.Fatalf("extractor change did not clear content state: %+v", s)
	}
	if !s.OK || s.Cycles != 1 || s.Found != 5 || s.Emitted != 2 || s.Total != 2 ||
		s.WinEmitted != 2 || s.WinCycles != 1 || s.LastOK.IsZero() {
		t.Fatalf("extractor change lost telemetry: %+v", s)
	}

	// A pre-fingerprint state file (no extractor field) is also stale.
	legacyPath := filepath.Join(t.TempDir(), "legacy.idx")
	legacy := NewSiteRegistry(3, time.Minute)
	legacy.RecordFetch(url, true, 5, 2, true, "bodyhash", 42, 5, "200")
	if err := legacy.Save(legacyPath); err != nil {
		t.Fatalf("Save legacy: %v", err)
	}
	upgraded := NewSiteRegistry(3, time.Minute)
	upgraded.SetExtractorFingerprint("extractor-v1")
	if err := upgraded.Load(legacyPath); err != nil {
		t.Fatalf("Load legacy: %v", err)
	}
	if s := upgraded.Site(url); s == nil || s.BodyHash != "" || s.CandHash != 0 || !s.NextDue.IsZero() {
		t.Fatalf("legacy state without extractor fingerprint survived: %+v", s)
	}
}

func TestSiteRegistryDueBackoffAndOrder(t *testing.T) {
	r := NewSiteRegistry(3, time.Minute)
	now := time.Date(2026, 12, 19, 0, 0, 0, 0, time.UTC)
	r.clock = func() time.Time { return now }
	const base = 10 * time.Minute
	r.SetBaseInterval(base)
	a, b, c := "http://a.example/", "http://b.example/", "http://c.example/"
	if due := r.Due([]string{a, b, c}, now); len(due) != 3 {
		t.Fatalf("fresh sources due = %v, want all 3", due)
	}
	r.RecordFetch(a, true, 1, 1, true, "h1", 1, 1, "200")
	r.RecordFetch(b, true, 1, 0, false, "h2", 2, 1, "unchanged")
	r.RecordFetch(c, true, 1, 1, true, "h3", 3, 1, "200")

	if due := r.Due([]string{a, b, c}, now); len(due) != 0 {
		t.Fatalf("sources fetched just now must not be due: %v", due)
	}
	sa, sb := r.Site(a), r.Site(b)
	if !sa.NextDue.Equal(now.Add(base)) {
		t.Fatalf("changed source NextDue = %v, want %v", sa.NextDue, now.Add(base))
	}
	// b emitted nothing, so it is low-yield (4x) and unchanged (2x): 8x base.
	if !sb.NextDue.Equal(now.Add(8 * base)) {
		t.Fatalf("unchanged zero-yield NextDue = %v, want %v", sb.NextDue, now.Add(8*base))
	}
	// At 3x base only the changed sources are due; b is still backing off.
	if due := r.Due([]string{a, b, c}, now.Add(3*base)); len(due) != 2 {
		t.Fatalf("mid-cycle due = %v, want a and c", due)
	}
	// Once all are overdue, the unchanged zero-yield source sorts last.
	due := r.Due([]string{a, b, c}, now.Add(9*base))
	if len(due) != 3 || due[len(due)-1] != b {
		t.Fatalf("overdue order = %v, want %s last", due, b)
	}
}

func TestSiteRegistryQualityBands(t *testing.T) {
	r := NewSiteRegistry(3, time.Minute)
	now := time.Date(2026, 12, 19, 0, 0, 0, 0, time.UTC)
	r.clock = func() time.Time { return now }
	r.SetBaseInterval(10 * time.Minute)

	const (
		productive = "http://productive.example/"
		exploring  = "http://exploring.example/"
		lowYield   = "http://low.example/"
		failing    = "http://failing.example/"
		cooling    = "http://cooling.example/"
		untried    = "http://untried.example/"
	)
	r.RecordFetch(productive, true, 2, 2, true, "p", 1, 2, "200")
	r.SetAlive(map[string]int{productive: 1})
	r.RecordFetch(exploring, true, 5, 5, true, "e", 2, 5, "200") // trial running
	r.RecordFetch(lowYield, true, 0, 0, true, "l", 0, 0, "200")  // proven, nothing emitted
	r.RecordFetch(failing, false, 0, 0, false, "", 0, 0, "500")
	for i := 0; i < 3; i++ {
		r.RecordFetch(cooling, false, 0, 0, false, "", 0, 0, "500")
	}

	got := r.Order([]string{cooling, failing, lowYield, exploring, untried, productive})
	if got[0] != productive {
		t.Fatalf("productive source not first: %v", got)
	}
	// Untried and trial-running sources share the exploration band.
	if (got[1] != untried && got[1] != exploring) || (got[2] != untried && got[2] != exploring) {
		t.Fatalf("exploration band = %v, want %s and %s", got[1:3], untried, exploring)
	}
	if got[3] != lowYield {
		t.Fatalf("low-yield proven must sink below exploration: %v", got)
	}
	if got[4] != failing || got[5] != cooling {
		t.Fatalf("failing/cooling must be last: %v", got)
	}
}

func TestSiteRegistryTrialExpiryAndLiveRecovery(t *testing.T) {
	r := NewSiteRegistry(3, time.Minute)
	now := time.Date(2026, 12, 19, 0, 0, 0, 0, time.UTC)
	r.clock = func() time.Time { return now }
	const url = "http://trial.example/"
	band := func() int64 {
		r.mu.Lock()
		defer r.mu.Unlock()
		return r.scoreBandLocked(r.stats[url], now)
	}

	r.RecordFetch(url, true, 50, 50, true, "b1", 1, 50, "200")
	if got := band(); got != bandUnproven {
		t.Fatalf("fresh emission band = %d, want exploration (%d)", got, bandUnproven)
	}
	now = now.Add(sourceTrialWindow + time.Minute)
	if got := band(); got != bandLowYield {
		t.Fatalf("expired trial band = %d, want low-yield (%d)", got, bandLowYield)
	}
	// First live pass is an immediate recovery.
	r.SetAlive(map[string]int{url: 1})
	if got := band(); got != bandProductive {
		t.Fatalf("after live pass band = %d, want productive (%d)", got, bandProductive)
	}
	if s := r.Site(url); !s.EmitSince.IsZero() {
		t.Fatalf("live pass did not clear trial: EmitSince=%v", s.EmitSince)
	}
}

func TestSiteRegistryDeadBurstDemotesEarlyAndLiveRecovers(t *testing.T) {
	r := NewSiteRegistry(3, time.Minute)
	now := time.Date(2026, 12, 19, 0, 0, 0, 0, time.UTC)
	r.clock = func() time.Time { return now }
	r.SetBaseInterval(10 * time.Minute)
	const url = "http://dead.example/"
	band := func() int64 {
		r.mu.Lock()
		defer r.mu.Unlock()
		return r.scoreBandLocked(r.stats[url], now)
	}

	r.RecordFetch(url, true, sourceDeadBurst, sourceDeadBurst, true, "b1", 1, sourceDeadBurst, "200")
	now = now.Add(sourceDeadGrace + 5*time.Minute)
	if got := band(); got != bandLowYield {
		t.Fatalf("dead burst band = %d, want low-yield (%d)", got, bandLowYield)
	}
	// Another zero-live emission must not reset the trial clock; low-yield
	// sources are polled 4x less often.
	r.RecordFetch(url, true, sourceDeadBurst, sourceDeadBurst, true, "b2", 2, sourceDeadBurst, "200")
	if s := r.Site(url); s.NextDue.Sub(now) != 4*10*time.Minute {
		t.Fatalf("low-yield NextDue delta = %v, want %v", s.NextDue.Sub(now), 4*10*time.Minute)
	}
	// A live pass recovers the band and pulls the idle schedule back to base.
	now = now.Add(time.Minute)
	r.SetAlive(map[string]int{url: 1})
	if got := band(); got != bandProductive {
		t.Fatalf("after live pass band = %d, want productive (%d)", got, bandProductive)
	}
	if s := r.Site(url); s.NextDue.Sub(now) != 10*time.Minute {
		t.Fatalf("recovered NextDue delta = %v, want %v", s.NextDue.Sub(now), 10*time.Minute)
	}
}

func TestSiteRegistryProbeOutageFreezesDemotion(t *testing.T) {
	r := NewSiteRegistry(3, time.Minute)
	now := time.Date(2026, 12, 19, 0, 0, 0, 0, time.UTC)
	r.clock = func() time.Time { return now }
	const url = "http://outage.example/"
	band := func() int64 {
		r.mu.Lock()
		defer r.mu.Unlock()
		return r.scoreBandLocked(r.stats[url], now)
	}

	r.RecordFetch(url, true, 10, 10, true, "b", 1, 10, "200")
	r.SetProbeOutage(true)
	now = now.Add(sourceTrialWindow + 2*time.Hour)
	if got := band(); got != bandUnproven {
		t.Fatalf("outage demoted a proven source: band=%d", got)
	}
	r.SetProbeOutage(false)
	// Outage time was neutral: the trial has not aged.
	if got := band(); got != bandUnproven {
		t.Fatalf("recovery after outage demoted immediately: band=%d", got)
	}
	now = now.Add(sourceTrialWindow + time.Minute)
	if got := band(); got != bandLowYield {
		t.Fatalf("trial did not expire after the outage: band=%d", got)
	}
}

func TestSiteRegistryCooldownExpires(t *testing.T) {
	r := NewSiteRegistry(1, 20*time.Millisecond)
	const url = "http://b.example/list"
	r.Record(url, false, 0, 0, "boom")
	if !r.Failed(url) {
		t.Fatal("site should be cooling")
	}
	time.Sleep(30 * time.Millisecond)
	if r.Failed(url) {
		t.Error("the cooldown must lapse on its own")
	}
	s := r.Site(url)
	if !s.CoolUntil.IsZero() {
		t.Errorf("an expired cooldown must be cleared, got %v", s.CoolUntil)
	}
	// The streak decays with the cooldown: otherwise Fails stays at/over the
	// limit forever and the very next failure re-arms a full cooldown.
	if s.Fails != 0 {
		t.Errorf("Fails = %d after the cooldown lapsed, want 0", s.Fails)
	}
}

func TestSiteRegistryOrderPrefersProduct(t *testing.T) {
	r := NewSiteRegistry(3, time.Minute)
	good := "http://good.example/"
	plain := "http://plain.example/"
	dead := "http://dead.example/"

	r.Record(good, true, 100, 90, "200")
	r.Record(good, true, 100, 90, "200")
	r.Record(plain, true, 100, 1, "200")
	r.Record(dead, false, 0, 0, "500")
	r.SetAlive(map[string]int{good: 12, plain: 1})

	got := r.Order([]string{dead, plain, good, "http://untried.example/"})
	if len(got) != 4 {
		t.Fatalf("Order dropped sites: %v", got)
	}
	// Proven-good first, then the untried one, then the two weak sources.
	if got[0] != good {
		t.Errorf("best source not first: %v", got)
	}
	if got[1] != plain && got[1] != "http://untried.example/" {
		t.Errorf("second slot = %q, want a source with a real yield", got[1])
	}
	if got[3] != dead {
		t.Errorf("a failing source outranked the others: %v", got)
	}
	// Rotation: the untried source must not be pinned to a fixed slot.
	first := r.Order([]string{dead, plain, good, "http://untried.example/"})
	if first[1] == got[1] && first[2] == got[2] {
		t.Logf("unproven jitter repeated: %v", first)
	}
}

func TestSiteRegistryTrackKeepsListComplete(t *testing.T) {
	r := NewSiteRegistry(3, time.Minute)
	sites := []string{"http://a/", "http://b/", "  ", "http://a/"}
	r.Track(sites)
	if n := len(r.Snapshot()); n != 2 {
		t.Fatalf("tracked %d sites, want 2 (comments/blank/duplicates dropped)", n)
	}
}

func TestSiteRegistryTrackIsBounded(t *testing.T) {
	r := NewSiteRegistry(3, time.Minute)
	sites := make([]string, 0, maxTrackedSites+500)
	for i := 0; i < maxTrackedSites+500; i++ {
		sites = append(sites, "http://s"+itoa(i)+".example/")
	}
	r.Track(sites)
	// Bounded memory: the registry must not track one entry per URL forever.
	if n := len(r.Snapshot()); n > maxTrackedSites {
		t.Fatalf("tracked %d sites, want at most %d", n, maxTrackedSites)
	}
	// Order must still return every URL it was given, tracked or not.
	if n := len(r.Order(sites)); n != len(sites) {
		t.Fatalf("Order returned %d sites, want %d", n, len(sites))
	}
}

func TestBucketSourceCounts(t *testing.T) {
	b := NewBucket(10)
	add := func(s, host string, port int) *Proxy {
		p := &Proxy{Schema: "http", Host: host, Port: port}
		p.SetSource(s)
		b.Add(p)
		return p
	}
	a1 := add("http://a/", "1.1.1.1", 80)
	add("http://a/", "1.1.1.2", 80)
	add("http://b/", "2.2.2.2", 80)
	add("", "3.3.3.3", 80) // hand-added: unattributed

	got := b.SourceCounts()
	if got["http://a/"] != 2 || got["http://b/"] != 1 {
		t.Fatalf("SourceCounts = %v, want a=2 b=1", got)
	}
	if _, ok := got[""]; ok {
		t.Errorf("unattributed proxies must not be reported: %v", got)
	}

	// Removal gives the credit back.
	b.Remove(a1)
	if got = b.SourceCounts(); got["http://a/"] != 1 {
		t.Errorf("after remove: %v, want a=1", got)
	}
}

func TestBucketSourceCountSurvivesEviction(t *testing.T) {
	b := NewBucket(2)
	for _, h := range []string{"1.1.1.1", "1.1.1.2", "1.1.1.3"} {
		p := &Proxy{Schema: "http", Host: h, Port: 80}
		p.SetSource("http://a/")
		b.Add(p)
	}
	got := b.SourceCounts()
	if got["http://a/"] != 2 {
		t.Fatalf("SourceCounts = %v, want a=2 (bucket capped at 2)", got)
	}
}

func TestBucketLiveListScopes(t *testing.T) {
	b := NewBucket(10)

	served := &Proxy{Schema: "http", Host: "1.1.1.1", Port: 80}
	served.MarkServeOK(120 * time.Millisecond)
	checked := &Proxy{Schema: "http", Host: "2.2.2.2", Port: 80}
	checked.MarkAlive(200 * time.Millisecond)
	quiet := &Proxy{Schema: "http", Host: "3.3.3.3", Port: 80}
	for _, p := range []*Proxy{served, checked, quiet} {
		b.Add(p)
	}

	all := b.LiveList(AliveAll, time.Hour, 0)
	if len(all) != 3 {
		t.Fatalf("scope=all returned %d, want 3", len(all))
	}
	got := b.LiveList(AliveServed, time.Hour, 0)
	if len(got) != 1 || got[0].Host != "1.1.1.1" {
		t.Fatalf("scope=served returned %v, want only 1.1.1.1", hosts(got))
	}
	got = b.LiveList(AliveChecked, time.Hour, 0)
	if len(got) != 2 || got[0].Host != "1.1.1.1" {
		t.Fatalf("scope=checked returned %v, want 1.1.1.1 then 2.2.2.2", hosts(got))
	}
	// A window older than any proof of life must exclude them again.
	if got = b.LiveList(AliveChecked, -time.Second, 0); len(got) != 0 {
		t.Fatalf("a window older than any proof returned %v, want nothing", hosts(got))
	}
	if got = b.LiveList(AliveAll, 0, 0); len(got) != 3 {
		t.Fatalf("scope=all with a zero window returned %v, want everything", hosts(got))
	}
}

// The hot scope exists to answer "export the ones that work now", so it must
// cover the curated tail (proved or just served) and nothing that has not
// earned its place there.
func TestBucketLiveListHotScope(t *testing.T) {
	b := NewBucket(10)

	proven := &Proxy{Schema: "http", Host: "1.1.1.1", Port: 80}
	proven.MarkAlive(100 * time.Millisecond)
	b.Add(proven) // Add does not promote; only a check or a served fetch does
	b.Promote(proven)
	served := &Proxy{Schema: "socks5", Host: "2.2.2.2", Port: 1080}
	b.Add(served)
	served.MarkServeOK(50 * time.Millisecond)
	b.Promote(served) // what the serving path does after a real response
	// Stale proof: in the queue, not in the window.
	stale := &Proxy{Schema: "http", Host: "3.3.3.3", Port: 80}
	b.Add(stale)
	b.Promote(stale)
	stale.stampCheck(time.Now().Add(-2 * time.Hour).UnixNano())
	// Never proven: must never appear under any liveness scope but AliveAll.
	quiet := &Proxy{Schema: "http", Host: "4.4.4.4", Port: 80}
	b.Add(quiet)

	got := b.LiveList(AliveHot, 15*time.Minute, 0)
	if len(got) != 2 {
		t.Fatalf("scope=hot returned %v, want 1.1.1.1 and 2.2.2.2", hosts(got))
	}
	if got[0].Host != "2.2.2.2" {
		t.Errorf("hot head = %v, want the served proxy first", hosts(got))
	}
	if got = b.LiveList(AliveHot, 15*time.Minute, 1); len(got) != 1 || got[0].Host != "2.2.2.2" {
		t.Errorf("scope=hot limit=1 returned %v", hosts(got))
	}
	if got = b.LiveList(AliveHot, time.Minute, 0); len(got) != 2 {
		t.Errorf("a 1m window should still hold fresh proofs, got %v", hosts(got))
	}
	if got = b.LiveList(AliveHot, -time.Second, 0); len(got) != 0 {
		t.Errorf("an expired window returned %v, want nothing", hosts(got))
	}
}

// A page that stops at the limit must still report the size of the scope, or a
// caller renders "1000 rows" as if it were the whole queue.
func TestBucketLiveListPageTotal(t *testing.T) {
	b := NewBucket(10)
	for _, h := range []string{"1.1.1.1", "2.2.2.2", "3.3.3.3", "4.4.4.4"} {
		p := &Proxy{Schema: "http", Host: h, Port: 80}
		p.MarkAlive(10 * time.Millisecond)
		b.Add(p)
	}
	quiet := &Proxy{Schema: "http", Host: "5.5.5.5", Port: 80}
	b.Add(quiet)

	page, total := b.LiveListPage(AliveChecked, time.Hour, 2)
	if len(page) != 2 || total != 4 {
		t.Fatalf("checked limit=2: %d rows, total %d, want 2 and 4", len(page), total)
	}
	if page, total = b.LiveListPage(AliveChecked, time.Hour, 0); len(page) != 4 || total != 4 {
		t.Errorf("checked no limit: %d rows, total %d, want 4 and 4", len(page), total)
	}
	if page, total = b.LiveListPage(AliveAll, time.Hour, 3); len(page) != 3 || total != 5 {
		t.Errorf("all limit=3: %d rows, total %d, want 3 and 5", len(page), total)
	}
	if page, total = b.LiveListPage(AliveChecked, -time.Second, 0); len(page) != 0 || total != 0 {
		t.Errorf("expired window: %d rows, total %d, want 0 and 0", len(page), total)
	}
	// hot scope: same contract.
	hot := &Proxy{Schema: "http", Host: "9.9.9.9", Port: 80}
	hot.MarkAlive(10 * time.Millisecond)
	b.Add(hot)
	b.Promote(hot)
	if page, total = b.LiveListPage(AliveHot, time.Hour, 1); len(page) != 1 || total != 5 {
		t.Errorf("hot limit=1: %d rows, total %d, want 1 and 5", len(page), total)
	}
}

func hosts(ps []*Proxy) []string {
	out := make([]string, len(ps))
	for i, p := range ps {
		out[i] = p.Host
	}
	return out
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}

// ZeroYield names the silent source and only the silent source: enough cycles
// with nothing emitted, not cooling, and not productive. This is a visibility
// probe — it must not influence ordering or cooldown, so the test only asks
// what the registry reports.
func TestSiteRegistryZeroYield(t *testing.T) {
	r := NewSiteRegistry(3, time.Minute)
	const (
		silent     = "http://silent.example/list"
		young      = "http://young.example/list"
		productive = "http://productive.example/list"
		cooling    = "http://dead.example/list"
	)
	for i := 0; i < 3; i++ {
		r.Record(silent, true, 0, 0, "200")
	}
	r.Record(young, true, 0, 0, "200")
	for i := 0; i < 3; i++ {
		r.Record(productive, true, 10, 2, "200")
	}
	for i := 0; i < 3; i++ {
		r.Record(cooling, false, 0, 0, "500")
	}

	n, sample := r.ZeroYield(3, 5)
	if n != 1 {
		t.Fatalf("zero-yield count = %d, want 1 (silent only): %v", n, sample)
	}
	if len(sample) != 1 || sample[0] != silent {
		t.Fatalf("zero-yield sample = %v, want [%s]", sample, silent)
	}

	// The sample is capped, but the count still reports the whole set.
	for i := 0; i < 3; i++ {
		r.Record("http://silent2.example/list", true, 0, 0, "200")
	}
	n, sample = r.ZeroYield(3, 1)
	if n != 2 || len(sample) != 1 {
		t.Fatalf("capped sample: count=%d sample=%v, want count 2 and one URL", n, sample)
	}
}
