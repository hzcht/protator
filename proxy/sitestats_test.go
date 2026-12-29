package proxy

import (
	"encoding/json"
	"os"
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
	// The streak survives the cooldown: it is the evidence the exclusion policy
	// counts and exponential backoff sizes from. Only a success clears it.
	if s.Fails != 1 {
		t.Errorf("Fails = %d after the cooldown lapsed, want 1", s.Fails)
	}
}

func TestSiteRegistryFailureKindsAndExclusion(t *testing.T) {
	now := time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)
	newReg := func() *SiteRegistry {
		r := NewSiteRegistry(3, 30*time.Minute)
		r.clock = func() time.Time { return now }
		r.SetBaseInterval(25 * time.Minute)
		r.SetFailurePolicy(24*time.Hour, 7*24*time.Hour, 5)
		return r
	}
	advance := func(d time.Duration) { now = now.Add(d) }

	// 404 parks immediately for 24h; the streak persists and excludes on the
	// configured consecutive threshold.
	notFound := "http://404.example/"
	r := newReg()
	if armed := r.recordFetchKind(notFound, fetchOutcome{ok: false, found: 0, emitted: 0, changed: true, bodyHash: "", candHash: 0, candCount: 0, note: "status 404", kind: failKindNotFound, retryAfter: 0}); !armed {
		t.Fatal("404 must arm the park immediately")
	}
	s := r.Site(notFound)
	if !s.CoolUntil.Equal(now.Add(24*time.Hour)) || s.FailKind != "not_found" || s.Fails != 1 || r.Excluded(notFound) {
		t.Fatalf("404 stat = %+v", s)
	}
	advance(24*time.Hour + time.Second)
	if r.Failed(notFound) {
		t.Fatal("park must lapse after 24h")
	}
	for i := 2; i <= 5; i++ {
		r.recordFetchKind(notFound, fetchOutcome{ok: false, found: 0, emitted: 0, changed: true, bodyHash: "", candHash: 0, candCount: 0, note: "status 404", kind: failKindNotFound, retryAfter: 0})
		if i < 5 {
			if r.Excluded(notFound) {
				t.Fatalf("404 excluded too early at streak %d", i)
			}
			advance(24*time.Hour + time.Second)
			r.Failed(notFound)
		}
	}
	if !r.Excluded(notFound) {
		t.Fatalf("404 must be excluded after 5 consecutive failures")
	}
	if s = r.Site(notFound); !s.ExcludedUntil.Equal(now.Add(7 * 24 * time.Hour)) {
		t.Fatalf("ExcludedUntil = %v, want +7d", s.ExcludedUntil)
	}
	if got := r.FilterExcluded([]string{notFound, "http://other.example/"}); len(got) != 1 || got[0] != "http://other.example/" {
		t.Fatalf("FilterExcluded = %v, want the excluded source dropped", got)
	}
	// Manual reset revives the source for a full attempt.
	if !r.ResetCooldown(notFound) {
		t.Error("ResetCooldown must report the source was parked")
	}
	if r.Excluded(notFound) || r.Failed(notFound) {
		t.Error("ResetCooldown must clear exclusion and cooldown")
	}
	if s = r.Site(notFound); s.Fails != 0 || s.FailKind != "" {
		t.Errorf("ResetCooldown left streak/kind: %+v", s)
	}

	// Captcha: first two failures are ordinary backoff; the third parks 24h.
	captcha := "http://captcha.example/"
	r = newReg()
	for i := 1; i <= 2; i++ {
		r.recordFetchKind(captcha, fetchOutcome{ok: false, found: 0, emitted: 0, changed: true, bodyHash: "", candHash: 0, candCount: 0, note: "captcha", kind: failKindCaptcha, retryAfter: 0})
	}
	if s = r.Site(captcha); r.Failed(captcha) || !s.NextDue.Equal(now.Add(25*time.Minute)) {
		t.Fatalf("captcha must cool normally before site_max_fails: %+v", s)
	}
	r.recordFetchKind(captcha, fetchOutcome{ok: false, found: 0, emitted: 0, changed: true, bodyHash: "", candHash: 0, candCount: 0, note: "captcha", kind: failKindCaptcha, retryAfter: 0})
	if s = r.Site(captcha); !s.Cooling(now) || !s.CoolUntil.Equal(now.Add(24*time.Hour)) {
		t.Fatalf("third captcha must park 24h: %+v", s)
	}

	// Network: exponential backoff from site_cooldown after site_max_fails.
	net := "http://net.example/"
	r = newReg()
	r.SetFailurePolicy(24*time.Hour, 7*24*time.Hour, 10)
	for i := 1; i <= 2; i++ {
		if armed := r.recordFetchKind(net, fetchOutcome{ok: false, found: 0, emitted: 0, changed: true, bodyHash: "", candHash: 0, candCount: 0, note: "get: EOF", kind: failKindNetwork, retryAfter: 0}); armed {
			t.Fatalf("network fail %d below fail limit must not cool", i)
		}
	}
	if armed := r.recordFetchKind(net, fetchOutcome{ok: false, found: 0, emitted: 0, changed: true, bodyHash: "", candHash: 0, candCount: 0, note: "get: EOF", kind: failKindNetwork, retryAfter: 0}); !armed {
		t.Fatal("third network failure must arm backoff")
	}
	if s = r.Site(net); !s.CoolUntil.Equal(now.Add(30 * time.Minute)) {
		t.Fatalf("first backoff = %v, want 30m", s.CoolUntil.Sub(now))
	}
	for _, want := range []time.Duration{time.Hour, 2 * time.Hour, 4 * time.Hour} {
		now = s.CoolUntil.Add(time.Second)
		r.Failed(net)
		r.recordFetchKind(net, fetchOutcome{ok: false, found: 0, emitted: 0, changed: true, bodyHash: "", candHash: 0, candCount: 0, note: "get: EOF", kind: failKindNetwork, retryAfter: 0})
		s = r.Site(net)
		if got := s.CoolUntil.Sub(now); got != want {
			t.Fatalf("backoff = %v, want %v", got, want)
		}
	}

	// Rate limit honors Retry-After and does not wait for site_max_fails.
	rl := "http://429.example/"
	r = newReg()
	if armed := r.recordFetchKind(rl, fetchOutcome{ok: false, found: 0, emitted: 0, changed: true, bodyHash: "", candHash: 0, candCount: 0, note: "status 429", kind: failKindRateLimited, retryAfter: 2 * time.Minute}); !armed {
		t.Fatal("429 with Retry-After must arm a cooldown")
	}
	if s = r.Site(rl); !s.CoolUntil.Equal(now.Add(2 * time.Minute)) {
		t.Fatalf("429 cooldown = %v, want 2m (Retry-After)", s.CoolUntil.Sub(now))
	}

	// A success clears the whole failure state.
	r.recordFetchKind(net, fetchOutcome{ok: true, found: 1, emitted: 1, changed: true, bodyHash: "h", candHash: 1, candCount: 1, note: "200", kind: "", retryAfter: 0})
	if s = r.Site(net); s.Fails != 0 || s.FailKind != "" || !s.CoolUntil.IsZero() || !s.ExcludedUntil.IsZero() {
		t.Fatalf("success did not clear failure state: %+v", s)
	}
}

// A dead URL (404/410) is already parked 24h per failure; the hygiene
// threshold excludes it after 3 failures instead of waiting for the generic
// 5 (which took 5 days with daily parks).
func TestSiteRegistryNotFoundShortExclude(t *testing.T) {
	now := time.Date(2026, 12, 23, 0, 0, 0, 0, time.UTC)
	r := NewSiteRegistry(3, 30*time.Minute)
	r.clock = func() time.Time { return now }
	r.SetBaseInterval(25 * time.Minute)
	r.SetFailurePolicy(24*time.Hour, 7*24*time.Hour, 5)
	r.SetSourceHygiene(3, 0)
	const url = "http://dead404.example/"
	for i := 1; i <= 3; i++ {
		r.recordFetchKind(url, fetchOutcome{ok: false, found: 0, emitted: 0, changed: true, bodyHash: "", candHash: 0, candCount: 0, note: "status 404", kind: failKindNotFound, retryAfter: 0})
		if i < 3 {
			if r.Excluded(url) {
				t.Fatalf("404 excluded too early at streak %d", i)
			}
			s := r.Site(url)
			now = s.CoolUntil.Add(time.Second)
			r.Failed(url)
		}
	}
	if !r.Excluded(url) {
		t.Fatal("404 must be excluded at the configured not_found threshold (3)")
	}
	if s := r.Site(url); !s.ExcludedUntil.Equal(now.Add(7 * 24 * time.Hour)) {
		t.Fatalf("ExcludedUntil = %v, want +7d", s.ExcludedUntil)
	}
}

// A source that never emitted any candidate after N fetches is parked for the
// normal park duration; a source that has emitted stays on the normal poll.
func TestSiteRegistryZeroYieldPark(t *testing.T) {
	now := time.Date(2026, 12, 23, 0, 0, 0, 0, time.UTC)
	r := NewSiteRegistry(3, 30*time.Minute)
	r.clock = func() time.Time { return now }
	r.SetBaseInterval(25 * time.Minute)
	r.SetFailurePolicy(24*time.Hour, 7*24*time.Hour, 5)
	r.SetSourceHygiene(0, 3)
	const zero = "http://zero.example/"
	for i := 1; i <= 3; i++ {
		r.recordFetchKind(zero, fetchOutcome{ok: true, found: 0, emitted: 0, changed: true, bodyHash: "", candHash: 0, candCount: 0, note: "200 0 cands", kind: "", retryAfter: 0})
		s := r.Site(zero)
		if i < 3 {
			if !s.NextDue.Equal(now.Add(100 * time.Minute)) {
				t.Fatalf("before park NextDue = %v, want +100m (low-yield poll)", s.NextDue.Sub(now))
			}
			continue
		}
		if !s.NextDue.Equal(now.Add(24 * time.Hour)) {
			t.Fatalf("zero-yield park NextDue = %v, want +24h", s.NextDue.Sub(now))
		}
	}
	// Once a source has emitted, the zero-yield park no longer applies.
	r.recordFetchKind(zero, fetchOutcome{ok: true, found: 1, emitted: 1, changed: true, bodyHash: "h", candHash: 1, candCount: 1, note: "200 1 cand", kind: "", retryAfter: 0})
	if s := r.Site(zero); s.NextDue.Sub(now) >= 24*time.Hour {
		t.Fatalf("productive source stayed zero-yield parked: NextDue=+%s", s.NextDue.Sub(now))
	}
}

// Low-yield sources get a tighter per-cycle candidate cap; productive and
// unknown sources keep the base cap.
func TestSiteRegistryCandidateCap(t *testing.T) {
	now := time.Date(2026, 12, 23, 0, 0, 0, 0, time.UTC)
	r := NewSiteRegistry(3, 30*time.Minute)
	r.clock = func() time.Time { return now }
	r.SetBaseInterval(25 * time.Minute)
	if got := r.CandidateCap("http://unknown.example/", 1000, 100); got != 1000 {
		t.Fatalf("unknown CandidateCap = %d, want base 1000", got)
	}
	const low = "http://low.example/"
	r.recordFetchKind(low, fetchOutcome{ok: true, found: 0, emitted: 0, changed: true, bodyHash: "", candHash: 0, candCount: 0, note: "200", kind: "", retryAfter: 0})
	if got := r.CandidateCap(low, 1000, 100); got != 100 {
		t.Fatalf("low-yield CandidateCap = %d, want 100", got)
	}
	if got := r.CandidateCap(low, 0, 100); got != 100 {
		t.Fatalf("low-yield CandidateCap with unlimited base = %d, want 100", got)
	}
	if got := r.CandidateCap(low, 1000, 0); got != 1000 {
		t.Fatalf("disabled low-yield cap CandidateCap = %d, want base 1000", got)
	}
	const prod = "http://prod.example/"
	r.recordFetchKind(prod, fetchOutcome{ok: true, found: 5, emitted: 5, changed: true, bodyHash: "h", candHash: 1, candCount: 5, note: "200", kind: "", retryAfter: 0})
	r.SetAlive(map[string]int{prod: 2})
	if got := r.CandidateCap(prod, 1000, 100); got != 1000 {
		t.Fatalf("productive CandidateCap = %d, want base 1000", got)
	}
}

func TestSiteRegistrySelectDueExplorationQuota(t *testing.T) {
	now := time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)
	r := NewSiteRegistry(3, time.Minute)
	r.clock = func() time.Time { return now }
	r.SetBaseInterval(10 * time.Minute)

	productive := make([]string, 20)
	alive := make(map[string]int, len(productive))
	for i := range productive {
		productive[i] = "http://prod" + itoa(i) + ".example/"
		r.RecordFetch(productive[i], true, 5, 5, true, "h", uint64(i+1), 5, "200")
		alive[productive[i]] = 2
	}
	r.SetAlive(alive)
	explore := make([]string, 20)
	for i := range explore {
		explore[i] = "http://new" + itoa(i) + ".example/"
	}
	all := append(append([]string{}, productive...), explore...)
	r.Track(all)
	now = now.Add(11 * time.Minute) // all fetched sources are due again

	ordered := r.Order(all)
	picked := r.SelectDue(r.Due(ordered, now), 10, 20)
	if len(picked) != 10 {
		t.Fatalf("SelectDue returned %d, want 10", len(picked))
	}
	exploreSet := make(map[string]bool, len(explore))
	for _, u := range explore {
		exploreSet[u] = true
	}
	var gotExplore, gotRanked int
	seen := make(map[string]bool, len(picked))
	for _, u := range picked {
		if seen[u] {
			t.Fatalf("duplicate source %s in %v", u, picked)
		}
		seen[u] = true
		if exploreSet[u] {
			gotExplore++
		} else {
			gotRanked++
		}
	}
	if gotExplore != 2 || gotRanked != 8 {
		t.Fatalf("quota split = %d explore / %d ranked, want 2/8", gotExplore, gotRanked)
	}

	// Backfill: when ranked sources cannot fill the cycle, exploration takes
	// the leftover slots.
	r2 := NewSiteRegistry(3, time.Minute)
	r2.clock = func() time.Time { return now }
	r2.SetBaseInterval(10 * time.Minute)
	prod := "http://onlyprod.example/"
	r2.RecordFetch(prod, true, 5, 5, true, "h", 1, 5, "200")
	r2.SetAlive(map[string]int{prod: 1})
	more := []string{prod}
	for i := 0; i < 10; i++ {
		more = append(more, "http://fresh"+itoa(i)+".example/")
	}
	r2.Track(more)
	now2 := now.Add(11 * time.Minute)
	picked = r2.SelectDue(r2.Due(r2.Order(more), now2), 5, 20)
	if len(picked) != 5 {
		t.Fatalf("backfill returned %d, want 5", len(picked))
	}
	hasProd := false
	for _, u := range picked {
		if u == prod {
			hasProd = true
		}
	}
	if !hasProd {
		t.Errorf("ranked productive source missing from backfilled selection: %v", picked)
	}
}

// A cycle cap must spend slots on the most overdue due sources, not pin the
// same high-priority head forever: ranked sources keep Due's urgency order.
func TestSiteRegistrySelectDueUrgencyNoStarvation(t *testing.T) {
	now := time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)
	r := NewSiteRegistry(3, time.Minute)
	r.clock = func() time.Time { return now }
	r.SetBaseInterval(10 * time.Minute)

	head := "http://head.example/"
	tail := "http://tail.example/"
	r.Track([]string{head, tail})
	r.RecordFetch(head, true, 5, 5, true, "h", 1, 5, "200")
	r.RecordFetch(tail, true, 5, 5, true, "h", 2, 5, "200")
	r.SetAlive(map[string]int{head: 5, tail: 5})
	// Tail is overdue by an hour; head became due a minute ago.
	headStat := r.statLocked(head)
	tailStat := r.statLocked(tail)
	headDue := now.Add(-time.Minute)
	tailDue := now.Add(-time.Hour)
	headStat.NextDue = headDue
	tailStat.NextDue = tailDue
	ordered := r.Order([]string{head, tail})
	due := r.Due(ordered, now)
	if len(due) != 2 || due[0] != tail {
		t.Fatalf("Due order = %v, want the overdue tail first", due)
	}
	picked := r.SelectDue(due, 1, 0)
	if len(picked) != 1 || picked[0] != tail {
		t.Fatalf("SelectDue picked %v, want the overdue tail (no head starvation)", picked)
	}
}

// Version 2 state predates failure kinds and counted failures under the old
// decaying semantics; Load must clear those legacy streaks so they do not
// trigger the new park/exclude thresholds early, while keeping the schedule.
func TestSiteRegistryLoadResetsLegacyFails(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	legacy := siteStatsFile{
		Version: 2,
		Sites: []SiteStat{{
			URL:       "http://legacy.example/",
			Fails:     4,
			FailKind:  "",
			CoolUntil: now.Add(30 * time.Minute),
			NextDue:   now.Add(30 * time.Minute),
			Cycles:    12,
		}},
	}
	path := filepath.Join(t.TempDir(), "sites.idx")
	raw, err := json.Marshal(legacy)
	if err != nil {
		t.Fatalf("marshal legacy state: %v", err)
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatalf("write legacy state: %v", err)
	}
	r := NewSiteRegistry(3, time.Minute)
	if err := r.Load(path); err != nil {
		t.Fatalf("Load: %v", err)
	}
	s := r.Site("http://legacy.example/")
	if s == nil {
		t.Fatal("Load lost the source")
	}
	if s.Fails != 0 {
		t.Fatalf("legacy Fails = %d, want 0 after migration", s.Fails)
	}
	if s.Cycles != 12 || !s.CoolUntil.Equal(now.Add(30*time.Minute)) || !s.NextDue.Equal(now.Add(30*time.Minute)) {
		t.Fatalf("migration changed schedule/history: %+v", s)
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
// with nothing emitted, not cooling, not productive, and due now (a source
// that was just fetched or parked has NextDue in the future and is not burning
// a fetch slot right now). This is a visibility probe — it must not influence
// ordering or cooldown, so the test only asks what the registry reports.
func TestSiteRegistryZeroYield(t *testing.T) {
	r := NewSiteRegistry(3, 24*time.Hour)
	now := time.Unix(1_700_000_000, 0)
	r.clock = func() time.Time { return now }
	const (
		silent     = "http://silent.example/list"
		silent2    = "http://silent2.example/list"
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

	// Freshly fetched sources have NextDue in the future: not due yet.
	if n, sample := r.ZeroYield(3, 5); n != 0 {
		t.Fatalf("zero-yield while not due = %d, want 0: %v", n, sample)
	}

	// Once the base interval passes only the silent source is due; cooling is
	// still in its long cooldown, productive has positive Total, young has too
	// few cycles.
	now = now.Add(7 * time.Hour)
	n, sample := r.ZeroYield(3, 5)
	if n != 1 {
		t.Fatalf("zero-yield count = %d, want 1 (silent only): %v", n, sample)
	}
	if len(sample) != 1 || sample[0] != silent {
		t.Fatalf("zero-yield sample = %v, want [%s]", sample, silent)
	}

	// Re-fetching the silent source moves its NextDue into the future again;
	// it is no longer burning a slot and must drop out of the probe.
	r.Record(silent, true, 0, 0, "200")
	if n, _ := r.ZeroYield(3, 5); n != 0 {
		t.Fatalf("zero-yield after re-fetch = %d, want 0 (not due)", n)
	}

	// Two due silent sources: the sample is capped, the count reports the set.
	for i := 0; i < 3; i++ {
		r.Record(silent2, true, 0, 0, "200")
	}
	now = now.Add(2 * time.Hour)
	n, sample = r.ZeroYield(3, 1)
	if n != 2 || len(sample) != 1 {
		t.Fatalf("capped sample: count=%d sample=%v, want count 2 and one URL", n, sample)
	}
}

// SetAlive records at most one hourly quality sample per source and keeps the
// ring bounded; snapshots must not alias the live ring across later appends.
func TestSiteRegistryQualityHistoryHourly(t *testing.T) {
	r := NewSiteRegistry(3, time.Minute)
	now := time.Unix(1_700_000_000, 0)
	r.clock = func() time.Time { return now }
	const url = "http://h.example/list"
	r.Track([]string{url})
	r.Record(url, true, 10, 10, "ok") // Total = 10

	r.SetAlive(map[string]int{url: 4})
	s := r.Site(url)
	if len(s.History) != 1 {
		t.Fatalf("History = %d samples, want 1", len(s.History))
	}
	if s.History[0].Alive != 4 || s.History[0].Total != 10 || s.History[0].Yield != 40 {
		t.Fatalf("first sample = %+v, want alive=4 total=10 yield=40", s.History[0])
	}

	// Same hour: no new sample.
	now = now.Add(30 * time.Minute)
	r.SetAlive(map[string]int{url: 5})
	if got := len(r.Site(url).History); got != 1 {
		t.Fatalf("History within the hour = %d, want 1", got)
	}

	// Next hour: a new sample.
	now = now.Add(31 * time.Minute)
	r.SetAlive(map[string]int{url: 5})
	s = r.Site(url)
	if len(s.History) != 2 || s.History[1].Alive != 5 || s.History[1].Yield != 50 {
		t.Fatalf("second sample wrong: %+v", s.History)
	}

	// Snapshot must deep-copy the ring: appending live must not mutate it.
	snap := r.Snapshot()
	var snapHist []SourceQualitySample
	for _, st := range snap {
		if st.URL == url {
			snapHist = st.History
		}
	}
	if len(snapHist) != 2 {
		t.Fatalf("snapshot history = %d, want 2", len(snapHist))
	}
	now = now.Add(time.Hour)
	r.SetAlive(map[string]int{url: 6})
	if snapHist[1].Alive != 5 {
		t.Fatalf("snapshot history mutated by later SetAlive: %+v", snapHist[1])
	}

	// Ring cap after many hours.
	for i := 0; i < sourceHistoryMax+5; i++ {
		now = now.Add(time.Hour)
		r.SetAlive(map[string]int{url: 6})
	}
	if got := len(r.Site(url).History); got != sourceHistoryMax {
		t.Fatalf("History len = %d, want capped at %d", got, sourceHistoryMax)
	}
}
