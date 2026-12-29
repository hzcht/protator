package proxy

import (
	"encoding/json"
	"io"
	"math/rand"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// maxTrackedSites bounds the registry. sites.txt is operator-editable and a
// runaway list must not be able to grow this map without limit; once full, new
// URLs are still collected, just not scored.
const maxTrackedSites = 200000

// failKind classifies why a source fetch failed. The kind drives the source's
// scheduling policy: not_found is a dead URL, captcha/blocked is an anti-bot
// answer, rate_limited honors Retry-After, network is transient and backs off
// exponentially. A failed source's streak only resets on a successful fetch.
type failKind string

const (
	failKindOther       failKind = "other"
	failKindNetwork     failKind = "network"
	failKindNotFound    failKind = "not_found"
	failKindCaptcha     failKind = "captcha"
	failKindBlocked     failKind = "blocked"
	failKindRateLimited failKind = "rate_limited"
)

// SourceQualitySample is one hourly snapshot of a source's live yield. The
// ring in SiteStat.History lets an operator see "this source stopped producing"
// over time instead of only in the current snapshot.
type SourceQualitySample struct {
	Time  time.Time `json:"t"`
	Yield float64   `json:"y"` // alive/total * 100
	Alive int       `json:"a"`
	Total int64     `json:"n"`
}

// SiteStat is per-source collection telemetry for one sites.txt entry: what the
// last fetch produced, how it has been behaving, and how much of what it
// produced is still alive in the live queue.
type SiteStat struct {
	URL       string    `json:"url"`
	OK        bool      `json:"ok"`
	Fails     int       `json:"fails"`   // consecutive failed fetches; reset only by a success
	Found     int       `json:"found"`   // candidates extracted, last cycle
	Emitted   int       `json:"emitted"` // candidates pushed downstream, last cycle
	Alive     int       `json:"alive"`   // of its candidates, live in the queue now
	Cycles    int64     `json:"cycles"`  // fetches attempted
	Total     int64     `json:"total"`   // candidates emitted, lifetime
	Priority  int64     `json:"priority"`
	LastFetch time.Time `json:"last_fetch"`
	LastOK    time.Time `json:"last_ok"`
	CoolUntil time.Time `json:"cool_until"`
	LastNote  string    `json:"last_note"`
	// FailKind is the class of the most recent failure; ExcludedUntil is set
	// while the source is quarantined after site_exclude_after consecutive
	// failures (it is skipped even on a forced wake and revives automatically
	// when the window expires).
	FailKind      string    `json:"fail_kind,omitempty"`
	ExcludedUntil time.Time `json:"excluded_until,omitempty"`

	// Conditional GET support: store ETag and Last-Modified from last successful fetch
	// to send If-None-Match / If-Modified-Since on next fetch (304 = no changes).
	ETag         string `json:"etag,omitempty"`
	LastModified string `json:"last_modified,omitempty"`

	// Cross-cycle content fingerprints. BodyHash is the SHA-256 of the last
	// fetched body; CandHash is the order-independent fingerprint of its
	// extracted candidate sockets. An unchanged page (or a page whose only
	// edits are timestamps/ads) is skipped before emit instead of feeding the
	// same candidates to the checker every cycle.
	BodyHash   string    `json:"body_hash,omitempty"`
	CandHash   uint64    `json:"cand_hash,omitempty"`
	CandCount  int       `json:"cand_count,omitempty"`
	LastChange time.Time `json:"last_change,omitempty"`
	Unchanged  int64     `json:"unchanged_streak,omitempty"`
	// NextDue is the earliest time this source should be fetched again. Zero
	// means "due now"; changed sources stay at the base interval, unchanged
	// ones back off (2x, 4x, 8x base capped at maxSitePollInterval), and
	// low-yield proven sources poll lowYieldPollFactor times rarer.
	NextDue time.Time `json:"next_due,omitempty"`

	// Recent-quality window. WinStart opens a tumbling sourceWindow; the
	// counters inside it feed recent live yield and dead-ratio scoring.
	// EmitSince starts a trial when a source emits candidates: a source with
	// no recent live pass stays in the exploration band until a live pass
	// clears it, sourceTrialWindow expires, or a large zero-live burst hits
	// sourceDeadGrace and falls to low-yield. LastLive is the most recent live
	// pass, kept across windows.
	WinStart   time.Time `json:"win_start,omitempty"`
	WinCycles  int       `json:"win_cycles,omitempty"`
	WinEmitted int       `json:"win_emitted,omitempty"`
	WinLive    int       `json:"win_live,omitempty"`
	EmitSince  time.Time `json:"emit_since,omitempty"`
	LastLive   time.Time `json:"last_live,omitempty"`

	// History is a bounded hourly ring of live-yield samples (newest last);
	// LastQuality gates appends to one per hour.
	History     []SourceQualitySample `json:"history,omitempty"`
	LastQuality time.Time             `json:"last_quality,omitempty"`

	// untracked marks a stat synthesized for one Order call because the
	// registry is at its cap. Its Priority is already final and it must not be
	// scored again, nor confused with a tracked entry.
	untracked bool
}

// Cooling reports whether the site is in failure cooldown.
func (s *SiteStat) Cooling(now time.Time) bool {
	return !s.CoolUntil.IsZero() && now.Before(s.CoolUntil)
}

// SiteRegistry tracks per-source statistics and the cooldown state that used to
// live in the collector's private maps. It is the single source of truth behind
// both the collector's failure cooldown and the admin page's source table.
type SiteRegistry struct {
	mu    sync.Mutex
	stats map[string]*SiteStat
	alive map[string]int // source -> live proxies in the bucket (refreshed on demand)
	rng   *rand.Rand
	cycle int64
	// Cooldown policy, copied from collector.site_max_fails / site_cooldown and
	// the failure-kind extension (park/exclude). Defaults keep the legacy
	// 3-fails/30m behaviour for callers that do not set the new policy.
	failLimit    int
	cooldown     time.Duration
	park         time.Duration
	excludeAfter int
	excludeDur   time.Duration
	// Source hygiene (set from collector config; 0 = legacy behaviour):
	// notFoundExcludeAfter short-circuits 404/410 exclusion, zeroParkCycles
	// parks sources that never emitted after N fetches.
	notFoundExcludeAfter int
	zeroParkCycles       int
	baseInterval         time.Duration
	// clock is overridable in tests; production always uses time.Now.
	clock func() time.Time
	// Probe-outage freeze (see SetProbeOutage).
	probeOutage bool
	outageAt    time.Time
	// extractorFingerprint identifies the extractor that produced the stored
	// content hashes and validators (see Extractor.fingerprint). A mismatch on
	// Load clears those fields so sources are re-extracted once.
	extractorFingerprint string
}

// SetExtractorFingerprint records which extractor version/pattern set owns the
// persisted content fingerprints. Call before Load.
func (r *SiteRegistry) SetExtractorFingerprint(fp string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.extractorFingerprint = fp
}

const (
	defaultSiteBaseInterval = 25 * time.Minute
	maxSitePollInterval     = 6 * time.Hour
	maxUnchangedStreak      = 8

	// Recent-quality scoring windows.
	sourceWindow       = 6 * time.Hour    // tumbling recent-yield window
	sourceTrialWindow  = 2 * time.Hour    // emitted candidates get this long to prove live
	sourceDeadGrace    = 30 * time.Minute // minimum wait before a dead burst demotes
	sourceDeadBurst    = 200              // zero-live emissions that count as dead evidence
	lowYieldPollFactor = 4                // low-yield sources are fetched this much rarer
	// sourceHistoryMax bounds the hourly quality ring: 48 hours of samples.
	sourceHistoryMax = 48
)

// NewSiteRegistry returns an empty registry using the given cooldown policy.
func NewSiteRegistry(failLimit int, cooldown time.Duration) *SiteRegistry {
	if failLimit <= 0 {
		failLimit = 3
	}
	if cooldown <= 0 {
		cooldown = 30 * time.Minute
	}
	return &SiteRegistry{
		stats:        make(map[string]*SiteStat),
		alive:        make(map[string]int),
		rng:          rand.New(rand.NewSource(time.Now().UnixNano())), // #nosec G404 -- selection jitter, not cryptographic
		failLimit:    failLimit,
		cooldown:     cooldown,
		park:         24 * time.Hour,
		excludeAfter: 5,
		excludeDur:   7 * 24 * time.Hour,
		baseInterval: defaultSiteBaseInterval,
		clock:        time.Now,
	}
}

// SetFailurePolicy installs the failure-kind durations and exclusion threshold
// from collector config. Non-positive values keep the current setting.
func (r *SiteRegistry) SetFailurePolicy(park, excludeDur time.Duration, excludeAfter int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if park > 0 {
		r.park = park
	}
	if excludeDur > 0 {
		r.excludeDur = excludeDur
	}
	if excludeAfter > 0 {
		r.excludeAfter = excludeAfter
	}
}

// SetSourceHygiene installs the source-hygiene thresholds from collector
// config. Non-positive values keep the current setting (0 = legacy fallback).
func (r *SiteRegistry) SetSourceHygiene(notFoundExcludeAfter, zeroParkCycles int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if notFoundExcludeAfter > 0 {
		r.notFoundExcludeAfter = notFoundExcludeAfter
	}
	if zeroParkCycles > 0 {
		r.zeroParkCycles = zeroParkCycles
	}
}

func (r *SiteRegistry) now() time.Time {
	if r.clock != nil {
		return r.clock()
	}
	return time.Now()
}

// SetProbeOutage freezes quality demotion while the checker's probe path is
// down. A global probe outage makes every source look dead; without the freeze
// healthy sources would finish their trial and drop to the low-yield band, and
// the demotion would only reverse when the probe recovers. On recovery the
// outage span is added back to trial/live/window timestamps so it counts as
// neutral time.
func (r *SiteRegistry) SetProbeOutage(on bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if on == r.probeOutage {
		return
	}
	now := r.now()
	if on {
		r.probeOutage = true
		r.outageAt = now
		return
	}
	r.probeOutage = false
	if r.outageAt.IsZero() {
		return
	}
	if d := now.Sub(r.outageAt); d > 0 {
		shift := func(t time.Time) time.Time {
			if t.IsZero() {
				return t
			}
			if !t.After(r.outageAt) {
				return t.Add(d) // started before the outage: pause it
			}
			return now // started during the outage: effective age zero
		}
		for _, s := range r.stats {
			s.EmitSince = shift(s.EmitSince)
			s.LastLive = shift(s.LastLive)
			s.WinStart = shift(s.WinStart)
		}
	}
	r.outageAt = time.Time{}
}

// SetBaseInterval sets the normal (changed-source) polling interval; unchanged
// sources back off in multiples of it. A non-positive value keeps the default.
func (r *SiteRegistry) SetBaseInterval(d time.Duration) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if d <= 0 {
		d = defaultSiteBaseInterval
	}
	r.baseInterval = d
}

func (r *SiteRegistry) intervalLocked() time.Duration {
	if r.baseInterval <= 0 {
		return defaultSiteBaseInterval
	}
	return r.baseInterval
}

// Track makes sure every URL of the current source list has a stat entry, so
// the admin page can show sources that have not been fetched yet.
func (r *SiteRegistry) Track(urls []string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, u := range urls {
		if strings.TrimSpace(u) == "" {
			continue
		}
		if _, ok := r.stats[u]; ok {
			continue
		}
		if len(r.stats) >= maxTrackedSites {
			return
		}
		r.stats[u] = &SiteStat{URL: u}
	}
}

// Failed reports whether the site is in failure cooldown and re-arms it once it
// expires. Returns true when the caller should use the cheap direct attempt.
func (r *SiteRegistry) Failed(url string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	s := r.statLocked(url)
	if s == nil {
		return false // untracked: nothing to cool down, fetch it normally
	}
	if s.CoolUntil.IsZero() {
		return false // not cooling: leave the streak alone (limit not yet reached)
	}
	if !r.now().Before(s.CoolUntil) {
		s.CoolUntil = time.Time{}
		if !s.ExcludedUntil.IsZero() && !r.now().Before(s.ExcludedUntil) {
			s.ExcludedUntil = time.Time{}
		}
		// Keep Fails across the cooldown. The streak is the evidence the
		// exclusion policy counts and the exponential backoff sizes from; a
		// success is the only thing that clears it. Resetting it here made
		// "N repeated failures" impossible to observe.
		return false
	}
	return true
}

// Excluded reports whether the source is quarantined after repeated failures.
// Excluded sources are skipped by the collector even on a forced wake; the
// admin "retry now" action clears the quarantine early.
func (r *SiteRegistry) Excluded(url string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	s := r.statLocked(url)
	if s == nil || s.ExcludedUntil.IsZero() {
		return false
	}
	return r.now().Before(s.ExcludedUntil)
}

// FilterExcluded returns urls without currently quarantined sources, keeping
// input order. Used by forced-wake cycles so excluded sources cannot take a
// slot just to be skipped by fetch.
func (r *SiteRegistry) FilterExcluded(urls []string) []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now()
	out := make([]string, 0, len(urls))
	for _, u := range urls {
		s := r.stats[u]
		if s != nil && !s.ExcludedUntil.IsZero() && now.Before(s.ExcludedUntil) {
			continue
		}
		out = append(out, u)
	}
	return out
}

// ResetCooldown clears a site's failure cooldown and its consecutive-failure
// count, so the next cycle fetches it in full (proxy retries included) instead
// of the cheap direct attempt a cooling site gets. This is what the admin
// "retry now" action calls after the operator fixed whatever broke (a site that
// moved, a captcha that expired): waiting out site_cooldown is otherwise up to
// half an hour per fix.
func (r *SiteRegistry) ResetCooldown(url string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	s := r.statLocked(url)
	if s == nil {
		return false
	}
	cooling := !s.CoolUntil.IsZero() || !s.ExcludedUntil.IsZero()
	s.CoolUntil = time.Time{}
	s.ExcludedUntil = time.Time{}
	s.Fails = 0
	s.FailKind = ""
	s.NextDue = time.Time{} // operator retry-now bypasses backoff/cooldown
	return cooling
}

// Record files the outcome of one fetch attempt and maintains the cooldown.
// It is the legacy entry point for callers that do not carry content
// fingerprints; the collector uses RecordFetch.
func (r *SiteRegistry) Record(url string, ok bool, found, emitted int, note string) bool {
	return r.RecordFetch(url, ok, found, emitted, true, "", 0, 0, note)
}

// RecordFetch files the outcome of one fetch attempt, including its content
// fingerprint and whether the content changed. It returns true when this
// failure armed (or re-armed) a cooldown, so the caller can log the
// transition. It is the kind-less wrapper for callers that only have a note;
// the collector uses recordFetchKind with the classified failure kind.
func (r *SiteRegistry) RecordFetch(url string, ok bool, found, emitted int, changed bool, bodyHash string, candHash uint64, candCount int, note string) bool {
	return r.recordFetchKind(url, fetchOutcome{ok: ok, found: found, emitted: emitted, changed: changed, bodyHash: bodyHash, candHash: candHash, candCount: candCount, note: note, kind: failKindOther, retryAfter: 0})
}

func (r *SiteRegistry) rollWindowLocked(s *SiteStat, now time.Time) {
	if s.WinStart.IsZero() {
		s.WinStart = now
		return
	}
	if now.Sub(s.WinStart) >= sourceWindow {
		s.WinStart = now
		s.WinCycles = 0
		s.WinEmitted = 0
		s.WinLive = 0
	}
}

// fetchOutcome is the per-fetch telemetry passed to recordFetchKind.
type fetchOutcome struct {
	ok         bool
	found      int
	emitted    int
	changed    bool
	bodyHash   string
	candHash   uint64
	candCount  int
	note       string
	kind       failKind
	retryAfter time.Duration
}

func (r *SiteRegistry) recordFetchKind(url string, o fetchOutcome) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	s := r.statLocked(url)
	if s == nil {
		return false // registry full: no telemetry for this source
	}
	now := r.now()
	s.Cycles++
	s.Found = o.found
	s.Emitted = o.emitted
	s.Total += int64(o.emitted)
	s.LastFetch = now
	s.LastNote = o.note
	if o.ok {
		s.OK = true
		s.Fails = 0
		s.CoolUntil = time.Time{}
		s.ExcludedUntil = time.Time{}
		s.FailKind = ""
		s.LastOK = now
		r.rollWindowLocked(s, now)
		s.WinCycles++
		if o.bodyHash != "" {
			s.BodyHash = o.bodyHash
			s.CandHash = o.candHash
			s.CandCount = o.candCount
		}
		if o.emitted > 0 {
			s.WinEmitted += o.emitted
			// The first emission opens a trial; once that trial expires the
			// source stays low-yield (emitting again must not refresh the
			// clock every cycle) until a live pass clears EmitSince.
			if s.EmitSince.IsZero() {
				s.EmitSince = now
			}
		}
		if o.changed {
			s.Unchanged = 0
			s.LastChange = now
		} else if s.Unchanged < maxUnchangedStreak {
			s.Unchanged++
		}
		s.NextDue = now.Add(r.pollIntervalLocked(s, now))
		// A source that has never emitted a single candidate after
		// zeroParkCycles fetches is dead weight; park it for the normal park
		// duration instead of polling it forever (it still counts in the
		// zero-yield visibility gauge because CoolUntil stays zero).
		if r.zeroParkCycles > 0 && s.Total == 0 && s.Cycles >= int64(r.zeroParkCycles) {
			s.NextDue = now.Add(r.park)
		}
		return false
	}
	s.OK = false
	s.Fails++
	kind := o.kind
	if kind == "" {
		kind = failKindOther
	}
	s.FailKind = string(kind)

	// Repeated failures quarantine the source for a long window. The streak
	// survives cooldown/park expiry; only a successful fetch clears it. It is
	// scheduled, never deleted from sites.txt. A dead URL (404/410) is already
	// parked 24h per failure, so waiting for the generic threshold takes days;
	// notFoundExcludeAfter short-circuits that when configured.
	excludeAt := r.excludeAfter
	if kind == failKindNotFound && r.notFoundExcludeAfter > 0 {
		excludeAt = r.notFoundExcludeAfter
	}
	if excludeAt > 0 && s.Fails >= excludeAt {
		wasCooling := s.Cooling(now)
		until := now.Add(r.excludeDur)
		s.ExcludedUntil = until
		s.CoolUntil = until
		s.NextDue = until
		return !wasCooling
	}

	switch kind {
	case failKindNotFound:
		// A 404/410 is a dead URL: park immediately instead of burning
		// fetch attempts on it, but keep the source for the next day.
		wasCooling := s.Cooling(now)
		s.CoolUntil = now.Add(r.park)
		s.NextDue = s.CoolUntil
		return !wasCooling
	case failKindCaptcha, failKindBlocked:
		if s.Fails >= r.failLimit {
			wasCooling := s.Cooling(now)
			s.CoolUntil = now.Add(r.park)
			s.NextDue = s.CoolUntil
			return !wasCooling
		}
		s.NextDue = now.Add(r.intervalLocked())
		return false
	case failKindRateLimited:
		// Honor Retry-After when the server sent one; otherwise back off for
		// site_cooldown. Bounded by the park duration so a huge header cannot
		// freeze a source forever.
		wait := o.retryAfter
		if wait <= 0 {
			wait = r.cooldown
		}
		if r.park > 0 && wait > r.park {
			wait = r.park
		}
		wasCooling := s.Cooling(now)
		s.CoolUntil = now.Add(wait)
		s.NextDue = s.CoolUntil
		return !wasCooling
	default: // network / other failures: exponential backoff
		if s.Fails >= r.failLimit {
			exp := s.Fails - r.failLimit
			if exp > 16 {
				exp = 16
			}
			delay := r.cooldown * time.Duration(1<<exp)
			if r.park > 0 && delay > r.park {
				delay = r.park
			}
			wasCooling := s.Cooling(now)
			s.CoolUntil = now.Add(delay)
			s.NextDue = s.CoolUntil
			return !wasCooling
		}
		s.NextDue = now.Add(r.intervalLocked())
		return false
	}
}

// pollIntervalLocked returns how long to wait before the next fetch. A source
// whose content keeps changing stays at the base interval; an unchanged one
// backs off 2x, 4x, then 8x, capped at maxSitePollInterval. Low-yield proven
// sources are fetched lowYieldPollFactor times less often so dead lists stop
// consuming fetch slots and check budget. Sources with no live proxies back
// off faster once they have repeated a few times.
func (r *SiteRegistry) pollIntervalLocked(s *SiteStat, now time.Time) time.Duration {
	var mult time.Duration
	switch {
	case s.Unchanged <= 0:
		mult = 1
	case s.Unchanged <= 2:
		mult = 2
	case s.Unchanged <= 6:
		mult = 4
	default:
		mult = 8
	}
	if s.Unchanged >= 3 && r.alive[s.URL] == 0 {
		mult = 8
	}
	if r.scoreBandLocked(s, now) == bandLowYield {
		mult *= lowYieldPollFactor
	}
	d := r.intervalLocked() * mult
	if d > maxSitePollInterval {
		d = maxSitePollInterval
	}
	return d
}

// Due returns the sources that are due at now, most urgent first: never-fetched
// sources (zero NextDue) lead, then the longest-overdue ones. Input order is
// preserved for equal due times, so callers pass the registry's priority order
// and priority still breaks ties. Sources in failure cooldown are skipped until
// the cooldown expires.
func (r *SiteRegistry) Due(urls []string, now time.Time) []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	type dueItem struct {
		url string
		due time.Time
	}
	items := make([]dueItem, 0, len(urls))
	for _, u := range urls {
		s := r.stats[u]
		if s == nil {
			items = append(items, dueItem{url: u})
			continue
		}
		if s.Cooling(now) {
			continue
		}
		if !s.ExcludedUntil.IsZero() && now.Before(s.ExcludedUntil) {
			continue
		}
		if !s.NextDue.IsZero() && now.Before(s.NextDue) {
			continue
		}
		items = append(items, dueItem{url: u, due: s.NextDue})
	}
	sort.SliceStable(items, func(i, j int) bool {
		if items[i].due.IsZero() != items[j].due.IsZero() {
			return items[i].due.IsZero()
		}
		if !items[i].due.Equal(items[j].due) {
			return items[i].due.Before(items[j].due)
		}
		return false
	})
	out := make([]string, len(items))
	for i := range items {
		out[i] = items[i].url
	}
	return out
}

// SelectDue picks up to limit sources from the due list. It reserves
// explorePercent of the slots for exploration (never-fetched or still in the
// unproven band), then fills the rest from the remaining due sources in the
// order Due produced (most overdue first, registry priority breaking ties);
// leftover slots are backfilled from the remaining exploration sources so a
// cycle never idles while work exists. due must be the result of Due(ordered,
// now) — passing Order() directly would ignore the schedule.
func (r *SiteRegistry) SelectDue(due []string, limit, explorePercent int) []string {
	if limit <= 0 || len(due) <= limit {
		return due
	}
	if explorePercent < 0 {
		explorePercent = 0
	}
	if explorePercent > 100 {
		explorePercent = 100
	}
	quota := limit * explorePercent / 100
	if explorePercent > 0 && quota == 0 {
		quota = 1
	}
	if quota > limit {
		quota = limit
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	explore := make([]string, 0, len(due))
	ranked := make([]string, 0, len(due))
	for _, u := range due {
		s := r.stats[u]
		if s == nil || s.Cycles == 0 || r.scoreBandLocked(s, r.now()) == bandUnproven {
			explore = append(explore, u)
			continue
		}
		ranked = append(ranked, u)
	}

	out := make([]string, 0, limit)
	// Exploration gets its reserved share first (due order preserved).
	takeExplore := quota
	if takeExplore > len(explore) {
		takeExplore = len(explore)
	}
	out = append(out, explore[:takeExplore]...)
	explore = explore[takeExplore:]
	// Ranked sources fill the remaining capacity in due order.
	for _, u := range ranked {
		if len(out) >= limit {
			break
		}
		out = append(out, u)
	}
	// Backfill from the remaining due sources (exploration in urgency order).
	for _, u := range explore {
		if len(out) >= limit {
			break
		}
		out = append(out, u)
	}
	return out
}

// CandidateCap returns the effective per-cycle candidate cap for a source:
// base (0 = unlimited) for productive/exploration sources, but lowYieldCap
// for a source in the low-yield band (proven with no recent live output) so
// dead lists do not keep feeding thousands of candidates into the checker.
func (r *SiteRegistry) CandidateCap(url string, base, lowYieldCap int) int {
	if lowYieldCap <= 0 {
		return base
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	s := r.stats[url]
	if s == nil || s.Cycles == 0 || r.scoreBandLocked(s, r.now()) != bandLowYield {
		return base
	}
	if base <= 0 || lowYieldCap < base {
		return lowYieldCap
	}
	return base
}

// Prune drops stats for sources no longer present in sites.txt, keeping the
// registry and the persisted state bounded to the current list.
func (r *SiteRegistry) Prune(urls []string) {
	keep := make(map[string]struct{}, len(urls))
	for _, u := range urls {
		keep[u] = struct{}{}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for u := range r.stats {
		if _, ok := keep[u]; !ok {
			delete(r.stats, u)
		}
	}
}

type siteStatsFile struct {
	Version   int        `json:"version"`
	Extractor string     `json:"extractor,omitempty"`
	Sites     []SiteStat `json:"sites"`
}

// Save writes the registry atomically. Missing parent directories are
// created; an empty path is a no-op.
func (r *SiteRegistry) Save(path string) error {
	if path == "" {
		return nil
	}
	r.mu.Lock()
	out := make([]SiteStat, 0, len(r.stats))
	for _, s := range r.stats {
		cp := *s
		cp.untracked = false
		cp.Alive = r.alive[s.URL]
		cp.History = cloneHistory(s.History)
		out = append(out, cp)
	}
	fp := r.extractorFingerprint
	r.mu.Unlock()
	sort.Slice(out, func(i, j int) bool { return out[i].URL < out[j].URL })
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil { // #nosec G301 -- data directory needs owner traversal; Windows ACLs apply
			return err
		}
	}
	return writeFileAtomicTo(path, tmpPatternSiteStats, func(w io.Writer) error {
		return json.NewEncoder(w).Encode(siteStatsFile{Version: 3, Extractor: fp, Sites: out})
	})
}

// Load reads a previously saved registry. A missing file is not an error; the
// registry simply starts cold. Entries are capped by maxTrackedSites.
func (r *SiteRegistry) Load(path string) error {
	if path == "" {
		return nil
	}
	data, err := os.ReadFile(path) // #nosec G304 -- path comes from trusted config/data roots
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	var f siteStatsFile
	if err := json.Unmarshal(data, &f); err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	invalidate := r.extractorFingerprint != "" && f.Extractor != r.extractorFingerprint
	for i := range f.Sites {
		s := f.Sites[i]
		if s.URL == "" {
			continue
		}
		if _, exists := r.stats[s.URL]; exists {
			continue
		}
		if f.Version < 3 && s.FailKind == "" && s.Fails > 0 {
			// Version 2 counted failures under the old decay-on-cooldown
			// semantics and had no failure class. Carrying that streak into
			// the park/exclude thresholds would quarantine healthy sources
			// early; keep the schedule timestamps, drop the old counter.
			s.Fails = 0
		}
		if len(r.stats) >= maxTrackedSites {
			break
		}
		if invalidate {
			// Extraction behavior changed: the old body/candidate hashes and
			// validators cannot prove what the new extractor will emit.
			// Clearing validators forces a full 200, clearing NextDue makes the
			// source due now, and the quality/telemetry history survives.
			s.ETag = ""
			s.LastModified = ""
			s.BodyHash = ""
			s.CandHash = 0
			s.CandCount = 0
			s.Unchanged = 0
			s.LastChange = time.Time{}
			s.NextDue = time.Time{}
		}
		s.untracked = false
		s.Alive = 0
		if s.Unchanged > maxUnchangedStreak {
			s.Unchanged = maxUnchangedStreak
		}
		cp := s
		r.stats[s.URL] = &cp
	}
	return nil
}

// UpdateValidators updates the ETag and Last-Modified for a site after a successful fetch.
func (r *SiteRegistry) UpdateValidators(url, etag, lastMod string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	s := r.statLocked(url)
	if s == nil {
		return // registry full: no validators to cache
	}
	if etag != "" {
		s.ETag = etag
	}
	if lastMod != "" {
		s.LastModified = lastMod
	}
}

// Site returns a copy of one source's stats (nil when unknown).
func (r *SiteRegistry) Site(url string) *SiteStat {
	r.mu.Lock()
	defer r.mu.Unlock()
	s, ok := r.stats[url]
	if !ok {
		return nil
	}
	cp := *s
	cp.Alive = r.alive[url]
	cp.History = cloneHistory(s.History)
	return &cp
}

// cloneHistory copies the hourly quality ring so callers can read a snapshot
// without racing SetAlive's append.
func cloneHistory(h []SourceQualitySample) []SourceQualitySample {
	if len(h) == 0 {
		return nil
	}
	cp := make([]SourceQualitySample, len(h))
	copy(cp, h)
	return cp
}

// Snapshot returns a copy of every tracked site, ordered by priority.
func (r *SiteRegistry) Snapshot() []SiteStat {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]SiteStat, 0, len(r.stats))
	for _, s := range r.stats {
		cp := *s
		cp.Alive = r.alive[s.URL]
		cp.History = cloneHistory(s.History)
		out = append(out, cp)
	}
	r.sortLocked(out)
	return out
}

// ZeroYield reports sources that are due now, have been fetched at least
// minCycles times, have never emitted a candidate (Total == 0), and are not
// in cooldown. Sources parked by the zero-yield policy (NextDue in the future)
// are excluded: they are not burning a fetch slot right now. It returns the
// count and up to sampleLimit URLs (sorted, so a log line is stable between
// minutes).
//
// This is a visibility probe, not a policy: scoreLocked already puts a
// productive source ahead of these, Order already rotates the unproven, and
// Failed already cools the ones that keep erroring. The missing piece was a
// periodic line that names a source burning fetch slots with nothing to show.
func (r *SiteRegistry) ZeroYield(minCycles, sampleLimit int) (count int, sample []string) {
	if minCycles < 1 {
		minCycles = 1
	}
	now := r.now()
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, s := range r.stats {
		if s.untracked || s.Cycles < int64(minCycles) || s.Total != 0 || s.Cooling(now) {
			continue
		}
		if !s.NextDue.IsZero() && now.Before(s.NextDue) {
			continue
		}
		count++
		if sampleLimit <= 0 || len(sample) < sampleLimit {
			sample = append(sample, s.URL)
		}
	}
	sort.Strings(sample)
	return count, sample
}

// SetAlive replaces the per-source live counts (from the bucket) and recomputes
// priorities. A rise in a source's live count is a live pass: the strongest
// recovery signal, so it ends the trial immediately, stamps LastLive into the
// recent window, and pulls an idle backoff schedule back to the base interval.
func (r *SiteRegistry) SetAlive(counts map[string]int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now()
	for url, s := range r.stats {
		prev := r.alive[url]
		cur := counts[url]
		if cur <= prev {
			continue
		}
		r.rollWindowLocked(s, now)
		s.WinLive += cur - prev
		s.LastLive = now
		s.EmitSince = time.Time{}
		if !s.Cooling(now) {
			base := r.intervalLocked()
			if !s.NextDue.IsZero() && s.NextDue.After(now.Add(base)) {
				s.NextDue = now.Add(base)
			}
		}
	}
	r.alive = counts
	// Hourly quality history: sample the current yield for every tracked
	// source at most once per hour (bounded ring).
	for url, s := range r.stats {
		if s.untracked {
			continue
		}
		if !s.LastQuality.IsZero() && now.Sub(s.LastQuality) < time.Hour {
			continue
		}
		s.LastQuality = now
		alive := counts[url]
		yield := 0.0
		if s.Total > 0 {
			yield = float64(alive) * 100 / float64(s.Total)
		}
		s.History = append(s.History, SourceQualitySample{Time: now, Yield: yield, Alive: alive, Total: s.Total})
		if len(s.History) > sourceHistoryMax {
			s.History = s.History[len(s.History)-sourceHistoryMax:]
		}
	}
}

// sortLocked orders sites best-first. Known-good, high-yield sources lead; sites
// that have never been fetched get a rotating jitter so each cycle explores a
// different slice of them instead of starving the same head of the alphabet.
//
// The jitter is the same one Order uses (see scoreLocked), so the admin table
// and the actual fetch order agree.
func (r *SiteRegistry) sortLocked(out []SiteStat) {
	for i := range out {
		out[i].Priority = r.scoreLocked(&out[i], r.cycle)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Priority != out[j].Priority {
			return out[i].Priority > out[j].Priority
		}
		return out[i].URL < out[j].URL
	})
}

// Priority bands: productive proven > exploration (untried, or a source
// without a recent live pass while a trial is running) > low-yield proven >
// failing > cooling. The bands are far wider than any in-band score, so one
// update can never jump a band.
const (
	bandCooling    int64 = 0
	bandFailing    int64 = 1 << 20
	bandLowYield   int64 = 2 << 20
	bandUnproven   int64 = 3 << 20
	bandProductive int64 = 4 << 20
	bandSpan       int64 = 1 << 20
	inBandMax            = bandSpan - 1
	priorityJitter       = 1000 // width of the rotating slice within a band
)

// scoreBandLocked classifies one source from its recent evidence:
//   - cooling: in failure cooldown (always last);
//   - failing: last fetch failed;
//   - productive: proven, with live proxies now or a live pass within
//     sourceWindow;
//   - exploration: never fetched, or no recent live pass with a trial still
//     running (new candidates awaiting validation) or frozen by a probe
//     outage;
//   - low-yield: proven with no recent live result and no trial (dead ratio
//     or zero yield).
func (r *SiteRegistry) scoreBandLocked(s *SiteStat, now time.Time) int64 {
	if s.Cooling(now) {
		return bandCooling
	}
	if s.Cycles > 0 && !s.OK {
		return bandFailing
	}
	if s.Cycles == 0 {
		return bandUnproven
	}
	if r.productiveLocked(s, now) {
		return bandProductive
	}
	if r.probeOutage || r.trialLocked(s, now) {
		return bandUnproven
	}
	return bandLowYield
}

func (r *SiteRegistry) productiveLocked(s *SiteStat, now time.Time) bool {
	if r.alive[s.URL] > 0 {
		return true
	}
	return !s.LastLive.IsZero() && now.Sub(s.LastLive) <= sourceWindow
}

// trialLocked reports whether fresh candidates still deserve the exploration
// band. A source that emitted sourceDeadBurst candidates without a single live
// pass after sourceDeadGrace is dead evidence even before the full trial ends:
// that is the dead-ratio + fetch-cost guard.
func (r *SiteRegistry) trialLocked(s *SiteStat, now time.Time) bool {
	if s.EmitSince.IsZero() {
		return false
	}
	elapsed := now.Sub(s.EmitSince)
	if elapsed < 0 {
		elapsed = 0
	}
	if elapsed >= sourceTrialWindow {
		return false
	}
	if s.WinLive == 0 && s.WinEmitted >= sourceDeadBurst && elapsed >= sourceDeadGrace {
		return false
	}
	return true
}

func clampInBand(v int64) int64 {
	if v < 0 {
		return 0
	}
	if v > inBandMax {
		return inBandMax
	}
	return v
}

// scoreLocked is the fetch-order score. Recent live yield decides the
// productive band; low-yield proven sources sink below exploration so dead
// lists stop taking slots from untried ones; failing and cooling sources sink
// further. Within a band, live output dominates and emission volume is treated
// as cost.
//
// epoch is the current cycle. It fixes the jitter for exploration sources:
// Order and sortLocked used to jitter them differently, so the admin page
// showed a fetch order that the collector never used.
func (r *SiteRegistry) scoreLocked(s *SiteStat, epoch int64) int64 {
	if s.Cycles == 0 {
		return bandUnproven + jitterScore(s.URL, epoch)
	}
	now := r.now()
	switch r.scoreBandLocked(s, now) {
	case bandProductive:
		alive := int64(r.alive[s.URL])
		v := alive*8 + int64(s.WinLive)*4 - int64(s.WinEmitted)/50
		return bandProductive + clampInBand(v)
	case bandUnproven:
		return bandUnproven + jitterScore(s.URL, epoch)
	case bandLowYield:
		cost := int64(s.WinCycles)*100 + int64(s.WinEmitted)
		if cost > inBandMax/2 {
			cost = inBandMax / 2
		}
		return bandLowYield + inBandMax/2 - cost
	case bandFailing:
		fails := int64(s.Fails)
		if fails > inBandMax/2/16 {
			fails = inBandMax / 2 / 16
		}
		return bandFailing + inBandMax/2 - fails*16
	default: // bandCooling
		v := int64(inBandMax / 2)
		if r.cooldown > 0 && !s.CoolUntil.IsZero() {
			remain := s.CoolUntil.Sub(now)
			if remain < 0 {
				remain = 0
			}
			if remain > r.cooldown {
				remain = r.cooldown
			}
			v = inBandMax/2 - int64(float64(remain)/float64(r.cooldown)*float64(inBandMax/2))
		}
		return bandCooling + clampInBand(v)
	}
}

// jitterScore is the deterministic-per-cycle jitter for exploration sources,
// so the whole list is sorted against one stable value instead of a re-rolled
// one.
func jitterScore(url string, epoch int64) int64 {
	if epoch < 0 {
		epoch = 0
	}
	return int64((hashStr(url) + uint64(epoch)*2654435761) % priorityJitter)
}

// Order returns the current fetch order for the given source list: every URL of
// the list, best source first. URLs without a stat entry score as unproven.
func (r *SiteRegistry) Order(urls []string) []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.cycle++
	epoch := r.cycle
	out := make([]*SiteStat, 0, len(urls))
	for _, u := range urls {
		s := r.statLocked(u)
		if s == nil {
			// Registry full and this URL is new. Score it as unproven without
			// tracking it: dropping it from the fetch order would silently stop
			// collecting from it entirely.
			out = append(out, &SiteStat{URL: u, Priority: bandUnproven + jitterScore(u, epoch), untracked: true})
			continue
		}
		out = append(out, s)
	}
	// Score tracked entries. untracked bool marks the synthesized ones, whose
	// Priority is already final: using Priority==0 as the sentinel instead
	// froze the jitter of every tracked unproven source at its first Order,
	// because scoring writes Priority back into the registry.
	for _, s := range out {
		if s.untracked {
			continue
		}
		s.Priority = r.scoreLocked(s, epoch)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Priority != out[j].Priority {
			return out[i].Priority > out[j].Priority
		}
		return out[i].URL < out[j].URL
	})
	res := make([]string, len(out))
	for i, s := range out {
		res[i] = s.URL
	}
	return res
}

// statLocked returns the tracked stat for url, creating it if there is room.
// It returns nil when the registry is full and the URL is new.
//
// Callers must handle nil: they used to receive a scratch &SiteStat that was
// never stored, so Record/Failed mutated an object that was immediately thrown
// away — every counter and the cooldown silently did nothing for untracked
// sources, with no indication that telemetry had stopped for them.
func (r *SiteRegistry) statLocked(url string) *SiteStat {
	if s, ok := r.stats[url]; ok {
		return s
	}
	if len(r.stats) >= maxTrackedSites {
		return nil
	}
	s := &SiteStat{URL: url}
	r.stats[url] = s
	return s
}

func hashStr(s string) uint64 {
	var h uint64 = 1469598103934665603
	for i := 0; i < len(s); i++ {
		h ^= uint64(s[i])
		h *= 1099511628211
	}
	return h
}
