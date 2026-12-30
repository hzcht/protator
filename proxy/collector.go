package proxy

import (
	"context"
	"fmt"
	"log"
	"math/rand/v2"
	"net/http"
	"net/http/cookiejar"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hzcht/protator/internal/logx"
)

// Collector scrapes proxy-list pages (HTTP first, browser as fallback) and
// pushes extracted candidates into the validation pipeline.
type Collector struct {
	cfg *Config
	// cfgPtr holds the hot-reload snapshot; cfg is the bootstrap value for
	// tests that build a Collector literal. Readers go through config().
	cfgPtr  atomic.Pointer[Config]
	ext     *Extractor
	client  *http.Client
	jar     http.CookieJar
	browser *browserPool
	bucket  *Bucket
	pool    *CandidatePool
	stats   *SiteRegistry
	// SLO intake controller state. intakeSaturated latches at ProvenHighWater
	// and clears at ProvenLowWater so intake cannot flap around a single
	// threshold.
	intakeMu        sync.Mutex
	intakeSaturated bool
	// plainSeq counts plain candidates seen while the latch is paused; the
	// deterministic mod-100 sequence decides which ones slip through as the
	// trickle share (atomic: emit runs on concurrent site goroutines).
	plainSeq int64
	// publishSeq is the same deterministic share for the publication feed:
	// anonymous plain candidates from public sites that bypass the paused
	// latch so the public list does not drain at high water.
	publishSeq int64
	seen       map[string]time.Time
	seenMu     sync.Mutex
	// seenSwept is when the last expiry sweep of seen ran, so the sweep is
	// amortized over time instead of running on every candidate once the map
	// is over its cap (see seenRecently).
	seenSwept time.Time

	// transportCache caches http.Transport per proxy address for via-proxy
	// fetches. The via-proxy fallback tries a different upstream on every
	// failure, so it is bounded: each entry pins idle connections until the
	// LRU evicts and closes it.
	transportCache transportCache
}

// collectorTransportCacheMax bounds the via-proxy transport cache. Matches the
// checker's own cap.
const collectorTransportCacheMax = 1000

var defaultUAs = []string{
	"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36",
	"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Safari/605.1.15",
	"Mozilla/5.0 (X11; Linux x86_64; rv:121.0) Gecko/20100101 Firefox/121.0",
}

// config returns the active configuration snapshot.
func (c *Collector) config() *Config {
	if p := c.cfgPtr.Load(); p != nil {
		return p
	}
	return c.cfg
}

// SetConfig publishes a new configuration snapshot for hot-reload.
func (c *Collector) SetConfig(cfg *Config) {
	if cfg != nil {
		c.cfgPtr.Store(cfg)
	}
}

// NewCollector builds the collector, compiling the site-specific regexes.
func NewCollector(cfg *Config, bucket *Bucket) (*Collector, error) {
	ext, err := NewExtractor(mustLoadRegexes(cfg.Collector.RegexFile))
	if err != nil {
		return nil, err
	}
	c := &Collector{
		cfg:    cfg,
		ext:    ext,
		bucket: bucket,
		stats:  NewSiteRegistry(cfg.Collector.SiteMaxFails, cfg.Collector.SiteCooldown.Duration),
		seen:   make(map[string]time.Time),
		client: &http.Client{
			Timeout: cfg.Collector.HTTPTimeout.Duration,
			Transport: &http.Transport{
				Proxy:               nil,
				MaxIdleConns:        cfg.Collector.FetchWorkers * 2,
				MaxIdleConnsPerHost: 4,
				IdleConnTimeout:     90 * time.Second,
			},
		},
	}
	c.stats.SetBaseInterval(cfg.Collector.CycleSleep.Duration)
	c.stats.SetFailurePolicy(cfg.Collector.SiteParkDuration.Duration, cfg.Collector.SiteExcludeDuration.Duration, cfg.Collector.SiteExcludeAfter)
	c.stats.SetSourceHygiene(cfg.Collector.SiteNotFoundExcludeAfter, cfg.Collector.SiteZeroYieldParkCycles)
	c.stats.SetExtractorFingerprint(ext.fingerprint())
	if jar, err := cookiejar.New(nil); err == nil {
		c.jar = jar
		c.client.Jar = jar
	}
	if cfg.Collector.UseBrowser {
		c.browser = newBrowserPool(cfg.Collector.BrowserHead, cfg.Collector.PageTimeout.Duration)
	}
	c.cfgPtr.Store(cfg)
	return c, nil
}

// Stats exposes the per-source telemetry registry (admin page / diagnostics).
func (c *Collector) Stats() *SiteRegistry { return c.stats }

// SetPool wires the persisted candidate pool so the SLO intake controller can
// archive plain candidates when the proven tier is full instead of discarding
// the discovered IPs. Tests may leave it nil.
func (c *Collector) SetPool(pool *CandidatePool) { c.pool = pool }

// aliveBySource returns the bucket's per-source live counts, tolerating a nil
// bucket (tests build a collector without one to exercise fetching only).
func (c *Collector) aliveBySource() map[string]int {
	if c.bucket == nil {
		return nil
	}
	return c.bucket.SourceCounts()
}

// Run runs collection cycles forever until ctx is cancelled. A non-nil wake
// channel lets an external watchdog (e.g. empty-queue alert) kick an
// immediate cycle instead of waiting out CycleSleep.
func (c *Collector) Run(ctx context.Context, out chan<- Candidate, wake <-chan struct{}) {
	if err := c.stats.Load(c.config().Collector.StateFile); err != nil {
		log.Printf("collector: state %s: %v (starting cold)", c.config().Collector.StateFile, err)
	}
	defer c.saveStats()
	force := false
	for {
		// Per cycle, not per run: a panic in one cycle (a malformed sites.txt
		// line, a registry edge) must cost that cycle, not the collector —
		// without it the only producer of fresh candidates dies silently and
		// the queue starves over days.
		func() {
			defer RecoverPanic("collector: cycle")
			defer c.saveStats()
			if n := c.collectStatic(ctx, out); n > 0 {
				Stats.CandidatesEmitted.Add(int64(n))
			}
			if n := c.collectPrivate(ctx, out); n > 0 {
				Stats.CandidatesEmitted.Add(int64(n))
			}
			sites, err := LoadSites(c.config().Collector.SitesFile)
			if err != nil {
				log.Printf("collector: %v", err)
			} else {
				c.stats.Track(sites)
				c.stats.Prune(sites)
				c.stats.SetAlive(c.aliveBySource())
				ordered := c.stats.Order(sites)
				now := time.Now()
				forced := force
				due := ordered
				if forced {
					due = c.stats.FilterExcluded(ordered)
				} else {
					due = c.stats.Due(ordered, now)
					if skipped := len(ordered) - len(due); skipped > 0 {
						Stats.CollectorSitesSkippedNotDue.Add(int64(skipped))
					}
				}
				force = false
				if n := c.config().Collector.MaxSitesPerCycle; n > 0 && len(due) > n {
					if forced {
						// A forced wake bypasses the schedule but still uses
						// the priority-ordered head.
						due = due[:n]
					} else {
						// Urgency-ordered selection with an exploration
						// reserve: untried/unproven sources keep a quota while
						// the rest follows the due order (overdue first,
						// priority breaks ties), so no due source starves.
						due = c.stats.SelectDue(due, n, c.config().Collector.SourceExplorePercent)
					}
				}
				if len(due) == 0 {
					// Still a completed loop iteration: keeps the collector
					// heartbeat fresh while every source backs off, so the
					// stale watchdog does not mistake patience for a wedge.
					Stats.CollectorCycles.Add(1)
					logx.Debugf("collector: no sources due this cycle")
				} else {
					c.cycle(ctx, due, out)
				}
			}
		}()
		select {
		case <-ctx.Done():
			return
		case <-wake:
			force = true
			log.Printf("collector: wake (emergency cycle)")
		case <-time.After(c.config().Collector.CycleSleep.Duration):
		}
	}
}

// saveStats persists per-source state. A failed write never stops collection:
// the next cycle retries, and a cold start only loses ETag/backoff hints.
func (c *Collector) saveStats() {
	if c.config().Collector.StateFile == "" {
		return
	}
	if err := c.stats.Save(c.config().Collector.StateFile); err != nil {
		log.Printf("collector: save state %s: %v", c.config().Collector.StateFile, err)
	}
}

// collectStatic reads collector.static_links_file (share links or a
// subscription profile document) and emits its candidates through the same
// dedup/attribution path as scraped sites. seenRecently still applies, so an
// unchanged file is not re-submitted to the checker every cycle.
func (c *Collector) collectStatic(ctx context.Context, out chan<- Candidate) int {
	path := strings.TrimSpace(c.config().Collector.StaticLinksFile)
	if path == "" {
		return 0
	}
	// os.Root keeps the read scoped to the configured file's directory: the
	// path comes from the operator config, but resolving through a root also
	// rejects any accidental traversal in it (gosec G304).
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		if !os.IsNotExist(err) {
			log.Printf("collector: static %s: %v", path, err)
		}
		return 0
	}
	defer func() { _ = root.Close() }()
	body, err := root.ReadFile(filepath.Base(path))
	if err != nil {
		if !os.IsNotExist(err) {
			log.Printf("collector: static %s: %v", path, err)
		}
		return 0
	}
	cands := c.ext.Extract(body)
	if len(cands) == 0 {
		return 0
	}
	n := c.emit(ctx, "static://"+path, cands, out)
	if n > 0 {
		log.Printf("collector: static %s -> %d candidates (%d new)", path, len(cands), n)
	}
	return n
}

// collectPrivate reads the operator-owned private/paid file (share links or a
// subscription profile document) and emits its candidates as private entries
// under source private://<path>. Private candidates bypass the SLO pause and
// are never exported or published.
func (c *Collector) collectPrivate(ctx context.Context, out chan<- Candidate) int {
	pc := c.config().Private
	if !pc.Enabled {
		return 0
	}
	path := strings.TrimSpace(pc.File)
	if path == "" {
		return 0
	}
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		if !os.IsNotExist(err) {
			log.Printf("collector: private %s: %v", path, err)
		}
		return 0
	}
	defer func() { _ = root.Close() }()
	body, err := root.ReadFile(filepath.Base(path))
	if err != nil {
		if !os.IsNotExist(err) {
			log.Printf("collector: private %s: %v", path, err)
		}
		return 0
	}
	cands := c.ext.Extract(body)
	if len(cands) == 0 {
		return 0
	}
	for i := range cands {
		cands[i].Private = true
	}
	n := c.emit(ctx, "private://"+path, cands, out)
	if n > 0 {
		log.Printf("collector: private %s -> %d candidates (%d new)", path, len(cands), n)
	}
	return n
}

// cycle fetches the given sites concurrently (limited by fetch_workers). The
// scheduler (SelectDue) already caps the cycle at max_sites_per_cycle; the cap
// is re-applied here as a safety net for direct callers.
func (c *Collector) cycle(ctx context.Context, sites []string, out chan<- Candidate) {
	if n := c.config().Collector.MaxSitesPerCycle; n > 0 && len(sites) > n {
		sites = sites[:n]
	}
	var wg sync.WaitGroup
	var okSites, failSites int64
	var totalCands int64
	sem := make(chan struct{}, c.config().Collector.FetchWorkers)
sitesLoop:
	for _, site := range sites {
		select {
		case <-ctx.Done():
			// Stop scheduling, but still wait for the in-flight fetches: they
			// are (now) ctx-bound and call MarkServeOK/Promote/Remove on the
			// bucket, which must not race the deferred shutdown saves.
			break sitesLoop
		case sem <- struct{}{}:
		}
		wg.Add(1)
		go func(url string) {
			defer wg.Done()
			defer func() { <-sem }()
			// Per site: this parses arbitrary scraped HTML and browser output.
			// A panic here would otherwise exit the process, and wg.Wait below
			// would never return, so the recovery has to come after wg.Done.
			defer RecoverPanic("collector: site " + url)
			// Counted even when fetch panics (the defers run before the
			// recovery): this is the collector's progress heartbeat, and a
			// panicking fetch is progress — the site's turn ended.
			defer Stats.CollectorSiteDones.Add(1)
			// A source quarantined between schedule selection and its turn
			// (admin reset/other worker) is skipped without being reported as
			// ok or failed: its fetch never ran.
			if c.stats.Excluded(url) {
				return
			}
			if n := c.fetch(ctx, url, out); n >= 0 {
				atomic.AddInt64(&okSites, 1)
				atomic.AddInt64(&totalCands, int64(n))
			} else {
				atomic.AddInt64(&failSites, 1)
			}
		}(site)
	}
	wg.Wait()
	c.stats.SetAlive(c.aliveBySource())
	Stats.CollectorCycles.Add(1)
	Stats.CollectorSitesOK.Add(okSites)
	Stats.CollectorSitesFailed.Add(failSites)
	Stats.CandidatesEmitted.Add(totalCands)
	log.Printf("collector: cycle done (%d sites: %d ok, %d failed, %d candidates)",
		len(sites), okSites, failSites, totalCands)
}

// fetch processes a single site: try a plain GET, then retry through random
// live proxies on failure, and finally fall back to the browser.
// Returns the number of candidates emitted, or -1 when all attempts failed.
func (c *Collector) fetch(ctx context.Context, site string, out chan<- Candidate) int {
	// Quarantined sources (site_exclude_after consecutive failures) are skipped
	// even on a forced wake; "retry now" in the admin clears the state early.
	if c.stats.Excluded(site) {
		return 0
	}
	// A source still in failure cooldown gets a cheap direct attempt only (no
	// proxy retries, no browser). Due skips cooling sources until CoolUntil
	// expires, so in normal operation this branch is reached only on a forced
	// wake (or a direct fetch call) while the cooldown is still armed.
	if c.stats.Failed(site) {
		r := c.extractHTTP(ctx, site)
		if r.unchanged {
			c.recordUnchanged(site, r)
			return 0
		}
		if len(r.cands) > 0 {
			n := c.emit(ctx, site, r.cands, out)
			c.recordFetch(site, true, len(r.cands), n, r)
			return n
		}
		if r.notModified {
			// Healthy, nothing new — this is what a cooling ETag'd source
			// answers every cycle; recording it as a failure kept it in
			// cooldown forever.
			c.recordFetch(site, true, 0, 0, r)
			return 0
		}
		c.recordFetch(site, false, 0, 0, r)
		log.Printf("collector: %s -> cooling [%s]", site, r.note)
		return -1
	}

	r := c.extractHTTP(ctx, site)
	if r.unchanged {
		c.recordUnchanged(site, r)
		return 0
	}
	if len(r.cands) > 0 {
		n := c.emit(ctx, site, r.cands, out)
		c.recordFetch(site, true, len(r.cands), n, r)
		return n
	}
	if r.notModified {
		c.recordFetch(site, true, 0, 0, r)
		return 0
	}
	directNote := r.note
	directKind := r.kind
	directRetry := r.retryAfter
	var viaKinds []failKind
	var viaRetry time.Duration

	// Retry through random live proxies from the queue. Each attempt feeds
	// back into the proxy's health: collection is real traffic and must help
	// the pool converge, otherwise dead devices keep looking fresh forever
	// and the via-proxy fallback never recovers.
	retries := c.config().Collector.FetchRetries
	if retries > 0 && c.bucket != nil && c.bucket.Len() > 0 {
		var viaNotes []string
		// Filter the retry pool by schema before spending attempts: net/http
		// cannot route through socks4/vless/trojan/ss, and re-picking until a
		// usable proxy appeared was a bounded lottery when most of the queue
		// was unsupported. The snapshot is taken once, outside any network
		// attempt, and reservoir-sampled so the head of the queue cannot
		// dominate every fetch.
		skipBefore := Stats.ViaProxySchemaSkipped.Load()
		usable := c.viaProxyPool(retries * 4)
		skipped := int(Stats.ViaProxySchemaSkipped.Load() - skipBefore)
		for attempt := 0; attempt < retries && len(usable) > 0; {
			p := usable[0]
			usable = usable[1:]
			attempt++
			r = c.extractViaProxy(ctx, site, p)
			if r.unchanged {
				c.recordUnchanged(site, r)
				return 0
			}
			if len(r.cands) > 0 {
				p.MarkServeOK(0)
				c.bucket.Promote(p) // served a genuine fetch: earn the hot tail
				logx.Debugf("collector: %s ok via %s attempt %d", site, p.LogURL(), attempt+1)
				n := c.emit(ctx, site, r.cands, out)
				c.recordFetch(site, true, len(r.cands), n, r)
				return n
			}
			if r.notModified {
				c.recordFetch(site, true, 0, 0, r)
				return 0
			}
			switch {
			case r.proxyFault:
				// The attempt died on the proxy (EOF / timeout / device-junk
				// status / proxy TLS): charge it like every other serving path.
				if fails := p.MarkServeFail(); fails >= int64(c.config().Server.ServeMaxFails) {
					c.bucket.Remove(p)
				}
			default:
				// Target-side block or an unreachable-but-answering page: the
				// proxy itself is healthy, leave its counters alone.
			}
			viaNotes = append(viaNotes, r.note)
			noteViaFailure(r, &viaKinds, &viaRetry)
		}
		if skipped > 0 {
			viaNotes = append(viaNotes, fmt.Sprintf("skipped %d unusable-schema picks", skipped))
		}
		if len(viaNotes) > 0 {
			log.Printf("collector: %s -> direct [%s]; via-proxy [%s]", site, directNote, strings.Join(viaNotes, " | "))
		}
	}

	// Last resort: browser.
	if c.browser != nil {
		if body, err := c.browser.text(ctx, site); err == nil && len(body) > 0 {
			bodyBytes := []byte(body)
			bodyHash := bodyHashBytes(bodyBytes)
			if candHash, candCount, ok := c.unchangedBody(site, bodyHash); ok {
				r := fetchResult{
					note:      "browser unchanged",
					bodyHash:  bodyHash,
					candHash:  candHash,
					candCount: candCount,
					unchanged: true,
				}
				c.recordUnchanged(site, r)
				return 0
			}
			cands := c.ext.Extract(bodyBytes)
			r := fetchResult{
				cands:     cands,
				note:      "browser",
				bodyHash:  bodyHash,
				candHash:  candidateSetHash(cands),
				candCount: len(cands),
			}
			if c.unchangedContent(site, r.bodyHash, r.candHash, r.candCount) {
				r.unchanged = true
				r.note = "browser unchanged"
				c.recordUnchanged(site, r)
				return 0
			}
			if len(cands) > 0 {
				n := c.emit(ctx, site, cands, out)
				c.recordFetch(site, true, len(cands), n, r)
				return n
			}
		} else if err != nil {
			log.Printf("collector: browser %s: %v", site, err)
		}
	}
	if directRetry > viaRetry {
		viaRetry = directRetry
	}
	c.recordFetch(site, false, 0, 0, fetchResult{
		note:       directNote,
		kind:       aggregateFailKind(directKind, viaKinds),
		retryAfter: viaRetry,
	})
	log.Printf("collector: %s -> 0 candidates (all attempts failed)", site)
	return -1
}

// unchangedBody is the pre-extraction fast path: a body whose SHA-256 matches
// the stored fingerprint is guaranteed to extract to the same candidates, so
// the collector can skip Extract (and any candidate allocation) entirely and
// reuse the stored candidate fingerprint/count.
func (c *Collector) unchangedBody(site, bodyHash string) (uint64, int, bool) {
	s := c.stats.Site(site)
	if s == nil || s.BodyHash == "" || s.BodyHash != bodyHash {
		return 0, 0, false
	}
	return s.CandHash, s.CandCount, true
}

// unchangedContent reports whether the fetched body or its extracted socket
// set matches what this source produced last time. A changed body whose
// candidate set is identical (timestamps, ads, reordering) is still skipped.
func (c *Collector) unchangedContent(site, bodyHash string, candHash uint64, candCount int) bool {
	s := c.stats.Site(site)
	if s == nil || s.BodyHash == "" {
		return false
	}
	if s.BodyHash == bodyHash {
		return true
	}
	return s.CandHash == candHash && s.CandCount == candCount
}

func (c *Collector) recordUnchanged(site string, r fetchResult) {
	Stats.CollectorSitesUnchanged.Add(1)
	c.recordFetch(site, true, r.candCount, 0, r)
	logx.Debugf("collector: %s unchanged (%s)", site, r.note)
}

// recordFetch files one fetch attempt in the per-source registry and logs the
// transition into failure cooldown.
func (c *Collector) recordFetch(site string, ok bool, found, emitted int, r fetchResult) {
	changed := ok && !r.unchanged && !r.notModified
	if c.stats.recordFetchKind(site, fetchOutcome{ok: ok, found: found, emitted: emitted, changed: changed, bodyHash: r.bodyHash, candHash: r.candHash, candCount: r.candCount, note: r.note, kind: r.kind, retryAfter: r.retryAfter}) {
		if s := c.stats.Site(site); s != nil {
			if !s.ExcludedUntil.IsZero() && s.ExcludedUntil.Equal(s.CoolUntil) {
				log.Printf("collector: %s excluded until %s after %d failures (%s)",
					site, s.ExcludedUntil.Format(time.RFC3339), s.Fails, s.FailKind)
			} else {
				log.Printf("collector: %s cooling down until %s after %d failures (%s)",
					site, s.CoolUntil.Format(time.RFC3339), s.Fails, s.FailKind)
			}
		}
	}
}

// viaProxyPool picks up to limit random queue entries the HTTP fetch path can
// actually route through. Rejected entries are charged once (batch add) to
// ViaProxySchemaSkipped; the reservoir keeps the sample representative on a
// large queue, and the final shuffle avoids always trying the same head.
func (c *Collector) viaProxyPool(limit int) []*Proxy {
	if limit <= 0 || c.bucket == nil {
		return nil
	}
	snap := c.bucket.Snapshot()
	out := make([]*Proxy, 0, limit)
	usable, skipped := 0, 0
	for _, p := range snap {
		if viaProxyUsable(p) {
			usable++
			if len(out) < limit {
				out = append(out, p)
			} else if j := rand.IntN(usable); j < limit { // #nosec G404 -- selection jitter, not cryptographic
				out[j] = p
			}
			continue
		}
		skipped++
	}
	Stats.ViaProxySchemaSkipped.Add(int64(skipped))
	rand.Shuffle(len(out), func(i, j int) { out[i], out[j] = out[j], out[i] })
	return out
}

// intakeIsSaturated reports whether the SLO intake controller is in its
// saturated state: at ProvenHighWater it latches on, at ProvenLowWater it
// latches off. While saturated, emit archives most plain candidates instead
// of spending checker budget on them; encrypted protocols pass through
// because they feed the stable slice and the home gate, and a small trickle
// of plain candidates keeps flowing while proven is below high water so a
// long pause between low and high water does not starve the serving tier.
func (c *Collector) intakeIsSaturated() bool {
	high := c.config().Collector.ProvenHighWater
	if c.bucket == nil || high <= 0 {
		return false
	}
	low := c.config().Collector.ProvenLowWater
	if low <= 0 || low >= high {
		low = high / 2
	}
	proven := c.bucket.ProvenCount()
	c.intakeMu.Lock()
	defer c.intakeMu.Unlock()
	if !c.intakeSaturated && proven >= high {
		c.intakeSaturated = true
		log.Printf("collector: proven=%d >= high water %d: pausing bulk plain intake (trickle %d%% + encrypted continue)",
			proven, high, c.plainTricklePercent())
	} else if c.intakeSaturated && proven <= low {
		c.intakeSaturated = false
		log.Printf("collector: proven=%d <= low water %d: resuming plain intake", proven, low)
	}
	return c.intakeSaturated
}

func (c *Collector) plainTricklePercent() int {
	pct := c.config().Collector.PlainIntakeTricklePercent
	if pct < 0 {
		return 0
	}
	if pct > 100 {
		return 100
	}
	return pct
}

// intakeTrickleAllowed reports whether the paused latch may still admit its
// trickle: only while proven is below high water. At/above high water the
// pause is total for plain candidates so the proven tier drains toward target.
func (c *Collector) intakeTrickleAllowed() bool {
	high := c.config().Collector.ProvenHighWater
	if c.bucket == nil || high <= 0 {
		return false
	}
	return c.bucket.ProvenCount() < high
}

// plainTrickleAdmits decides one paused plain candidate deterministically:
// every 100 consecutive candidates admit exactly percent of them.
func (c *Collector) plainTrickleAdmits() bool {
	pct := c.plainTricklePercent()
	if pct <= 0 {
		return false
	}
	if pct >= 100 {
		return true
	}
	n := atomic.AddInt64(&c.plainSeq, 1) - 1
	return int(n%100) < pct
}

func (c *Collector) publishIntakePercent() int {
	pct := c.config().Collector.PublishIntakePercent
	if pct <= 0 {
		return 0 // negative disables; Config.fillDefaults applies the 5% default
	}
	if pct > 100 {
		pct = 100
	}
	return pct
}

// publishIntakeAdmits decides whether one anonymous plain candidate from a
// public HTTP(S) source bypasses the saturated SLO latch as part of the
// publication feed quota. Private/static sources and credentialed candidates
// never bypass: those must not become public-list entries.
func (c *Collector) publishIntakeAdmits(site string, cand Candidate) bool {
	if !strings.HasPrefix(site, "http://") && !strings.HasPrefix(site, "https://") {
		return false
	}
	switch cand.Schema {
	case "", "http", "https", "socks4", "socks5":
	default:
		return false
	}
	if cand.HasCredentials() {
		return false
	}
	pct := c.publishIntakePercent()
	if pct >= 100 {
		return true
	}
	n := atomic.AddInt64(&c.publishSeq, 1) - 1
	return int(n%100) < pct
}

func (c *Collector) emit(ctx context.Context, site string, cands []Candidate, out chan<- Candidate) int {
	n := c.config().Collector.MaxCandidatesPerSite
	if c.stats != nil {
		n = c.stats.CandidateCap(site, n, c.config().Collector.LowYieldCandidatesPerSite)
	}
	if n > 0 && len(cands) > n {
		// Uniform stride instead of a plain head-slice: huge generated lists
		// are often grouped by region/protocol, and a head-slice would re-test
		// the same cluster on every cycle while the tail stays cold forever.
		// The persisted pool re-probes the rest, so nothing is permanently lost.
		step := len(cands) / n
		sampled := make([]Candidate, 0, n)
		for i := 0; i < len(cands) && len(sampled) < n; i += step {
			sampled = append(sampled, cands[i])
		}
		logx.Debugf("collector: %s capped %d -> sampled %d candidates", site, len(cands), len(sampled))
		cands = sampled
	}
	logx.Debugf("collector: %s -> %d candidates", site, len(cands))
	// Protocol-tagged list URLs (socks5.txt, http.txt, protocol=..., type=...)
	// hint the probe order so the common case checks one protocol instead of
	// four. The hint is advisory only — Check falls back to the rest.
	prefer := schemaFromURL(site)
	paused := c.intakeIsSaturated()
	trickleOK := paused && c.intakeTrickleAllowed()
	// Plain candidates stop blocking once the shared channel holds more than
	// its plain share (1/8 of the capacity): at checker speed a 10k backlog is
	// half an hour of stale SLO decisions, and a cycle that resumes at low
	// water used to dump its whole candidate list into it while workers waited
	// on the channel. Archived candidates keep the same durable pool lifecycle.
	plainBacklog := 0
	if cap(out) > 0 {
		plainBacklog = cap(out) / 8
		if plainBacklog < 1 {
			plainBacklog = 1
		}
	}
	emitted := 0
	for i := range cands {
		cands[i].Source = site
		if cands[i].Schema == "" && prefer != "" {
			cands[i].Prefer = prefer
		}
		if c.seenRecently(cands[i]) {
			continue
		}
		if !cands[i].Private && !encryptedCandidateSchema(cands[i].Schema) {
			// Re-check the SLO latch periodically inside one site's list: a
			// resumed cycle can cross the high-water mark while other sites
			// are still emitting, and a worker that latched open at the start
			// must not keep admitting plain candidates past it.
			if i%plainRecheckBatch == 0 {
				paused = c.intakeIsSaturated()
				trickleOK = paused && c.intakeTrickleAllowed()
			}
			publishOK := paused && c.publishIntakeAdmits(site, cands[i])
			if paused && !publishOK && (!trickleOK || !c.plainTrickleAdmits()) {
				// Keep the IP in the persisted archive instead of discarding
				// it; mark it seen so the same cycle does not archive
				// duplicates.
				if c.pool != nil && c.pool.Add(cands[i]) {
					Stats.CollectorIntakeDeferred.Add(1)
				}
				c.markSeen(cands[i])
				continue
			}
			if !publishOK && c.pool != nil && cap(out) > 0 && len(out) >= plainBacklog {
				if c.pool.Add(cands[i]) {
					Stats.CollectorIntakeDeferred.Add(1)
				}
				c.markSeen(cands[i])
				continue
			}
		}
		// Blocking send: dropping candidates here directly hurts list
		// completeness under load. The wait is measured: a persistently full
		// channel is the collector starved by a slow checker, which used to
		// be invisible because the cycle counters only move after wg.Wait.
		t0 := time.Now()
		select {
		case out <- cands[i]:
			if cands[i].HasCredentials() {
				Stats.CredentialedEmitted.Add(1)
			}
			if d := time.Since(t0); d >= emitBlockedMin {
				Stats.CollectorEmitBlocked.Add(1)
				Stats.CollectorEmitWaitNS.Add(int64(d))
			}
			// Mark seen only after the send lands: recording first made a
			// send abandoned on ctx.Done() hide the candidate for the whole
			// window without it ever reaching the pipeline.
			c.markSeen(cands[i])
			emitted++
		case <-ctx.Done():
			if d := time.Since(t0); d >= emitBlockedMin {
				Stats.CollectorEmitBlocked.Add(1)
				Stats.CollectorEmitWaitNS.Add(int64(d))
			}
			return emitted
		}
	}
	return emitted
}

// seenCap bounds the dedup map, and seenSweepInterval is how often expiry is
// actually run once it is full.
const (
	seenCap           = 100000
	seenWindow        = 10 * time.Minute
	seenSweepInterval = 1 * time.Minute

	// emitBlockedMin is the wait above which an emit send counts as blocked.
	// Sub-millisecond waits are scheduling noise; a real backpressure event
	// is the checker draining the channel slower than the collector fills it.
	emitBlockedMin = 1 * time.Millisecond

	// plainRecheckBatch is how often emit re-samples the SLO latch inside one
	// site's candidate list. One ProvenCount scan per batch is cheap and the
	// batch is small next to max_candidates_per_site.
	plainRecheckBatch = 32
)

// seenRecently skips candidates already pushed inside seenWindow.
// The key is built without fmt.Sprintf: the collector emits thousands of
// candidates per cycle and the format call dominated the dedup path.
//
// The expiry sweep is rate-limited by seenSwept. Gating it on len(seen) alone
// made it run on *every* candidate once the map was over the cap — which is
// this collector's normal operating rate, since more than a hundred thousand
// candidates inside ten minutes is the rule, not the exception. Every emit
// then walked the whole map under seenMu.
func (c *Collector) seenRecently(cand Candidate) bool {
	// Full identity, credentials included: a credentialed candidate on an
	// already-seen host:port is a different proxy and must not be suppressed.
	key := cand.key()
	now := time.Now()
	c.seenMu.Lock()
	defer c.seenMu.Unlock()
	if t, ok := c.seen[key]; ok && now.Sub(t) < seenWindow {
		return true
	}
	if len(c.seen) > seenCap && now.Sub(c.seenSwept) > seenSweepInterval {
		c.seenSwept = now
		for k, t := range c.seen {
			if now.Sub(t) > seenWindow {
				delete(c.seen, k)
			}
		}
	}
	return false
}

// markSeen records a successfully emitted candidate. Recording is separate
// from the check so a send abandoned on shutdown does not blacklist a
// candidate that never reached the pipeline.
func (c *Collector) markSeen(cand Candidate) {
	key := cand.key()
	c.seenMu.Lock()
	c.seen[key] = time.Now()
	c.seenMu.Unlock()
}

// uaIndex picks a rotating user agent index.
func uaIndex() int {
	return int(time.Now().UnixNano()/1e6) % len(defaultUAs)
}

// schemaFromURL infers a probe-protocol hint from the source URL. Many
// aggregated lists tag the protocol in the roster path or query (socks5.txt,
// http.txt, protocol=socks4, type=https, ...,/data.txt), which the plain
// bare host:port extraction loses. Returns "" when the URL does not clearly
// name one protocol (all.txt, proxydb, spys …), leaving full probe order.
func schemaFromURL(raw string) string {
	l := strings.ToLower(raw)
	i := strings.Index(l, "://")
	if i >= 0 {
		l = l[i+3:]
	}
	switch {
	case strings.Contains(l, "socks5"), strings.Contains(l, "socks_5"), strings.Contains(l, "socks%5"):
		return "socks5"
	case strings.Contains(l, "socks4"), strings.Contains(l, "socks_4"):
		return "socks4"
	case strings.Contains(l, "hysteria2"), strings.Contains(l, "hy2"):
		return "hy2"
	case strings.Contains(l, "tuic"):
		return tuicSchema
	case strings.Contains(l, "https"):
		return "https"
	case strings.Contains(l, "http"):
		return "http"
	}
	return ""
}

func mustLoadRegexes(path string) []string {
	lines, err := LoadRegexLines(path)
	if err != nil {
		log.Printf("collector: regex file %s: %v (continuing with universal patterns)", path, err)
		return nil
	}
	return lines
}
