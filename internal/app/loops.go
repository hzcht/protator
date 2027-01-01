package app

import (
	"context"
	"log"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/hzcht/protator/proxy"
)

// startBackgroundLoops launches the periodic housekeeping goroutines:
// queue saves, live-count telemetry (with an empty-queue watchdog), candidate
// pool re-probing and full revalidation of the live queue. The re-probe and
// revalidation policies live in proxy/ (poolloop.go, revalidate.go); this is
// only the wiring.
//
// beats, when non-nil, is stamped by the save path so the admin page can say
// when the queue was last persisted.
func startBackgroundLoops(ctx context.Context, cfg *proxy.Config, bucket *proxy.Bucket, pool *proxy.CandidatePool, collector *proxy.Collector, checker *proxy.Checker, debug *proxy.DebugProxies, candidates chan<- proxy.Candidate, wakeCollector chan<- struct{}, beats *beats, wg *sync.WaitGroup) {
	wg.Add(1)
	go func() {
		defer wg.Done()
		saveLoop(ctx, cfg, bucket, beats)
	}()
	wg.Add(1)
	go func() {
		defer wg.Done()
		statsLoop(ctx, cfg, bucket, pool, collector, candidates, wakeCollector)
	}()
	// Both policy loops are bare goroutines started here; a panic in either
	// without RecoverPanic would take the whole process down (through main's
	// deferred saves) — same contract as every other spawned goroutine.
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer proxy.RecoverPanic("pool reprobe loop")
		proxy.PoolReprobeLoop(ctx, cfg, pool, bucket, candidates)
	}()
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer proxy.RecoverPanic("revalidate loop")
		proxy.RevalidateLoop(ctx, cfg, checker, bucket, debug)
	}()
	wg.Add(1)
	go func() {
		defer wg.Done()
		smokeLoop(ctx, cfg)
	}()
}

// saveLoop periodically persists the live queue.
// Only saves when the queue has changed since the last save (dirty flag).
func saveLoop(ctx context.Context, cfg *proxy.Config, bucket *proxy.Bucket, beats *beats) {
	defer proxy.RecoverPanic("save loop")
	t := time.NewTicker(cfg.Storage.SaveInterval.Duration)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if bucket.IsDirty() {
				if saveQueue(cfg, bucket) && beats != nil {
					// Stamped on success only: a full disk / locked file that
					// keeps failing must show save_stale, not a green beat
					// that lies "persisted a minute ago".
					beats.save.Store(time.Now().UnixNano())
				}
				continue
			}
			// A clean queue needs no write, but the loop is alive and the
			// on-disk copy is already current: refresh the beat so a quiet
			// period between cycles is not reported as a stuck saver.
			if beats != nil {
				beats.save.Store(time.Now().UnixNano())
			}
		}
	}
}

// statsLoop logs the live counts and the per-second rates once a minute, and
// watches for a completely empty queue: after two consecutive empty minutes it
// emits a critical marker and kicks an emergency collector cycle (the regular
// cycle_sleep would otherwise leave the proxy unusable for half an hour).
//
// The rates matter: "live proxies = 41234" cannot tell an operator whether
// the pool is improving. A pool whose dial-failure rate is climbing while its
// served rate is flat is dying, and that is visible only in the rates.
// statsState holds the minute-to-minute baselines and streak counters of the
// stats loop watchdogs.
type statsState struct {
	prev             map[string]int64
	empty            bool
	badMinutes       int
	doubtMinutes     int
	lastZeroYieldLog time.Time
	trend            *queueTrend
	lastShrinkLog    time.Time
	probe            probeGuard
	certWatch        certGuard
	exportCertWatch  certGuard
	quotaServeMonth  string
	quotaCheckMonth  string
}

func newStatsState() *statsState {
	return &statsState{
		prev:  proxy.Stats.Snapshot(),
		trend: newQueueTrend(queueTrendMinutes),
	}
}

// logTick prints the per-minute queue/serving/checking log line and returns
// the live count and the request and dial-failure rates.
func (s *statsState) logTick(bucket *proxy.Bucket, pool *proxy.CandidatePool, candidates chan<- proxy.Candidate, cur map[string]int64) (live int, req, fail float64) {
	live = bucket.Len()
	req = perSec(cur["requests_total"], s.prev["requests_total"])
	fail = perSec(cur["dial_failures_total"], s.prev["dial_failures_total"])
	log.Printf("queue: live=%d hot=%d proven=%d pool=%d cands=%d/%d | serve req/s=%.2f dialfail/s=%.2f evict/s=%.2f ok/s=%.2f block/s=%.2f | checks/s=%.2f pass/s=%.2f fresh/s=%.2f reprobe/s=%.2f | goroutines=%d",
		live, bucket.HotLen(), bucket.ProvenCount(), pool.Len(),
		len(candidates), cap(candidates),
		req,
		fail,
		perSec(cur["evictions_total"], s.prev["evictions_total"]),
		perSec(cur["served_ok_total"], s.prev["served_ok_total"]),
		perSec(cur["block_pages_total"], s.prev["block_pages_total"]),
		perSec(cur["checks_total"], s.prev["checks_total"]),
		perSec(cur["checks_passed_total"], s.prev["checks_passed_total"]),
		perSec(cur["fresh_checks_total"], s.prev["fresh_checks_total"]),
		perSec(cur["reprobe_checks_total"], s.prev["reprobe_checks_total"]),
		runtime.NumGoroutine(),
	)
	return live, req, fail
}

// observeShrink feeds the queue trend and shouts at most once an hour when a
// quarter of the queue disappeared in that hour. The message carries the
// intake numbers that explain the loss: checks_passed climbing while live
// falls means the queue is leaking entries between validation and admission;
// reval_dropped climbing means revalidation is simply eating faster than the
// collector feeds it.
func (s *statsState) observeShrink(live int, cur map[string]int64, bucket *proxy.Bucket, notifier *webhookNotifier, now time.Time) {
	sample := queueSample{
		live:         live,
		checksPassed: cur["checks_passed_total"],
		revalDropped: cur["reval_dropped_total"],
	}
	s.trend.add(sample)
	before, ok := s.trend.hourAgo()
	if !ok || !queueShrinking(before, sample) || now.Sub(s.lastShrinkLog) < time.Hour {
		return
	}
	alertf(notifier, "queue_shrink", "warning", "queue: shrunk %.0f%% in the last hour (live %d -> %d; checks_passed +%d, reval_dropped +%d, hot=%d, proven=%d) - intake is not keeping up",
		float64(before.live-sample.live)*100/float64(before.live),
		before.live, sample.live,
		sample.checksPassed-before.checksPassed,
		sample.revalDropped-before.revalDropped,
		bucket.HotLen(), bucket.ProvenCount())
	proxy.Stats.QueueShrinkWarnings.Add(1)
	s.lastShrinkLog = now
}

// observeZeroYield publishes the zero-yield gauge every minute and logs the
// sample at most every ten minutes so a list of dead sources cannot flood the
// log. A source fetched N times with nothing to show is burning a fetch slot
// and a worker, but scoring only deprioritises it — nothing else says so.
func (s *statsState) observeZeroYield(cfg *proxy.Config, collector *proxy.Collector, notifier *webhookNotifier, now time.Time) {
	if collector == nil {
		proxy.Stats.CollectorZeroYield.Store(0)
		return
	}
	cycles := cfg.Collector.SiteZeroYieldCycles
	if cycles < 1 {
		cycles = 3
	}
	n, sample := collector.Stats().ZeroYield(cycles, 5)
	proxy.Stats.CollectorZeroYield.Store(int64(n))
	if n == 0 || now.Sub(s.lastZeroYieldLog) < 10*time.Minute {
		return
	}
	more := ""
	if n > len(sample) {
		more = " (+more)"
	}
	alertf(notifier, "zero_yield", "warning", "collector: %d sources with %d+ cycles and zero candidates (due now): %s%s",
		n, cycles, strings.Join(sample, " "), more)
	s.lastZeroYieldLog = now
}

// observeDialFailures watches for a pool dying faster than revalidation
// replaces it: most dials fail while requests keep coming. Two bad minutes in
// a row shout and kick an emergency collector cycle, same as the empty-queue
// watchdog. The request floor keeps a quiet proxy from alerting on a handful
// of failed dials.
func (s *statsState) observeDialFailures(req, fail float64, notifier *webhookNotifier, wakeCollector chan<- struct{}) {
	if req >= alertMinReqPerSec && fail/req > alertFailRatio {
		s.badMinutes++
	} else {
		s.badMinutes = 0
	}
	if s.badMinutes < 2 {
		return
	}
	alertf(notifier, "dial_failures", "critical", "queue: CRITICAL dial failures %.0f%% of requests for 2+ minutes - pool is dying; waking collector",
		100*fail/req)
	select {
	case wakeCollector <- struct{}{}:
		proxy.Stats.CollectorWakes.Add(1)
	default:
	}
	s.badMinutes = 0 // re-arm: shout at most every 2 minutes
}

// observeRevalDoubt watches for revalidation doubt with no drops: checks are
// failing enough to mark entries suspect, but none are being removed, so the
// proven tier quietly starves while every visible drop counter stays flat.
// Two consecutive minutes with doubt rising and zero drops is the signal; the
// webhook cooldown bounds repeats.
func (s *statsState) observeRevalDoubt(cur map[string]int64, notifier *webhookNotifier) {
	doubt := cur["reval_doubt_total"]
	dropped := cur["reval_dropped_total"]
	if doubt-s.prev["reval_doubt_total"] >= revalDoubtMinPerMin && dropped == s.prev["reval_dropped_total"] {
		s.doubtMinutes++
	} else {
		s.doubtMinutes = 0
	}
	if s.doubtMinutes < 2 {
		return
	}
	alertf(notifier, "reval_doubt", "warning",
		"revalidate: %d checks failed without a drop over 2+ minutes (reval_doubt_total=%d, reval_dropped_total=%d) - proven tier may be starving",
		doubt-s.prev["reval_doubt_total"], doubt, dropped)
	s.doubtMinutes = 0
}

// observeProbe runs the probe-outage guard over the per-minute deltas.
func (s *statsState) observeProbe(cur map[string]int64, collector *proxy.Collector, notifier *webhookNotifier) {
	checksDelta := cur["checks_total"] - s.prev["checks_total"]
	passDelta := cur["checks_passed_total"] - s.prev["checks_passed_total"]
	switch verdict, silent, silentChecks := s.probe.observe(checksDelta, passDelta); verdict {
	case probeOutage:
		proxy.Stats.ProbeOutages.Add(1)
		if collector != nil {
			collector.Stats().SetProbeOutage(true)
		}
		alertf(notifier, "probe_outage", "critical",
			"checker: CRITICAL no check passed in %d+ minutes (%d checks started) - the probe path (DNS, egress, check_url) is more likely broken than every candidate",
			silent, silentChecks)
	case probeRecovered:
		if collector != nil {
			collector.Stats().SetProbeOutage(false)
		}
		alertf(notifier, "probe_recovered", "info",
			"checker: first pass after %d minutes of silence (%d checks) - probe path is answering again",
			silent, silentChecks)
	}
}

// observeEmpty watches for a completely empty queue: after two consecutive
// empty minutes it emits a critical marker and kicks an emergency collector
// cycle, then re-arms.
func (s *statsState) observeEmpty(live int, notifier *webhookNotifier, wakeCollector chan<- struct{}) {
	if live != 0 {
		s.empty = false
		return
	}
	if !s.empty {
		s.empty = true
		return
	}
	alertf(notifier, "empty_queue", "critical", "queue: CRITICAL empty for 2+ minutes - proxy is unusable; waking collector")
	select {
	case wakeCollector <- struct{}{}:
		proxy.Stats.CollectorWakes.Add(1)
	default:
	}
	s.empty = false // re-arm: alert at most every two minutes
}

// statsLoop logs the live counts and the per-second rates once a minute and
// runs the queue watchdogs (empty queue, shrinking queue, zero-yield sources,
// dial failures, revalidation doubt, probe outage, certificate expiry).
//
// The rates matter: "live proxies = 41234" cannot tell an operator whether
// the pool is improving. A pool whose dial-failure rate is climbing while its
// served rate is flat is dying, and that is visible only in the rates.
func statsLoop(ctx context.Context, cfg *proxy.Config, bucket *proxy.Bucket, pool *proxy.CandidatePool, collector *proxy.Collector, candidates chan<- proxy.Candidate, wakeCollector chan<- struct{}) {
	defer proxy.RecoverPanic("stats loop")
	notifier := newWebhookNotifier(cfg)
	certNotAfter, certKnown := certExpiryFromConfig(cfg)
	exportCertNotAfter, exportCertKnown := exportCertExpiryFromConfig(cfg)
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	s := newStatsState()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			now := time.Now()
			cur := proxy.Stats.Snapshot()
			live, req, fail := s.logTick(bucket, pool, candidates, cur)
			s.observeShrink(live, cur, bucket, notifier, now)
			s.observeZeroYield(cfg, collector, notifier, now)
			s.observeDialFailures(req, fail, notifier, wakeCollector)
			s.observeRevalDoubt(cur, notifier)
			s.observeProbe(cur, collector, notifier)
			certAlert(&s.certWatch, notifier, now, certNotAfter, certKnown)
			certAlertKind(&s.exportCertWatch, notifier, now, exportCertNotAfter, exportCertKnown, "export_cert_expiry", "export tls")
			if q := bucket.PrivateQuota(); q != nil {
				if err := q.Save(); err != nil {
					log.Printf("private: quota save: %v", err)
				}
				s.observePrivateQuota(q, notifier)
			}
			// All deltas are consumed above: advance the baseline here, after
			// every watchdog that compares cur against prev.
			s.prev = cur
			s.observeEmpty(live, notifier, wakeCollector)
		}
	}
}

// observePrivateQuota updates the quota-exhausted gauges and emits at most one
// alert per calendar month for each independent budget (serving and checks).
func (s *statsState) observePrivateQuota(q *proxy.PrivateQuota, notifier *webhookNotifier) bool {
	if q == nil {
		proxy.Stats.PrivateQuotaExhausted.Store(0)
		proxy.Stats.PrivateQuotaChecksExhausted.Store(0)
		return false
	}
	month, checks, served, limitServe, limitCheck := q.Usage()
	serveEx := q.Exhausted()
	checkEx := q.ChecksExhausted()
	if serveEx {
		proxy.Stats.PrivateQuotaExhausted.Store(1)
	} else {
		proxy.Stats.PrivateQuotaExhausted.Store(0)
	}
	if checkEx {
		proxy.Stats.PrivateQuotaChecksExhausted.Store(1)
	} else {
		proxy.Stats.PrivateQuotaChecksExhausted.Store(0)
	}
	if serveEx && month != s.quotaServeMonth {
		s.quotaServeMonth = month
		alertf(notifier, "private_quota", "warning",
			"private: monthly serving quota %d exhausted (%d served, %d checks, month %s) - private excluded, serving public pool",
			limitServe, served, checks, month)
	}
	if checkEx && month != s.quotaCheckMonth {
		s.quotaCheckMonth = month
		alertf(notifier, "private_check_quota", "warning",
			"private: monthly check quota %d exhausted (%d checks, %d served, month %s) - private checks paused, serving unaffected",
			limitCheck, checks, served, month)
	}
	return serveEx
}

// certVerdict is what the certificate-expiry watchdog should say on a tick.
type certVerdict int

const (
	certQuiet certVerdict = iota
	certWarn
	certExpired
)

// certGuard announces each certificate-expiry level once. The certificate is
// loaded at startup (the listeners do not hot-reload their TLS config), so
// the only possible sequence is quiet -> warn -> expired; keeping the highest
// level announced prevents the alert from repeating every minute while the
// condition persists.
type certGuard struct {
	announced certVerdict
}

// observe folds one check of the leaf certificate into the guard and reports
// the newly reached level plus the time left at the check. A certificate that
// already expired reports certExpired; repeated observations at the same or a
// lower level are quiet. Unknown expiry is never an alert.
func (g *certGuard) observe(now, notAfter time.Time, known bool) (certVerdict, time.Duration) {
	if !known {
		return certQuiet, 0
	}
	left := notAfter.Sub(now)
	switch {
	case left <= 0:
		if g.announced < certExpired {
			g.announced = certExpired
			return certExpired, left
		}
		return certQuiet, left
	case left < proxy.CertWarnDays:
		if g.announced < certWarn {
			g.announced = certWarn
			return certWarn, left
		}
		return certQuiet, left
	default:
		return certQuiet, left
	}
}

// exportCertExpiryFromConfig loads the leaf expiry of the export listener's
// TLS pair. No export TLS files means plain HTTP export (unknown/quiet);
// unreadable files are reported by the listener startup and stay quiet here.
func exportCertExpiryFromConfig(cfg *proxy.Config) (time.Time, bool) {
	if cfg == nil || (cfg.Export.TLSCertFile == "" && cfg.Export.TLSKeyFile == "") {
		return time.Time{}, false
	}
	if cfg.Export.TLSCertFile == "" || cfg.Export.TLSKeyFile == "" {
		return time.Time{}, false
	}
	cert, err := proxy.LoadOrCreateTLS(cfg.Export.TLSCertFile, cfg.Export.TLSKeyFile)
	if err != nil {
		return time.Time{}, false
	}
	return proxy.CertNotAfter(cert)
}

// certExpiryFromConfig loads the leaf expiry the HTTPS front will serve with.
// Same source the listener uses (configured files, or the generated self-signed
// pair); an unreadable pair leaves the expiry unknown and the watchdog quiet
// because the listener startup already reports the TLS failure.
func certExpiryFromConfig(cfg *proxy.Config) (time.Time, bool) {
	if cfg == nil {
		return time.Time{}, false
	}
	cert, err := proxy.LoadOrCreateTLS(cfg.Server.TLSCertFile, cfg.Server.TLSKeyFile)
	if err != nil {
		return time.Time{}, false
	}
	return proxy.CertNotAfter(cert)
}

// certAlert performs one expiry check and emits the warning/critical alert
// through the same log+webhook path as every other watchdog. It reports
// whether an alert was emitted. CertAlerts counts transitions, not minutes.
func certAlert(g *certGuard, notifier *webhookNotifier, now, notAfter time.Time, known bool) bool {
	return certAlertKind(g, notifier, now, notAfter, known, "cert_expiry", "tls")
}

// certAlertKind is certAlert with a distinct webhook kind and component label
// for a second certificate pair (the export listener TLS).
func certAlertKind(g *certGuard, notifier *webhookNotifier, now, notAfter time.Time, known bool, kind, label string) bool {
	verdict, left := g.observe(now, notAfter, known)
	switch verdict {
	case certWarn:
		days := int(left / (24 * time.Hour))
		if left%(24*time.Hour) != 0 {
			days++
		}
		if label == "tls" {
			alertf(notifier, kind, "warning",
				"tls: certificate expires in %d days - replace it before https:// upstream dials fail", days)
		} else {
			alertf(notifier, kind, "warning",
				"%s: certificate expires in %d days - replace it and update the client CA before connections fail", label, days)
		}
	case certExpired:
		if label == "tls" {
			alertf(notifier, kind, "critical",
				"tls: CRITICAL certificate expired %s ago - https:// upstream dials will fail until it is replaced",
				(-left).Round(time.Hour))
		} else {
			alertf(notifier, kind, "critical",
				"%s: CRITICAL certificate expired %s ago - remote clients will fail TLS verification until it is replaced",
				label, (-left).Round(time.Hour))
		}
	default:
		return false
	}
	proxy.Stats.CertAlerts.Add(1)
	return true
}

// Alert thresholds for the dying-pool watchdog in statsLoop: fire when more
// than half the dials fail for two minutes running, and only when there is
// enough traffic for the ratio to mean anything (a quiet proxy must not alert
// on a handful of failed dials).
const (
	alertFailRatio    = 0.5
	alertMinReqPerSec = 1.0
	// revalDoubtMinPerMin is how many suspect checks in one minute count as
	// revalidation struggling; kept low enough to catch a starved proven tier.
	revalDoubtMinPerMin = 10
)

// Queue-contraction watchdog (see statsLoop). queue_live falling 4000 -> 1325
// over four and a half hours was invisible: the empty-queue alarm only fires
// at zero, and every other counter watches what arrives, not what leaves.
//
// The window is 61 samples so the oldest one is exactly an hour old when the
// ring is full; a smaller ring would compare against 59 minutes and quietly
// change its own definition of "an hour".
const (
	queueTrendMinutes   = 61
	queueShrinkMinBase  = 200
	queueShrinkFraction = 0.25
)

// queueSample is one minute of the queue's life: its size and the two counters
// that explain where the losses went.
type queueSample struct {
	live         int
	checksPassed int64
	revalDropped int64
}

// queueTrend is a fixed ring of once-a-minute samples, sized just wide enough
// to answer "how big was the queue an hour ago". A ring, not a slice: the stats
// loop runs for weeks, and the watchdog must not grow a minute of history per
// minute of uptime.
type queueTrend struct {
	samples []queueSample
	head    int
	n       int
}

func newQueueTrend(minutes int) *queueTrend {
	if minutes < 1 {
		minutes = 1
	}
	return &queueTrend{samples: make([]queueSample, minutes)}
}

// add records the newest sample, evicting the oldest when the ring is full.
func (t *queueTrend) add(s queueSample) {
	if t.n < len(t.samples) {
		t.samples[(t.head+t.n)%len(t.samples)] = s
		t.n++
		return
	}
	t.samples[t.head] = s
	t.head = (t.head + 1) % len(t.samples)
}

// hourAgo returns the oldest sample once the ring has been fed for a full
// hour. Before that the watchdog has nothing to compare against and stays
// silent: a restart must not look like a collapse.
func (t *queueTrend) hourAgo() (queueSample, bool) {
	if t.n < len(t.samples) {
		return queueSample{}, false
	}
	return t.samples[t.head], true
}

// queueShrinking is the watchdog's verdict: a quarter of the queue is gone
// within an hour, from a base large enough for the percentage to mean
// something. Deliberately a rate, not an absolute floor: a healthy pool may
// legitimately run small, and an empty queue already has its own alarm.
func queueShrinking(prev, now queueSample) bool {
	if prev.live < queueShrinkMinBase || now.live >= prev.live {
		return false
	}
	return float64(prev.live-now.live) >= float64(prev.live)*queueShrinkFraction
}

// Probe-outage watchdog (see statsLoop). Passes are rare by design: a healthy
// production box passes roughly 0.03-0.5 checks a second out of ~28 started,
// so one silent minute proves nothing and a pass-rate threshold would fire all
// day. Silence becomes evidence only when it lasts long enough and covers
// enough checks that "nothing passed" stops being plausible - at the observed
// production rate, 15 silent minutes are a ~1e-12 event. The check floor is
// the second half of that argument, and it is also what keeps a slow box
// quiet: 5000 checks is about three minutes of production traffic but a day
// of a one-check-a-second deployment, and a guard that cries wolf on a quiet
// box gets muted before the incident it was built for.
//
// The failure it names is the one the counters otherwise hide: a broken probe
// path (DNS, egress, check_url) fails exactly like "every candidate is bad",
// so checks keep running, checks_failed_total climbs, and the proven tier
// starves with no single counter pointing at the cause.
const (
	probeOutageMinutes   = 15
	probeOutageMinChecks = 5000
)

// probeVerdict is what the stats loop should say after one minute of deltas.
type probeVerdict int

const (
	probeQuiet     probeVerdict = iota // nothing to report
	probeOutage                        // announce the outage (once)
	probeRecovered                     // announce the recovery (once)
)

// probeGuard tracks the run of checks since the last pass. One instance lives
// in statsLoop; observe is a pure state machine so the test drives it with
// synthetic per-minute deltas instead of waiting a quarter of an hour.
type probeGuard struct {
	minutes int   // minutes with checks but no pass, since the last pass
	checks  int64 // checks started since the last pass
	down    bool  // an outage was announced and has not recovered
}

// observe folds one minute of counter deltas into the guard and reports the
// verdict plus the silent run it is about (for probeRecovered, the run that
// just ended). Idle minutes - no checks started - are not silence: an empty
// candidate queue must not look like a broken probe, so they neither advance
// the window nor reset it.
func (g *probeGuard) observe(checks, passed int64) (probeVerdict, int, int64) {
	if passed > 0 {
		minutes, total := g.minutes, g.checks
		g.minutes, g.checks = 0, 0
		if g.down {
			g.down = false
			return probeRecovered, minutes, total
		}
		return probeQuiet, 0, 0
	}
	if checks <= 0 {
		return probeQuiet, 0, 0
	}
	g.minutes++
	g.checks += checks
	if g.down || g.minutes < probeOutageMinutes || g.checks < probeOutageMinChecks {
		return probeQuiet, 0, 0
	}
	g.down = true
	return probeOutage, g.minutes, g.checks
}

// perSec is the per-second delta between two counter samples taken a minute
// apart. It is the shape every rate in this program takes.
func perSec(now, prev int64) float64 {
	if now <= prev {
		return 0
	}
	return float64(now-prev) / 60
}

// saveQueue persists the live queue and reports whether the write succeeded
// (the heartbeat and the dirty flag both key off that).
func saveQueue(cfg *proxy.Config, bucket *proxy.Bucket) bool {
	// Clear the dirty flag BEFORE snapshotting: mutations that land during
	// the (hundreds of ms) write then re-dirty it, so they are picked up by
	// the next tick. Clearing after the write used to drop them silently
	// until the next unrelated mutation.
	bucket.MarkClean()
	snap := bucket.Snapshot()
	if err := proxy.SaveBucketAtomic(cfg.Storage.QueueFile, snap, cfg.Storage.MaxBytes); err != nil {
		log.Printf("save: %v", err)
		proxy.Stats.SaveFailures.Add(1)
		bucket.MarkDirty() // retry next tick; do not pretend the file is current
		return false
	}
	// Same snapshot: the index must describe the queue file exactly as it was
	// just written, not a later state. A failure here costs a cold start, so
	// it is logged and counted but never re-dirties the queue.
	if err := proxy.SaveProvenIndex(cfg.Storage.ProvenFile, snap, time.Now(), cfg.Server.PickFreshWindow.Duration); err != nil {
		log.Printf("save: proven index: %v", err)
		proxy.Stats.ProvenWriteFailures.Add(1)
	}
	if cfg.Private.Enabled {
		if err := proxy.SavePrivateListAtomic(cfg.Private.ListFile, snap); err != nil {
			log.Printf("save: private list: %v", err)
		}
		if q := bucket.PrivateQuota(); q != nil {
			if err := q.Save(); err != nil {
				log.Printf("save: private quota: %v", err)
			}
		}
	}
	return true
}
