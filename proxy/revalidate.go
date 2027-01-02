package proxy

import (
	"context"
	"errors"
	"fmt"
	"log"
	"math"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hzcht/protator/internal/logx"
)

// RevalidateLoop periodically re-checks every live proxy and drops the dead ones.
//
// The per-pass budget is paced by measured throughput, not just by the
// configured ceiling: with revalidate_max_per_pass = 30000 and a realistic
// 10–20 checks/s, a pass takes 25–50 minutes while revalidate_interval is 15m,
// and passes run serially — so without pacing the effective cadence is the
// pass length, never the config. Each pass re-estimates checks/sec from its
// own wall time and sizes the next budget to fit a share of the interval. The
// configured cap stays a hard ceiling.
func RevalidateLoop(ctx context.Context, cfg *Config, checker *Checker, bucket *Bucket, debug *DebugProxies) {
	t := time.NewTicker(cfg.Storage.RevalidateInterval.Duration)
	defer t.Stop()
	var rate float64 // measured checks/sec; 0 until the first pass finishes
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			budget := cfg.Storage.RevalidateMaxPerPass
			if rate > 0 {
				fit := int(rate * cfg.Storage.RevalidateInterval.Seconds() * revalidateIntervalShare)
				if fit < 1 {
					fit = 1
				}
				if budget <= 0 || fit < budget {
					budget = fit
				}
			}
			start := time.Now()
			checked := RevalidateMany(ctx, checker, bucket, revalidationSnapshot(cfg, bucket, budget), cfg.Storage.RevalidateWorkers, cfg.Storage.RevalidateFreshServers.Duration, budget, debug)
			elapsed := time.Since(start)
			if checked > 0 && elapsed > 0 {
				rate = float64(checked) / elapsed.Seconds()
			}
			// Stamped on completion, not from RevalPasses (which counts
			// starts): a healthy pass legitimately outruns 2×interval+30s, so
			// a start-stamped beat reports revalidate_stale at the tail of
			// every long pass — and admin-forced revals kept it fresh even
			// when this loop was wedged.
			Stats.RevalLoopDone.Add(1)
			log.Printf("revalidate: done %d in %s (%.1f checks/s, next budget %d)", checked, elapsed, rate, budget)
		}
	}
}

// revalHazard estimates how likely a proxy is to be dead, using lifetime
// evidence rather than age alone: a Beta-smoothed survival rate from successful
// and failed checks/dials, plus urgency from check strikes, consecutive serving
// failures and a slow last check. A newly discovered proxy (little evidence)
// gets a small extra hazard because young proxies die faster.
func revalHazard(p *Proxy) float64 {
	ok := float64(p.OKTotal())
	fail := float64(p.FailTotal())
	surv := (ok + 1) / (ok + fail + 2) // survives in [0,1], 0.5 with no evidence
	h := 1 + 2*(1-surv)
	h += 1.5 * float64(p.CheckFails())
	h += float64(p.ConsecFails())
	if p.CheckIsSlow() {
		h += 0.5
	}
	if ok < 3 {
		h += 0.5
	}
	return h
}

// revalPriority orders the revalidation queue: effective age = time since the
// last successful validation weighted by predicted hazard, so failing or
// suspect entries are re-checked before older but healthy ones, while the
// monotonic age term still rotates the whole queue. Entries never checked are
// first.
func revalPriority(p *Proxy, now time.Time) float64 {
	last := p.LastCheck()
	if last.IsZero() {
		return math.MaxFloat64
	}
	age := now.Sub(last)
	if age < 0 {
		age = 0
	}
	return age.Seconds() * revalHazard(p)
}

func revalPriorityBefore(a, b *Proxy, now time.Time) bool {
	pa, pb := revalPriority(a, now), revalPriority(b, now)
	if pa != pb {
		return pa > pb
	}
	la, lb := a.LastCheck(), b.LastCheck()
	if !la.Equal(lb) {
		return la.Before(lb)
	}
	if a.Host != b.Host {
		return a.Host < b.Host
	}
	return a.Port < b.Port
}

// revalidateIntervalShare is how much of each revalidation interval one pass
// may occupy. Below 1.0 so a pass that runs exactly to budget still leaves
// room for the checker to serve fresh candidates and the pool re-probe, which
// share the same workers.
const revalidateIntervalShare = 0.8

// revalidationSnapshot builds the periodic pass input: the whole curated hot
// tail (the serving tier) plus the oldest-checked cold entries up to
// storage.revalidate_cold_per_pass. Revalidating every live seeded queue entry
// each interval burned ~40% of the checker budget on proxies the picker
// rarely reaches; the cold slice still rotates oldest-first so dead seeds
// drain slowly.
//
// budget is the pass cap (<=0 means unbounded): hot gets it first and cold
// only takes what is left. RevalidateMany sorts the snapshot by LastCheck, so
// without this split a tight budget would spend the pass on old cold entries
// and leave the serving tier stale.
func revalidationSnapshot(cfg *Config, bucket *Bucket, budget int) []*Proxy {
	all, hot := bucket.SnapshotWithHot()
	// An exhausted monthly check quota makes every private revalidation a
	// no-op: drop private entries before slicing the budget so they cannot
	// displace cold public work or inflate the measured pass rate.
	if q := bucket.PrivateQuota(); q != nil && q.ChecksExhausted() {
		all = excludePrivate(all)
		hot = excludePrivate(hot)
	}
	if budget > 0 && len(hot) > budget {
		hot = hot[:budget]
	}
	hotSet := make(map[*Proxy]struct{}, len(hot))
	for _, p := range hot {
		hotSet[p] = struct{}{}
	}
	cold := make([]*Proxy, 0, len(all))
	for _, p := range all {
		if _, ok := hotSet[p]; !ok {
			cold = append(cold, p)
		}
	}
	now := time.Now()
	sort.Slice(cold, func(i, j int) bool {
		return revalPriorityBefore(cold[i], cold[j], now)
	})
	limit := cfg.Storage.RevalidateColdPerPass
	if budget > 0 {
		remain := budget - len(hot)
		if remain < 0 {
			remain = 0
		}
		if limit <= 0 || remain < limit {
			limit = remain
		}
	}
	if limit > 0 && len(cold) > limit {
		cold = cold[:limit]
	} else if budget > 0 && limit == 0 {
		cold = nil
	}
	snap := make([]*Proxy, 0, len(hot)+len(cold))
	snap = append(snap, hot...)
	snap = append(snap, cold...)
	return snap
}

// excludePrivate compacts in place and returns the slice without private
// entries; the input comes from SnapshotWithHot, a defensive copy.
func excludePrivate(in []*Proxy) []*Proxy {
	out := in[:0]
	for _, p := range in {
		if !p.IsPrivate() {
			out = append(out, p)
		}
	}
	return out
}

// RevalidateNow forces an immediate re-check of exactly these proxies, off the
// periodic schedule. It is the backing for the admin "revalidate" action, which
// used to delete the selected entries from the bucket instead: a proxy marked
// Good in the candidate pool is never re-emitted by Batch, so "revalidating" a
// proxy actually dropped it from service until the collector rediscovered it.
// Dead entries are still dropped; live ones are only re-stamped.
func RevalidateNow(ctx context.Context, checker *Checker, bucket *Bucket, proxies []*Proxy, workers int, debug *DebugProxies) {
	defer RecoverPanic("revalidate: forced")
	if len(proxies) == 0 {
		return
	}
	Stats.ForcedReval.Add(int64(len(proxies)))
	RevalidateMany(ctx, checker, bucket, proxies, workers, 0, 0, debug)
}

// RevalidateMany re-checks every live proxy and drops the dead ones.
// Stale entries (oldest successful check first) go first so the queue's
// freshness converges even if a cycle never finishes.
//
// snap is consumed in place (the recent-served filter compacts it), so it must
// be a slice the caller owns — RevalidateLoop passes bucket.Snapshot().
//
// It returns how many proxies were actually checked, so the loop can pace the
// next pass by measured throughput.
func RevalidateMany(ctx context.Context, checker *Checker, bucket *Bucket, snap []*Proxy, workers int, fresh time.Duration, maxPerPass int, debug *DebugProxies) int {
	// Passive telemetry: proxies that actually served a client dial in the
	// freshness window are alive by real traffic, so skip re-checking them.
	now := time.Now()
	if fresh > 0 {
		filtered := snap[:0]
		skipped := 0
		for _, p := range snap {
			if t := p.LastServed(); !t.IsZero() && now.Sub(t) < fresh {
				skipped++
				continue
			}
			filtered = append(filtered, p)
		}
		snap = filtered
		if skipped > 0 {
			log.Printf("revalidate: skipped %d recently-served proxies (passive telemetry)", skipped)
		}
	}
	if ctx.Err() != nil {
		return 0
	}
	now = time.Now()
	sort.Slice(snap, func(i, j int) bool {
		return revalPriorityBefore(snap[i], snap[j], now)
	})
	// Per-pass budget: re-check the oldest (stalest) up to the cap so every
	// pass always converges and the tail keeps rotating. A 50k full sweep on
	// some cycle would otherwise drift forever.
	if maxPerPass > 0 && len(snap) > maxPerPass {
		log.Printf("revalidate: capping pass to %d (of %d)", maxPerPass, len(snap))
		snap = snap[:maxPerPass]
	}
	if workers < 1 {
		workers = 1
	}
	Stats.RevalPasses.Add(1)
	// RevalChecked is fed from the per-item counter below, not from
	// len(snap): a pass abandoned on cancel never checked most of its
	// snapshot, and the planned count fed both the metric and the loop's
	// throughput estimate (the next budget sized itself from work that
	// never happened).
	var done atomic.Int64
	in := make(chan *Proxy, 1024)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			// Backstop for everything outside revalidateOne's per-item
			// recover (the log line's p.URL(), channel ops): without it a
			// panic here skips wg.Done and hangs the pass on wg.Wait
			// forever — after it already killed the process, since this is
			// a bare goroutine.
			defer RecoverPanic("revalidate: worker")
			// Per item, not per worker: a panic on one proxy must cost that
			// proxy, not the whole worker and its share of the channel.
			for p := range in {
				if ctx.Err() != nil {
					// Drain, do not act: the remaining work will be picked up
					// by the next pass, and acting on it now outlives the
					// shutdown budget (Revalidate builds its own contexts).
					continue
				}
				if err := revalidateOne(ctx, checker, bucket, debug, p); err != nil {
					logx.Debugf("revalidate: %s: %v", p.LogURL(), err)
				}
				done.Add(1)
			}
		}()
	}
	stopped := false
	for _, p := range snap {
		// abandon the whole feed as soon as the context is gone; a bare
		// break only leaves the select (and then spins the rest of the
		// snapshot doing nothing).
		select {
		case in <- p:
		case <-ctx.Done():
			stopped = true
		}
		if stopped {
			break
		}
	}
	close(in)
	wg.Wait()
	checked := int(done.Load())
	Stats.RevalChecked.Add(int64(checked))
	return checked
}

// revalidateOne re-checks a single queue member, dropping it when the check
// fails. It recovers per proxy so one bad entry cannot take a worker — and the
// rest of its batch — down with it.
//
// Revalidate stamps lastCheck on the resident via MarkAlive (warm tier) but
// deliberately does NOT promote into the hot tail: a bulk sweep of tens of
// thousands would flood the curated tail with merely-"validated once" entries
// and crowd out the truly serving-proven ones. Hot stays reserved for real
// traffic.
func revalidateOne(ctx context.Context, checker *Checker, bucket *Bucket, debug *DebugProxies, p *Proxy) (err error) {
	defer func() {
		if r := recover(); r != nil {
			// Counted like every other recovered panic: the worker's
			// backstop never fires for these (this recover is inner), so
			// without the counter a panicking proxy shape is invisible in
			// /api/metrics while it burns a revalidation slot per pass.
			Stats.RecoverPanics.Add(1)
			err = fmt.Errorf("panic: %v", r)
		}
	}()
	if err := checker.Revalidate(p); err != nil {
		// A cancelled pass is our own shutdown, not a verdict on the proxy.
		// The feed loop stops on ctx.Done, but a check already in flight
		// returns a transport error caused by that cancellation, and
		// removing the entry for it threw away a healthy proxy at every
		// reload.
		if ctx.Err() != nil {
			return nil
		}
		// Private quota exhausted is not a health verdict: keep the entry
		// untouched until the next month's budget allows revalidation.
		if errors.Is(err, ErrPrivateQuotaExhausted) {
			return nil
		}
		limit := demoteAfter(checker)
		if streak := p.MarkCheckFail(); streak < limit {
			Stats.RevalDoubt.Add(1)
			revalSuspectLog.printf("revalidate: %s suspect (%d/%d): %v", p.LogURL(), streak, limit, err)
			return nil
		}
		if bucket.Remove(p) {
			Stats.RevalDropped.Add(1)
			revalDropLog.printf("revalidate: dropped %s after %d failed checks (%v)", p.LogURL(), limit, err)
		}
		return nil
	}
	p.MarkCheckOK()
	debug.Add(p.URL())
	return nil
}

// sampleLogger prints at most budget lines per window for one revalidate
// category and emits a summary when the window rolls over. A large pool with
// free proxies can drop hundreds per pass; individual URLs are still useful
// for the first few failures, but writing every one rotated system.log to 160 MB.
type sampleLogger struct {
	name   string
	window time.Duration
	budget int
	now    func() time.Time

	mu      sync.Mutex
	start   time.Time
	shown   int
	dropped int
}

func (l *sampleLogger) printf(format string, args ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now
	if l.now != nil {
		now = l.now
	}
	t := now()
	if l.start.IsZero() {
		l.start = t
	}
	if t.Sub(l.start) >= l.window {
		if l.dropped > 0 {
			log.Printf("revalidate: %d more %s lines suppressed in the previous %s", l.dropped, l.name, l.window)
		}
		l.start, l.shown, l.dropped = t, 0, 0
	}
	if l.shown < l.budget {
		log.Printf(format, args...)
		l.shown++
		return
	}
	l.dropped++
}

var (
	revalSuspectLog = &sampleLogger{name: "suspect", window: time.Minute, budget: 5}
	revalDropLog    = &sampleLogger{name: "dropped", window: time.Minute, budget: 5}
)

// demoteAfter is how many consecutive failed revalidations remove an entry.
// A missing or non-positive setting means one strike — the pre-I3 behaviour,
// which is what the in-test checkers (literal Config{}) get.
func demoteAfter(c *Checker) int64 {
	if c == nil || c.cfg == nil {
		return 1
	}
	if n := int64(c.cfg.Storage.DemoteAfterFails); n > 1 {
		return n
	}
	return 1
}
