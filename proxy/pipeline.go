package proxy

import (
	"context"
	"errors"
	"fmt"
	"log"
	"sort"
	"sync"
	"time"

	"github.com/hzcht/protator/internal/logx"
)

// ExitReason reports why RunCheckLoop returned. The supervisor in main needs
// it: a worker that stopped because it was told to, or because the candidate
// channel is closed, must not be restarted — the second would return
// immediately and spin the supervisor forever.
type ExitReason int

const (
	ExitStopped       ExitReason = iota // stop was closed: process shutdown
	ExitChannelClosed                   // the candidates channel is closed
	ExitPanicStreak                     // too many consecutive candidate panics
)

// String implements fmt.Stringer for log lines.
func (r ExitReason) String() string {
	switch r {
	case ExitStopped:
		return "stopped"
	case ExitChannelClosed:
		return "candidate channel closed"
	case ExitPanicStreak:
		return "panic streak"
	}
	return "unknown"
}

// RunCheckLoop consumes candidates until the channel closes, stop is closed or
// a panic streak forces the worker out. Failed validations go to the persisted
// pool, successes into the bucket (and the audit file). One goroutine per
// configured checker worker.
//
// stop matters: the channel is never closed for the life of the process, so
// without it the workers keep accepting candidates after shutdown has closed
// the pool and the audit file. Every later Add then took the per-line append
// fallback — reopening the file that Close had just compacted and flushed —
// and the audit handle was never closed again.
//
// The log cadence counts this worker's own successes rather than pool.Len():
// once the pool rotates at its cap, Len stops changing, and a modulo over it
// would fire on every single line.
//
// A recovered panic costs the candidate, not the worker: with hundreds of
// workers parsing arbitrary scraped content, killing a worker per panic would
// silently shrink the pipeline's capacity over days. The streak cap bounds the
// damage a *repeatable* panic can do — a panic that fires on every candidate
// would otherwise log forever and burn a core doing it — by giving up on that
// worker (the supervisor in main restarts it).
func RunCheckLoop(candidates <-chan Candidate, checker *Checker, pool *CandidatePool, bucket *Bucket, debug *DebugProxies, cfg *Config, stop <-chan struct{}, done *sync.WaitGroup) ExitReason {
	defer done.Done()
	persisted := 0
	// Panic streak, counted by time window rather than consecutively: a panic
	// on every other candidate never reaches a consecutive limit, so without
	// the window a deterministically crashing shape logs forever at full rate
	// and burns a core doing it.
	const panicWindow = time.Minute
	panics := 0
	windowStart := time.Now()
	for {
		var cand Candidate
		// No default branch: the select must block. With one, a worker whose
		// channel is momentarily empty falls through and calls runOne on a
		// zero Candidate, so hundreds of idle workers spin the CPU at 100%
		// for most of the process's life (a few candidates per second cannot
		// keep 600 workers busy).
		select {
		case c, ok := <-candidates:
			if !ok {
				return ExitChannelClosed
			}
			cand = c
		case <-stop:
			return ExitStopped
		}
		// runOne already logged and counted the panic inside its own recover;
		// this only tracks the streak. (Calling RecoverPanic here would be a
		// no-op: recover() returns nil outside a panic.)
		if err := runOne(cand, checker, pool, bucket, debug, cfg, &persisted); err != nil {
			now := time.Now()
			if now.Sub(windowStart) > panicWindow {
				panics, windowStart = 0, now
			}
			if panics++; panics >= panicStreakLimit {
				log.Printf("checker: %d panics within %s without a break; giving up this worker", panics, panicWindow)
				return ExitPanicStreak
			}
			continue
		}
		panics, windowStart = 0, time.Now()
	}
}

// panicStreakLimit is how many consecutive candidate panics a worker tolerates
// before it exits. High enough that a rare bad page costs one candidate, low
// enough that a deterministic panic (a malformed candidate shape that always
// crashes the same path) stops logging and spinning within a second.
const panicStreakLimit = 20

// runOne validates one candidate. It returns a non-nil error only after
// recovering a panic, so the caller can log which candidate lost the worker.
//
// The panic is logged and counted here, inside the deferred recover: calling
// RecoverPanic afterwards (outside the panic) would be a no-op, because
// recover() returns nil there — which is how recovered panics used to stay
// completely invisible, with only the streak cap ever surfacing.
func runOne(cand Candidate, checker *Checker, pool *CandidatePool, bucket *Bucket, debug *DebugProxies, cfg *Config, persisted *int) (err error) {
	defer func() {
		if r := recover(); r != nil {
			Stats.RecoverPanics.Add(1)
			log.Printf("checker: panic on %s:%d: %v", cand.Host, cand.Port, r)
			err = fmt.Errorf("panic: %v", r)
		}
	}()
	p, err := checker.Check(cand)
	if err != nil {
		if errors.Is(err, ErrPrivateQuotaExhausted) {
			return nil // private entries stay in the bucket; no pooling
		}
		if pool.Add(cand) {
			*persisted++
			if cand.HasCredentials() {
				Stats.CredentialedPooled.Add(1)
			}
			if *persisted%1000 == 0 {
				logx.Debugf("checker: pool=%d candidates persisted", pool.Len())
			}
		}
		return nil
	}
	pool.Good(cand)
	debug.Add(p.URL())
	// Attribute the proxy to the sites.txt entry it came from before it
	// enters the bucket: the bucket keeps per-source live counts and the
	// admin page reports them, and the attribution is frozen from here on.
	p.SetSource(cand.Source)
	if bucket.Add(p) {
		AppendGood(cfg.Storage.GoodFile, p.URL(), cfg.Storage.GoodFileMaxLines)
		if bucket.Len()%1000 == 0 {
			logx.Debugf("checker: added %s queue=%d", p.LogURL(), bucket.Len())
		}
	}
	return nil
}

// seedPriority orders startup seeds: encrypted protocols (the only ones the
// stable export can use) with an existing proof come first so one fresh
// validation reaches the two-proof threshold immediately.
func seedPriority(p *Proxy) int {
	if p == nil {
		return 0
	}
	encrypted := false
	switch p.Schema {
	case "vless", "trojan", "ss", "vmess", "hy2", "hysteria2", "tuic":
		encrypted = true
	}
	switch {
	case encrypted && p.OKTotal() > 0:
		return 3
	case encrypted:
		return 2
	case p.OKTotal() > 0:
		return 1
	default:
		return 0
	}
}

// RevalidateSeeded feeds the seeded proxies into the validation pipeline once,
// at a controlled rate and up to a cap. Dumping all 65k seeds into the channel
// at once floods the checker: the fresh candidates from the collector and the
// pool re-probe then cannot get through (the re-probe loop sends only what
// fits and skips the tick otherwise). The seeds are mostly dead anyway — the
// periodic revalidation pass churns them — so there is no reason to let them
// starve everything else at startup.
//
// A seed that cannot enter the channel within one pacing interval is skipped,
// not waited on: the collector's emit is deliberately blocking because fresh
// candidates are the only way the pool grows, while a queue seed missed here
// is picked up by the next periodic pass. Skips are counted in
// reval_seed_skipped_total instead of being silent.
//
// done, when non-nil, is closed after the feeder returns (including on panic
// or context cancellation). The service uses it as a startup barrier so the
// collector cannot fill candidate_channel with fresh floods before the seed
// batch is queued, which used to leave stable without fresh proofs and the
// home gate fail-closed for ~20 minutes after a restart.
func RevalidateSeeded(ctx context.Context, candidates chan<- Candidate, snap []*Proxy, rate, maxSeeds int, done chan<- struct{}) {
	defer RecoverPanic("revalidate: seeds")
	if done != nil {
		defer close(done)
	}
	if rate <= 0 {
		rate = 200 // seeds per second
	}
	// A huge rate divides down to a zero interval, which time.NewTicker
	// rejects with a panic. Clamp the rate instead of guarding the ticker:
	// no seed rate below ~1000/s is meaningfully different from "as fast as
	// the channel drains", and the rejection is total (process exits).
	if rate > 1000 {
		rate = 1000
	}
	if maxSeeds <= 0 {
		// The documented contract ("0 = 5000") mirrors revalidate_seed_rate:
		// an absent key or an explicit 0 must not mean "no cap", or the full
		// 65k seed dump floods the checker - exactly the starvation this cap
		// exists to prevent.
		maxSeeds = 5000
	}
	// Revalidate the entries that can restore the curated stable slice first:
	// encrypted, previously-proven proxies lead, then other encrypted ones,
	// then the rest. The fresh collector cycle is held behind the startup
	// barrier, so these seed validations are what bring /ready and the home
	// gate back after a restart.
	sort.SliceStable(snap, func(i, j int) bool {
		return seedPriority(snap[i]) > seedPriority(snap[j])
	})
	if len(snap) > maxSeeds {
		snap = snap[:maxSeeds]
	}
	interval := time.Second / time.Duration(rate)
	t := time.NewTicker(interval)
	defer t.Stop()
	skipped := 0
	for _, p := range snap {
		select {
		case <-t.C:
		case <-ctx.Done():
			return
		}
		c := candidateFromProxy(p, p.Source())
		select {
		case candidates <- c:
		case <-ctx.Done():
			return
		default:
			// Channel full: a collector worker is likely blocking on
			// emit right now. Dropping this seed frees the loop to
			// try again next tick instead of holding the slot hostage.
			skipped++
		}
	}
	if skipped > 0 {
		Stats.RevalSeedSkipped.Add(int64(skipped))
		log.Printf("revalidate: %d startup seeds skipped (checker channel full)", skipped)
	}
}
