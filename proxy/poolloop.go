package proxy

import (
	"context"
	"log"
	"time"
)

// PoolReprobeLoop re-checks a batch of previously failed candidates; one that
// finally validates is moved into the bucket and dropped from re-probing.
//
// Re-probing is the lowest-priority consumer of the checker: it runs only
// inside the SLO band (proven between low and high water) and only while the
// candidate channel is mostly empty (the top 75% is reserved for fresh
// candidates). The old adaptive batch aimed at 70% of checker throughput; the
// measured cold-pool pass rate is ~0.36% against several percent for fresh
// checks, so the loop now takes ~10% and throttles further under channel
// pressure.
func PoolReprobeLoop(ctx context.Context, cfg *Config, pool *CandidatePool, bucket *Bucket, candidates chan<- Candidate) {
	t := time.NewTicker(cfg.Collector.PoolRetryInterval.Duration)
	defer t.Stop()

	// Measure real checker throughput from Stats.Checks deltas between ticks.
	// The old static estimate (workers × 4 checks/min) sized every batch from
	// fiction: an idle checker starved the pool of re-probes, a fast one
	// under-fed it, and the number never matched the configured worker count
	// after any tuning.
	lastChecks := Stats.Checks.Load()
	lastTick := time.Now()
	estThroughput := 10.0 // fallback for the first tick

	intervalSec := cfg.Collector.PoolRetryInterval.Seconds()
	const targetFraction = 0.10

	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			now := time.Now()
			if dt := now.Sub(lastTick).Seconds(); dt > 0 {
				if done := Stats.Checks.Load() - lastChecks; done > 0 {
					estThroughput = float64(done) / dt
				}
				// done == 0: keep the previous estimate; a quiet interval
				// must not collapse the batch floor to zero forever.
			}
			lastChecks = Stats.Checks.Load()
			lastTick = now
			if estThroughput < 1 {
				estThroughput = 1
			}

			if !reprobeAllowed(cfg, bucket) {
				continue
			}

			// Keep three quarters of the channel for fresh candidates. The
			// room check is only a snapshot; emitPoolBatch stays non-blocking.
			room := cap(candidates) - len(candidates)
			if cap(candidates) > 0 {
				if avail := cap(candidates)/4 - len(candidates); avail < room {
					room = avail
				}
			}
			if room <= 0 {
				log.Printf("pool: skipped, candidate channel busy (%d/%d) - fresh candidates keep priority",
					len(candidates), cap(candidates))
				continue
			}

			// Adaptive batch: target = throughput * interval * fraction
			// But cap at configured max and available room
			targetBatch := int(estThroughput * intervalSec * targetFraction)
			if targetBatch < 1 {
				targetBatch = 1
			}
			maxBatch := cfg.Collector.PoolRetryBatch
			if targetBatch > maxBatch {
				targetBatch = maxBatch
			}
			if targetBatch > room {
				targetBatch = room
			}

			cands := pool.Batch(targetBatch)
			if len(cands) == 0 {
				continue
			}
			emitted := emitPoolBatch(ctx, candidates, cands)
			if emitted < len(cands) {
				// The collector filled the channel mid-batch; the rest stays in
				// the pool for the next tick. Losing them is not an option, and
				// waiting on them would stall fresh collection.
				log.Printf("pool: re-probing %d persisted candidates (%d left for next tick, total %d)",
					emitted, len(cands)-emitted, pool.Len())
				continue
			}
			log.Printf("pool: re-probing %d persisted candidates (total %d, batch target %d, throughput %.1f/s)",
				emitted, pool.Len(), targetBatch, estThroughput)
		}
	}
}

// reprobeAllowed gates cold-pool re-probing on the SLO band. Outside the
// low/high-water band the fresh-intake controller owns the checker budget:
// above high water the proven tier is already full (retrying 0.36%-yield cold
// IPs is waste), below low water fresh candidates need every slot.
func reprobeAllowed(cfg *Config, bucket *Bucket) bool {
	if bucket == nil || cfg.Collector.ProvenHighWater <= 0 {
		return true
	}
	high := cfg.Collector.ProvenHighWater
	low := cfg.Collector.ProvenLowWater
	if low <= 0 || low >= high {
		low = high / 2
	}
	proven := bucket.ProvenCount()
	return proven >= low && proven < high
}

// emitPoolBatch moves re-probed candidates into the validation pipeline
// without ever blocking: the room check in PoolReprobeLoop is only a snapshot
// and the collector can fill the channel mid-batch. It returns how many were
// accepted; the caller leaves the rest in the pool for the next tick.
func emitPoolBatch(ctx context.Context, out chan<- Candidate, cands []Candidate) int {
	emitted := 0
	for _, c := range cands {
		c.reprobe = true
		select {
		case out <- c:
			emitted++
		case <-ctx.Done():
			return emitted
		default:
			return emitted
		}
	}
	return emitted
}
