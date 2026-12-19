package proxy

import (
	"context"
	"net"
	"path/filepath"
	"runtime"
	"runtime/metrics"
	"sync"
	"testing"
	"time"
)

// cpuSeconds reads the process-wide CPU time. The idle-worker assertion below
// needs it because a spinning goroutine has no observable side effect: it
// burns a core, and that is all.
func cpuSeconds() float64 {
	s := []metrics.Sample{{Name: "/cpu/classes/total:cpu-seconds"}}
	metrics.Read(s)
	return s[0].Value.Float64()
}

// An idle worker must block on the channel, not spin. The loop used to carry a
// default branch, so a worker whose channel was momentarily empty fell through
// and re-ran the whole validation path on a zero Candidate — hundreds of
// goroutines at 100% CPU for most of the process's life, since a few
// candidates per second cannot keep 600 workers busy.
func TestRunCheckLoopBlocksWhenIdle(t *testing.T) {
	cfg := &Config{}
	cfg.Checker.ProbeOrder = []string{"http"}
	cfg.Collector.MaxCandidates = 100
	chk := &Checker{cfg: cfg, selfIP: net.ParseIP("9.9.9.9"), ipRe: reAnyIP, allowBogon: true}

	dir := t.TempDir()
	pool := NewCandidatePool(filepath.Join(dir, "pool.lst"), 1<<20, 1000)
	defer pool.Close()
	bucket := NewBucket(100)
	debug := NewDebugProxies(filepath.Join(dir, "dbg.txt"), 10)

	cands := make(chan Candidate, 1)
	stop := make(chan struct{})
	done := &sync.WaitGroup{}
	done.Add(1)
	go RunCheckLoop(cands, chk, pool, bucket, debug, cfg, stop, done)

	// One real (immediately-refused) candidate: it proves the worker is alive
	// and has drained the channel before the idle window starts.
	cands <- Candidate{Host: "127.0.0.1", Port: 18080, Schema: "http"}

	// Drain GC debt from the setup above: a mark phase firing inside the
	// measurement window on a many-core box burns tens of CPU-seconds across
	// assist goroutines and looks like a spin this test cannot attribute.
	runtime.GC()
	before := cpuSeconds()
	time.Sleep(150 * time.Millisecond)
	spent := cpuSeconds() - before

	// A single spinning goroutine burns ~0.15 CPU-seconds over this window
	// (100% of one core); the 0.1 threshold catches it. A larger reading is
	// other process work (GC mark phase on a many-core box, runtime), not
	// this worker — retry once with a drained heap before failing. The
	// worker keeps running through the retry; it is stopped only after the
	// final measurement.
	if spent > 0.1 {
		runtime.GC()
		before = cpuSeconds()
		time.Sleep(150 * time.Millisecond)
		spent = cpuSeconds() - before
	}

	close(stop)
	finished := make(chan struct{})
	go func() { done.Wait(); close(finished) }()
	select {
	case <-finished:
	case <-time.After(2 * time.Second):
		t.Fatal("worker did not stop on the stop channel")
	}

	if spent > 0.1 {
		t.Fatalf("an idle worker burned %.0f%% of a core over 150ms; the loop is spinning instead of blocking", spent*100/0.15)
	}
}

// The startup seed dump must be paced: flooding 65k seeds into the candidate
// channel at once starves the collector's fresh candidates and blocks the pool
// re-probe loop. This asserts the pacer actually paces.
func TestRevalidateSeededIsRateLimited(t *testing.T) {
	const n = 100
	snap := make([]*Proxy, n)
	for i := range snap {
		snap[i] = &Proxy{Schema: "http", Host: "10.1.1.1", Port: 8080 + i}
	}
	cands := make(chan Candidate, n)
	// 100 seeds at 1000/sec must take at least ~90ms, not return instantly.
	// (An instant return is the flood this guards against.)
	start := time.Now()
	go RevalidateSeeded(context.Background(), cands, snap, 1000, 0, nil)
	for i := 0; i < n; i++ {
		<-cands
	}
	if elapsed := time.Since(start); elapsed < 90*time.Millisecond {
		t.Errorf("100 seeds at 1000/sec returned in %s; the pacer is not pacing", elapsed)
	}
}

// A full channel must cost a seed, not the collector: the seed loop is
// best-effort (the periodic pass re-checks the entry), while every fresh
// candidate that waits behind it is collection that never happened.
func TestRevalidateSeededSkipsWhenChannelFull(t *testing.T) {
	snap := make([]*Proxy, 5)
	for i := range snap {
		snap[i] = &Proxy{Schema: "http", Host: "10.9.9.9", Port: 9000 + i}
	}
	cands := make(chan Candidate, 1)
	cands <- Candidate{Host: "127.0.0.1", Port: 1} // occupy the only slot

	before := Stats.RevalSeedSkipped.Load()
	done := make(chan struct{})
	go func() {
		RevalidateSeeded(context.Background(), cands, snap, 1000, 0, nil)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("RevalidateSeeded blocked on a full channel instead of skipping seeds")
	}
	if got := Stats.RevalSeedSkipped.Load() - before; got != int64(len(snap)) {
		t.Fatalf("skipped = %d, want %d", got, len(snap))
	}
	if len(cands) != 1 {
		t.Fatalf("channel holds %d items, want the original sentinel only", len(cands))
	}
}

// A rate of 0 must fall back to the default rather than dividing by zero.
func TestRevalidateSeededDefaultRate(t *testing.T) {
	snap := []*Proxy{{Schema: "http", Host: "10.2.2.2", Port: 80}}
	cands := make(chan Candidate, 1)
	done := make(chan struct{})
	go RevalidateSeeded(context.Background(), cands, snap, 0, 0, done)
	select {
	case <-cands:
	case <-time.After(2 * time.Second):
		t.Fatal("default rate did not feed the seed")
	}
	<-done
}

// The startup barrier is only useful if done closes after the last seed has
// been offered (and even when the channel is full and seeds are skipped).
func TestRevalidateSeededClosesDone(t *testing.T) {
	snap := []*Proxy{
		{Schema: "http", Host: "10.3.3.1", Port: 3128},
		{Schema: "http", Host: "10.3.3.2", Port: 3128},
		{Schema: "http", Host: "10.3.3.3", Port: 3128},
	}
	cands := make(chan Candidate, len(snap))
	done := make(chan struct{})
	go RevalidateSeeded(context.Background(), cands, snap, 1000, 0, done)
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("done was not closed after seeding")
	}
	if len(cands) != len(snap) {
		t.Fatalf("queued %d seeds, want %d", len(cands), len(snap))
	}
}

func TestRevalidateSeededPrioritizesEncryptedProvenSeeds(t *testing.T) {
	http := &Proxy{Schema: "http", Host: "10.5.0.1", Port: 8080}
	http.MarkAlive(time.Millisecond)
	provenSS := &Proxy{Schema: "ss", Host: "10.5.0.2", Port: 8388}
	provenSS.SetSS("aes-256-gcm", "secret")
	provenSS.MarkAlive(time.Millisecond)
	plainSS := &Proxy{Schema: "ss", Host: "10.5.0.3", Port: 8388}
	plainSS.SetSS("aes-256-gcm", "secret")
	snap := []*Proxy{http, plainSS, provenSS}
	cands := make(chan Candidate, len(snap))
	done := make(chan struct{})
	go RevalidateSeeded(context.Background(), cands, snap, 1000, 0, done)
	<-done
	first, second := <-cands, <-cands
	if first.Host != "10.5.0.2" {
		t.Fatalf("first seed = %s:%d, want encrypted+proven 10.5.0.2:8388", first.Host, first.Port)
	}
	if second.Host != "10.5.0.3" {
		t.Fatalf("second seed = %s:%d, want encrypted 10.5.0.3:8388", second.Host, second.Port)
	}
}

func TestRevalidateSeededClosesDoneOnCancel(t *testing.T) {
	snap := []*Proxy{{Schema: "http", Host: "10.4.4.1", Port: 3128}}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	cands := make(chan Candidate, len(snap))
	done := make(chan struct{})
	go RevalidateSeeded(ctx, cands, snap, 1000, 0, done)
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("done was not closed after context cancellation")
	}
}
