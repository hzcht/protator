package proxy

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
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
