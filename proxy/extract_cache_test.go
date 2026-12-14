package proxy

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"testing"
)

// ExtractCached is a memo of a pure function, but its result is a mutable
// slice: the collector stamps Source/Prefer into it. A cached copy leaking
// between callers would corrupt candidates for another source.
func TestExtractCachedIsolatesCopies(t *testing.T) {
	e := &Extractor{}
	body := []byte("1.2.3.4:8080\n")
	first := e.ExtractCached(body)
	if len(first) != 1 || first[0].Host != "1.2.3.4" {
		t.Fatalf("first extract = %+v", first)
	}
	first[0].Source = "mutated"
	first[0].Host = "9.9.9.9"

	second := e.ExtractCached(body)
	if len(second) != 1 || second[0].Host != "1.2.3.4" || second[0].Source != "" {
		t.Fatalf("cached result was mutated through the first slice: %+v", second)
	}
	second[0].Prefer = "http"
	third := e.ExtractCached(body)
	if third[0].Prefer != "" {
		t.Fatalf("cached result was mutated through the second slice: %+v", third)
	}
}

func TestExtractCachedMatchesExtract(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "proxynova.html"))
	if err != nil {
		t.Fatal(err)
	}
	e := liveExtractor(t)
	want := e.Extract(raw)
	if len(want) == 0 {
		t.Fatal("fixture produced no candidates")
	}
	if got := e.ExtractCached(raw); !reflect.DeepEqual(got, want) {
		t.Fatalf("miss path differs: got %d candidates, want %d", len(got), len(want))
	}
	if got := e.ExtractCached(raw); !reflect.DeepEqual(got, want) {
		t.Fatalf("hit path differs: got %d candidates, want %d", len(got), len(want))
	}
}

func TestExtractCachedBounds(t *testing.T) {
	e := &Extractor{}
	total := extractCacheEntries + 16
	for i := 0; i < total; i++ {
		body := []byte(fmt.Sprintf("10.0.%d.%d:8080\n", i/256, i%256))
		if got := e.ExtractCached(body); len(got) != 1 {
			t.Fatalf("body %d: got %d candidates", i, len(got))
		}
	}
	e.cache.mu.Lock()
	entries, order, cands := len(e.cache.entries), len(e.cache.order), e.cache.candidates
	e.cache.mu.Unlock()
	if entries > extractCacheEntries || order != entries || cands > extractCacheCandidates {
		t.Fatalf("cache bounds broken: entries=%d order=%d candidates=%d", entries, order, cands)
	}
	// The oldest entry was evicted; re-requesting it must recompute the same
	// candidate rather than return a stale or empty slice.
	first := e.ExtractCached([]byte("10.0.0.0:8080\n"))
	if len(first) != 1 || first[0].Host != "10.0.0.0" || first[0].Port != 8080 {
		t.Fatalf("evicted entry recompute = %+v", first)
	}
}

func TestExtractCachedConcurrent(t *testing.T) {
	e := liveExtractor(t)
	raw, err := os.ReadFile(filepath.Join("testdata", "proxynova.html"))
	if err != nil {
		t.Fatal(err)
	}
	want := len(e.Extract(raw))
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 8; i++ {
				body := raw
				if i%2 == 1 {
					body = []byte(fmt.Sprintf("10.1.%d.%d:3128\n", g, i))
				}
				got := e.ExtractCached(body)
				if i%2 == 0 && len(got) != want {
					t.Errorf("goroutine %d: got %d candidates, want %d", g, len(got), want)
				}
				for j := range got {
					got[j].Source = fmt.Sprintf("g%d", g)
				}
			}
		}(g)
	}
	wg.Wait()
}
