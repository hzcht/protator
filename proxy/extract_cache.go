package proxy

import (
	"crypto/sha256"
	"sync"
)

// ExtractCached memoization. Extract is a pure function of the body and the
// compiled patterns, so an unchanged body always yields the same candidates; a
// source without ETag/Last-Modified re-fetches the same page every cycle and
// would otherwise pay the full scan each time.
//
// The memo is a small FIFO keyed by body SHA-256. Entries are bounded both by
// count and by stored candidate records so one huge page cannot pin the heap.
// Callers mutate the returned slice (the collector stamps Source/Prefer into
// it), so hit and miss paths both return independent copies and the cache never
// shares its slice.
const (
	extractCacheEntries    = 64
	extractCacheCandidates = 50_000
)

// extractCache is the zero-value-usable store behind ExtractCached.
type extractCache struct {
	mu         sync.Mutex
	entries    map[[sha256.Size]byte][]Candidate
	order      [][sha256.Size]byte
	candidates int
}

// ExtractCached is Extract with the bounded body-hash memo.
func (e *Extractor) ExtractCached(body []byte) []Candidate {
	key := sha256.Sum256(body)
	if out, ok := e.cache.get(key); ok {
		return out
	}

	out := e.Extract(body)
	if len(out) <= extractCacheCandidates {
		e.cache.put(key, out)
	}
	return out
}

func (c *extractCache) get(key [sha256.Size]byte) ([]Candidate, bool) {
	c.mu.Lock()
	cached, ok := c.entries[key]
	if !ok {
		c.mu.Unlock()
		return nil, false
	}
	out := cloneCandidates(cached)
	c.mu.Unlock()
	return out, true
}

func (c *extractCache) put(key [sha256.Size]byte, cands []Candidate) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.entries == nil {
		c.entries = make(map[[sha256.Size]byte][]Candidate, extractCacheEntries)
	}
	if _, exists := c.entries[key]; exists {
		return // a concurrent miss already stored the same body
	}
	c.entries[key] = cloneCandidates(cands)
	c.order = append(c.order, key)
	c.candidates += len(cands)
	for len(c.entries) > extractCacheEntries || c.candidates > extractCacheCandidates {
		oldest := c.order[0]
		c.order = c.order[1:]
		if evicted, ok := c.entries[oldest]; ok {
			c.candidates -= len(evicted)
			delete(c.entries, oldest)
		}
	}
}

func cloneCandidates(in []Candidate) []Candidate {
	if len(in) == 0 {
		return nil
	}
	out := make([]Candidate, len(in))
	copy(out, in)
	return out
}
