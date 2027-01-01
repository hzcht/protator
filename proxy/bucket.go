package proxy

import (
	"context"
	"math/rand/v2" // package-level IntN: lock-free and safe to call while holding the read lock (a shared *rand.Rand was not)
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Freshness tiers for the picker. A proxy proven alive recently is strongly
// preferred over one that merely "never failed": left unchecked, a
// stale-but-silent queue looks identical to a freshly-warmed one and the
// pool's working tail gets no more requests than the dead bulk.
//
// Both proof kinds and the windows that bound them are defined in pick.go,
// together with the sampling policy that uses them: this file is the queue
// itself, not the policy layered on top of it.

// Bucket is a concurrency-safe queue of live upstream proxies. All methods are
// goroutine safe: it may be mutated by collection workers while the forwarding
// servers pick proxies from it.
//
// The serving-path selection policy — the proof tiers, their windows and the
// sampling that picks between them — lives in pick.go. This file is the data
// structure: membership, ordering, persistence hooks and change notifications.
type Bucket struct {
	mu      sync.RWMutex
	proxies []*Proxy
	index   map[string]int // key -> position in proxies
	// bySource counts live entries per discovery site (sites.txt URL). It is
	// what makes "how much of what this source produced is still alive"
	// answerable without walking the whole queue on every admin request.
	bySource map[string]int
	// hot is the curated tail of the pool: proxies with recent proof of life
	// (just validated, just revalidated, just served real traffic). It is
	// bounded and always much smaller than the main queue (which is dominated
	// by long-dead entries in a pooled list), so PickHealthy can concentrate
	// serving capacity on the handful that demonstrably work. Members only
	// leave through eviction or when the proxy is removed from the bucket.
	hot    []*Proxy
	hotIdx map[*Proxy]int
	max    int
	signal chan struct{} // edge-triggered wakeup when queue becomes non-empty
	dirty  bool          // true when queue changed since last save

	// fresh caches the entries that carry proof of life, so PickHealthy can
	// aim at the working tail instead of rejection-sampling a queue whose
	// living fraction is a fraction of a percent. Guarded by its own mutex
	// with lock order freshMu -> mu: never take freshMu while holding mu, and
	// never call freshPool without releasing mu first (see freshPool).
	freshMu sync.Mutex
	fresh   []*Proxy
	freshAt time.Time
	// freshScratch recycles the pointer-copy buffer between rebuilds. It is
	// only touched while freshMu is held, so it is exclusive to whichever
	// rebuild is running and never handed to a picker — the rebuild's
	// *result* stays a fresh allocation, exactly because of the recycled
	// storage bug this replaced.
	freshScratch []*Proxy
	// freshPublic counts non-private entries in b.fresh, computed in the same
	// rebuild pass and returned with the snapshot so the picker does not rescan
	// the proven slice on every serving request. Guarded by freshMu.
	freshPublic int

	// Proof-of-life windows used by freshnessRank. Set once at startup from
	// the config; see SetFreshnessWindows.
	serveWindow time.Duration
	freshWindow time.Duration
	// requireProven refuses a pick when no entry carries proof of life inside
	// the windows above, instead of falling back to the unverified bulk. Set
	// once at startup from server.serve_require_proven (default false); read
	// lock-free on the serving path after that, like the windows.
	requireProven bool
	// allowedCountries restricts serving picks to proxies whose GeoIP exit
	// country is in the set (server.serve_countries). nil = no restriction.
	// Guarded by mu because config hot-reload can replace it at runtime.
	allowedCountries map[string]struct{}
	// allowedASNs is the same allowlist for exit ASNs (server.serve_asns),
	// keyed as "AS12345". nil = no restriction.
	allowedASNs map[string]struct{}

	// private holds the operator-owned/paid subset for fast picks; guarded by
	// mu. privateMode/min/resume are set once at startup by SetPrivatePolicy;
	// privateActive is the fallback hysteresis latch (atomic, read lock-free).
	private       []*Proxy
	privateMode   string
	privateMin    int
	privateResume int
	privateActive atomic.Bool
	privateQuota  *PrivateQuota

	// changeMu guards subs. Subscribers are a list, not a single slot: the
	// forward dialer (loop set, pin release) and the admin page (WebSocket
	// deltas) both need the notification, and a one-slot field silently loses
	// whichever subscriber was registered first.
	changeMu  sync.Mutex
	subs      []bucketSub
	nextSubID uint64
}

// bucketSub is one registered change listener. The id (not the func value) is
// the identity: Go function values are only comparable to nil, and
// reflect.Value.Pointer on a closure yields its code pointer, which is shared
// by every closure written at the same source location.
type bucketSub struct {
	id uint64
	fn func(p *Proxy, added bool)
}

// Subscribe registers a listener invoked after every successful add/remove
// (including evictions) and returns a function that unregisters it. Listeners
// run outside the bucket's lock, in registration order.
func (b *Bucket) Subscribe(fn func(p *Proxy, added bool)) func() {
	if fn == nil {
		return func() {}
	}
	b.changeMu.Lock()
	b.nextSubID++
	id := b.nextSubID
	b.subs = append(b.subs, bucketSub{id: id, fn: fn})
	b.changeMu.Unlock()
	return func() {
		b.changeMu.Lock()
		defer b.changeMu.Unlock()
		for i, s := range b.subs {
			if s.id == id {
				out := make([]bucketSub, 0, len(b.subs)-1)
				out = append(out, b.subs[:i]...)
				b.subs = append(out, b.subs[i+1:]...)
				return
			}
		}
	}
}

// freshPool returns the proven entries, rebuilding the cache at most once per
// freshRebuildInterval. The snapshot is allowed to lag reality by that much: an
// entry that was removed underneath it costs one failed dial and a retry, and
// invalidating on every add would turn each pick into an O(queue) scan.
//
// The rebuild used to hold the read lock across the whole scan — an O(queue)
// pass that stalled every checker Add and serving eviction for its duration
// whenever the interval had expired. It now copies the pointers under the
// read lock and ranks outside it (the LiveListUnranked shape): the window
// fields are set once at startup and read lock-free on the serving path, and
// every per-entry field the rank touches is atomic. Membership can shift
// mid-scan the same way a LiveList page can — an entry added between copy and
// rank may be missed, one removed may be included — and the snapshot is
// recomputed once per interval by design, so the lag is already the contract.
//
// Lock order is freshMu -> mu, and no caller may hold mu when calling this:
// PickHealthy used to take b.mu.RLock and then land here, where the rebuild
// takes b.mu.RLock again — a recursive read lock, which deadlocks the moment
// a writer (Add/Remove) queues between the two acquisitions.
//
// freshMu is held across the whole rebuild so two goroutines cannot build
// into b.fresh at the same time (it used to be released before the scan), and
// every rebuild allocates a NEW slice: previously it recycled the storage
// under a read lock, writing into a slice that pickers were iterating.
func (b *Bucket) freshPool(now time.Time) []*Proxy {
	pool, _ := b.freshPoolWithPublic(now)
	return pool
}

func (b *Bucket) freshPoolWithPublic(now time.Time) ([]*Proxy, int) {
	b.freshMu.Lock()
	defer b.freshMu.Unlock()
	if !b.freshAt.IsZero() && now.Sub(b.freshAt) < freshRebuildInterval {
		return b.fresh, b.freshPublic
	}
	nowNanos := now.UnixNano()
	// Pointer copy under the read lock; the rank filter runs outside it.
	// The scratch is internal-only — guarded by freshMu, which serializes
	// rebuilds — so it can persist across rebuilds: the queue is bounded at
	// max entries, and paying a full queue-sized allocation every interval
	// is what killed the first cut of this shape.
	b.mu.RLock()
	n := len(b.proxies)
	if n > cap(b.freshScratch) {
		b.freshScratch = make([]*Proxy, n)
	}
	cp := b.freshScratch[:n]
	copy(cp, b.proxies)
	b.mu.RUnlock()
	out := make([]*Proxy, 0, 256)
	public := 0
	for _, p := range cp {
		if b.freshnessRank(nowNanos, p) != freshStale {
			out = append(out, p)
			if !p.IsPrivate() {
				public++
			}
		}
	}
	b.fresh, b.freshAt, b.freshPublic = out, now, public
	return out, public
}

// hotMax caps the curated proving tail. A few hundred recently-proven proxies
// is plenty of diversity for serving; anything larger dilutes back toward the
// dead bulk.
const hotMax = 512

// NewBucket creates an empty bucket bounded at max entries.
func NewBucket(max int) *Bucket {
	if max <= 0 {
		max = 2000000
	}
	return &Bucket{
		index:       make(map[string]int, 1024),
		bySource:    make(map[string]int, 64),
		hotIdx:      make(map[*Proxy]int, 1024),
		max:         max,
		signal:      make(chan struct{}, 1),
		serveWindow: defaultPickServeWindow,
		freshWindow: defaultPickFreshWindow,
	}
}

// SetPrivatePolicy configures private/paid proxy preference: "fallback"
// (private while public proven is below min and back at resume) or "priority"
// (private first). Call once at startup after seeding/before serving.
func (b *Bucket) SetPrivatePolicy(mode string, min, resume int) {
	mode = strings.ToLower(strings.TrimSpace(mode))
	if mode != "fallback" && mode != "priority" {
		mode = ""
	}
	if min <= 0 {
		min = 40
	}
	if resume < min {
		resume = min
	}
	b.mu.Lock()
	b.privateMode, b.privateMin, b.privateResume = mode, min, resume
	b.mu.Unlock()
}

// SetPrivateQuota attaches the monthly quota of private/paid proxies.
func (b *Bucket) SetPrivateQuota(q *PrivateQuota) {
	b.mu.Lock()
	b.privateQuota = q
	b.mu.Unlock()
}

// PrivateQuota returns the configured monthly quota (may be nil).
func (b *Bucket) PrivateQuota() *PrivateQuota {
	b.mu.RLock()
	q := b.privateQuota
	b.mu.RUnlock()
	return q
}

// PrivateQuotaExhausted reports whether the private monthly budget is used up.
func (b *Bucket) PrivateQuotaExhausted() bool {
	return b.PrivateQuota().Exhausted()
}

func (b *Bucket) addPrivateLocked(p *Proxy) {
	for _, q := range b.private {
		if q == p {
			return
		}
	}
	b.private = append(b.private, p)
}

func (b *Bucket) removePrivateLocked(p *Proxy) {
	for i, q := range b.private {
		if q != p {
			continue
		}
		last := len(b.private) - 1
		b.private[i] = b.private[last]
		b.private = b.private[:last]
		return
	}
}

// Seed inserts pre-validated proxies (e.g. loaded from disk) without rechecking.
func (b *Bucket) Seed(proxies []*Proxy) int {
	b.mu.Lock()
	var evicted, inserted []*Proxy
	added := 0
	for _, p := range proxies {
		ok, ev := b.addLocked(p)
		if ok {
			added++
			inserted = append(inserted, p)
		}
		if ev != nil {
			evicted = append(evicted, ev)
		}
	}
	b.mu.Unlock()
	b.poke()
	for _, p := range inserted {
		b.notify(p, true)
	}
	for _, ev := range evicted {
		b.notify(ev, false)
	}
	return added
}

// Add inserts a proxy if it is not already present. Returns true if inserted.
func (b *Bucket) Add(p *Proxy) bool {
	b.mu.Lock()
	added, evicted := b.addLocked(p)
	b.mu.Unlock()
	if added {
		b.notify(p, true)
		if evicted != nil {
			b.notify(evicted, false)
		}
		b.poke()
	}
	return added
}

func (b *Bucket) notify(p *Proxy, added bool) {
	b.changeMu.Lock()
	subs := b.subs
	b.changeMu.Unlock()
	for _, s := range subs {
		s.fn(p, added)
	}
}

func (b *Bucket) addLocked(p *Proxy) (added bool, evicted *Proxy) {
	if p == nil || p.Port < 1 || p.Port > 65535 {
		return false, nil
	}
	key := p.Key()
	if idx, ok := b.index[key]; ok {
		// Dedup hit: the caller just re-validated an existing member. Fold the
		// fresh proof onto the resident (including okTotal and check evidence),
		// but do NOT promote it into the hot tail: bulk revalidation of a huge
		// queue must not flood the curated tail with merely-"validated once"
		// proxies — hot stays reserved for genuine serving proof (MarkServeOK on
		// a real response) and for newly discovered candidates, which earned
		// their shot the moment they entered the queue.
		resident := b.proxies[idx]
		if p.IsPrivate() && !resident.IsPrivate() {
			// Sticky class: the same URL in a private/paid subscription wins
			// over a public copy, so export/publish cannot leak it by Key().
			resident.SetPrivate(true)
			b.addPrivateLocked(resident)
		}
		resident.applyCheckProof(p)
		return false, nil
	}
	if len(b.proxies) >= b.max {
		// Drop a non-private entry to make room; private proxies are protected
		// from capacity eviction. If every resident entry is private, refuse
		// the newcomer instead of evicting a protected one.
		evictIdx := -1
		for i, q := range b.proxies {
			if !q.IsPrivate() {
				evictIdx = i
				break
			}
		}
		if evictIdx < 0 {
			return false, nil
		}
		evicted = b.proxies[evictIdx]
		delete(b.index, evicted.Key())
		b.demoteLocked(evicted)
		b.countSourceLocked(evicted, -1)
		if evicted.IsPrivate() {
			b.removePrivateLocked(evicted)
		}
		last := len(b.proxies) - 1
		if evictIdx != last {
			b.proxies[evictIdx] = b.proxies[last]
			b.index[b.proxies[evictIdx].Key()] = evictIdx
		}
		b.proxies = b.proxies[:last]
	}
	b.index[key] = len(b.proxies)
	b.proxies = append(b.proxies, p)
	if p.IsPrivate() {
		b.addPrivateLocked(p)
	}
	b.countSourceLocked(p, 1)
	b.markDirty()
	// A freshly validated candidate (lastCheck just stamped by the checker)
	// is the strongest possible new proof of life: put it in the serving tail.
	if b.freshnessRank(time.Now().UnixNano(), p) != freshStale {
		b.promoteLocked(p)
	}
	return true, evicted
}

// Promote marks p as recently proven (served a genuine response, passed a
// revalidation, or was just validated), so pickers concentrate capacity on the
// working tail of the pool instead of the dead bulk. The common case — the
// same exit at the front of the tail — takes only the read lock; every other
// case takes the write lock to reorder (and, for a newly proven entry, to
// rebuild hotIdx). A no-op for entries already out of the bucket.
func (b *Bucket) Promote(p *Proxy) {
	if p == nil {
		return
	}
	b.mu.RLock()
	front := len(b.hot) > 0 && b.hot[0] == p
	b.mu.RUnlock()
	if front {
		return // already the most recent proof: nothing to reorder
	}
	b.mu.Lock()
	b.promoteLocked(p)
	b.mu.Unlock()
}

// promoteLocked moves p to the front of the hot tail (or adds it) if it is
// still in the bucket. Callers hold mu.
//
// Ordering is exact: the front is the most recently proven entry, and pushing
// a new one in shifts the rest back. Only the allocation was wasted here —
// `append([]*Proxy{p}, b.hot...)` built a fresh 512-element slice on every
// promotion, so hundreds of 4 KB allocations per minute of serving traffic.
// Shifting in place keeps the same order at amortized O(1) for the slice; the
// hotIdx rebuild is O(len(hot)) either way and only the promotion of a new
// entry pays it.
func (b *Bucket) promoteLocked(p *Proxy) {
	if _, inMain := b.index[p.Key()]; !inMain {
		return
	}
	if idx, ok := b.hotIdx[p]; ok {
		if idx == 0 {
			return
		}
		// Move p to front: shift elements [0:idx] right by 1, then set [0]=p.
		copy(b.hot[1:idx+1], b.hot[0:idx])
		b.hot[0] = p
		for i := 0; i <= idx; i++ {
			b.hotIdx[b.hot[i]] = i
		}
		return
	}
	if len(b.hot) >= hotMax {
		// Full: the last entry is the least recently proven, drop it.
		delete(b.hotIdx, b.hot[len(b.hot)-1])
	} else {
		b.hot = append(b.hot, nil)
	}
	copy(b.hot[1:], b.hot[:len(b.hot)-1])
	b.hot[0] = p
	for i := 0; i < len(b.hot); i++ {
		b.hotIdx[b.hot[i]] = i
	}
}

func (b *Bucket) demoteLocked(p *Proxy) {
	idx, ok := b.hotIdx[p]
	if !ok {
		return
	}
	delete(b.hotIdx, p)
	b.hot = append(b.hot[:idx], b.hot[idx+1:]...)
	for i := idx; i < len(b.hot); i++ {
		b.hotIdx[b.hot[i]] = i
	}
}

// Remove deletes a proxy from the queue. Returns true if it was present.
func (b *Bucket) Remove(p *Proxy) bool {
	b.mu.Lock()
	if b.removeLocked(p) {
		b.mu.Unlock()
		b.notify(p, false)
		return true
	}
	b.mu.Unlock()
	return false
}

func (b *Bucket) removeLocked(p *Proxy) bool {
	key := p.Key()
	i, ok := b.index[key]
	if !ok {
		return false
	}
	last := len(b.proxies) - 1
	if i != last {
		b.proxies[i] = b.proxies[last]
		b.index[b.proxies[i].Key()] = i
	}
	b.proxies = b.proxies[:last]
	delete(b.index, key)
	b.countSourceLocked(p, -1)
	b.demoteLocked(p)
	if p.IsPrivate() {
		b.removePrivateLocked(p)
	}
	b.markDirty()
	return true
}

// countSourceLocked adjusts the per-source live counter. Unattributed proxies
// (loaded from disk, re-probed from a legacy pool line without a source,
// added by hand) are skipped: with no site to credit, counting them would only
// feed a phantom row in the source table.
func (b *Bucket) countSourceLocked(p *Proxy, delta int) {
	if p == nil {
		return
	}
	src := p.source
	if src == "" {
		return
	}
	if n := b.bySource[src] + delta; n > 0 {
		b.bySource[src] = n
	} else {
		delete(b.bySource, src)
	}
}

// SourceCounts returns how many live proxies each discovery source owns.
func (b *Bucket) SourceCounts() map[string]int {
	b.mu.RLock()
	defer b.mu.RUnlock()
	out := make(map[string]int, len(b.bySource))
	for k, v := range b.bySource {
		out[k] = v
	}
	return out
}

// Len returns the number of live proxies.
func (b *Bucket) Len() int {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return len(b.proxies)
}

// IsDirty reports whether the queue has changed since the last save.
func (b *Bucket) IsDirty() bool {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.dirty
}

// MarkClean clears the dirty flag after a successful save. Callers that
// snapshot-then-write clear it *before* the snapshot (see internal/app/loops.go
// saveQueue): mutations that land during a slow write then re-dirty the flag
// instead of being silently skipped until the next mutation.
func (b *Bucket) MarkClean() {
	b.mu.Lock()
	b.dirty = false
	b.mu.Unlock()
}

// MarkDirty re-arms the save flag: a write that failed after MarkClean must
// be retried on the next tick, not lost.
func (b *Bucket) MarkDirty() {
	b.mu.Lock()
	b.dirty = true
	b.mu.Unlock()
}

// Get returns the queue entry for the given full URL ("schema://host:port"),
// or nil when it is not in the queue.
//
// Admin actions use it to resolve the identifiers an operator pasted: the
// alternative — snapshot the queue and index it — allocates a map with one
// entry per live proxy (a two-million-entry map and a million Key() calls)
// to answer a handful of lookups.
func (b *Bucket) Get(key string) *Proxy {
	b.mu.RLock()
	defer b.mu.RUnlock()
	if i, ok := b.index[key]; ok {
		return b.proxies[i]
	}
	return nil
}

// markDirty flags the queue as changed so saveLoop persists it on the next
// tick. Only the persisted member set matters (the file holds plain URLs), so
// stamp-only updates like the dedup path in addLocked deliberately leave the
// flag alone. Callers must hold mu.
func (b *Bucket) markDirty() {
	b.dirty = true
}

// HotLen returns the number of entries in the curated proving tail.
func (b *Bucket) HotLen() int {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return len(b.hot)
}

// ProvenCount returns how many proxies can be served with evidence: the hot
// tail entries whose proof of life is still inside the pick windows.
//
// This is what a readiness probe must look at, not Len(). A queue of two
// million seeded-but-unverified addresses answers "is anything in the queue"
// with yes while every single dial fails, which is the one state a supervisor
// must not be told is healthy.
//
// Membership alone is not evidence: entries age in place, so len(hot) can be
// 512 while every one of them is stale. Counting the tail without the window
// filter is how /ready answered 200 for a dead queue.
func (b *Bucket) ProvenCount() int {
	b.mu.RLock()
	defer b.mu.RUnlock()
	now := nowNanos()
	n := 0
	for _, p := range b.hot {
		if b.freshnessRank(now, p) != freshStale {
			n++
		}
	}
	return n
}

// emptyQueuePoll is the safety-poll interval for a caller waiting on an empty
// queue. The signal channel normally wakes it immediately; this bounds how
// long a missed edge can hold a request.
const emptyQueuePoll = 500 * time.Millisecond

// waitQueue blocks until the queue changes, the context ends, or the safety
// poll expires. timer is caller-owned and reused across iterations: time.After
// allocates a timer and a channel per loop pass, and every caller parked on an
// empty queue used to pay that on the serving path.
//
// The timer is drained on both non-timer branches so the next Reset cannot
// return a stale tick.
func (b *Bucket) waitQueue(ctx context.Context, timer *time.Timer) error {
	timer.Reset(emptyQueuePoll)
	select {
	case <-ctx.Done():
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
		return ctx.Err()
	case <-b.signal:
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
		return nil
	case <-timer.C:
		return nil
	}
}

// Random returns a uniformly random live proxy, waiting if the queue is empty.
func (b *Bucket) Random(ctx context.Context) (*Proxy, error) {
	timer := time.NewTimer(emptyQueuePoll)
	defer timer.Stop()
	var (
		waited bool
		waitAt time.Time
	)
	// One increment per request that ever had to wait, and one total for the
	// time it spent blocked: the 500 ms safety poll would otherwise turn a
	// single ten-second wait into twenty "waits" and make the rate useless.
	defer func() {
		if waited {
			Stats.ServeQueueWaitNanos.Add(int64(time.Since(waitAt)))
		}
	}()
	for {
		b.mu.RLock()
		n := len(b.proxies)
		if n > 0 {
			p := b.proxies[rand.IntN(n)] // #nosec G404 -- selection jitter, not cryptographic
			b.mu.RUnlock()
			return p, nil
		}
		b.mu.RUnlock()

		if !waited {
			waited = true
			waitAt = time.Now()
			Stats.ServeQueueWaits.Add(1)
		}
		if err := b.waitQueue(ctx, timer); err != nil {
			return nil, err
		}
	}
}

// PickHealthy returns a live proxy biased toward healthy, fast, lightly
// loaded and recently-proven entries, waiting if the queue is empty. It probes
// up to `probes` uniform picks (scaled with population size so the tiny
// proven tail of a huge queue is still reachable) and returns the one with the
// lowest (staleness, consecFails, latency, inFlight) penalty, skipping keys in
// `skip` (used to avoid re-picking within one failover sequence).
//
// The sampling source is chosen by strength of evidence: the curated hot tail
// first, then the proven pool, then the raw queue. Falling back to the raw queue
// while proven entries exist is the failure mode this avoids — in a queue that
// is mostly boot seeds, uniform sampling lands on an unvalidated proxy almost
// every time, and no amount of rejection sampling fixes a 1% minority. Never
// fails while the bucket is non-empty: in the worst case the least-bad proxy
// is returned.
func (b *Bucket) PickHealthy(ctx context.Context, probes int, skip map[string]struct{}) (*Proxy, error) {
	if probes < 1 {
		probes = 1
	}
	timer := time.NewTimer(emptyQueuePoll)
	defer timer.Stop()
	var (
		waited bool
		waitAt time.Time
	)
	// Same contract as Random: one increment per waiting request, one total
	// for the blocked time (see the comment there).
	defer func() {
		if waited {
			Stats.ServeQueueWaitNanos.Add(int64(time.Since(waitAt)))
		}
	}()
	for {
		// Read the proven pool BEFORE taking mu: freshPool takes mu.RLock
		// itself while rebuilding, and a nested RLock is how a serving pick
		// could wedge against a concurrent Add/Remove. The snapshot is a
		// pointer, and reheating it is a freshMu fast path, so this is cheap;
		// the caller below only pays for the scan once per rebuild interval.
		proven, publicProven := b.freshPoolWithPublic(time.Now())
		b.mu.RLock()
		// The real queue decides whether there is anything to serve: a stale
		// proven/hot snapshot must not keep serving entries that are already
		// gone (both are read before/outside the rebuild interval).
		if len(b.proxies) == 0 {
			b.mu.RUnlock()
			if !waited {
				waited = true
				waitAt = time.Now()
				Stats.ServeQueueWaits.Add(1)
			}
			if err := b.waitQueue(ctx, timer); err != nil {
				return nil, err
			}
			continue
		}
		// Pick the preferred tier under the lock. proven is immutable once
		// handed out (freshPool builds a new slice per rebuild) and only
		// admits entries that were live at rebuild time; it is the one tier
		// whose samples are re-checked against b.index (verifyLive), because
		// it alone can still name an entry removed after the rebuild. The
		// live slices need no such check — they cannot change under a read
		// lock — which is what keeps a pick off the string map lookup that
		// measured half its cost.
		now := nowNanos()
		// Shadow measurement: strict mode would have no tier to serve from.
		// A non-empty proven snapshot that is entirely in `skip` can also
		// fail closed, but counting only the two-tier-empty case keeps this
		// cheap and precise about the common starvation mode.
		if !b.requireProven && len(proven) == 0 && !b.hotHasFreshLocked(now) {
			Stats.FailClosedWouldReject.Add(1)
		}
		// Fail closed before touching the bulk: with requireProven on, the
		// unverified queue is not a fallback tier, so a request with no
		// proven entry to serve it fails instead of going out through one.
		if b.requireProven {
			best, err := b.pickProvenLocked(proven, probes, skip, now)
			b.mu.RUnlock()
			return best, err
		}
		wantPrivate := false
		mask := int8(0)
		quotaOK := true
		if b.privateQuota != nil && b.privateQuota.Exhausted() {
			quotaOK = false
		}
		if b.privateMode != "" {
			if b.privateMode == "priority" {
				wantPrivate = quotaOK && len(b.private) > 0
			} else {
				pubProv := publicProven
				if b.privateActive.Load() {
					if pubProv >= b.privateResume {
						b.privateActive.Store(false)
					}
				} else if pubProv < b.privateMin {
					b.privateActive.Store(true)
				}
				wantPrivate = b.privateActive.Load() && quotaOK && len(b.private) > 0
			}
			if !quotaOK && len(b.private) > 0 {
				Stats.PrivateQuotaBlocked.Add(1)
			}
			if wantPrivate {
				mask = 2
			} else {
				mask = 1
			}
		}
		if wantPrivate {
			if best := b.rankPickMask(b.private, probes, skip, now, false, 2); best != nil {
				b.mu.RUnlock()
				return best, nil
			}
			mask = 1 // private exhausted/skipped: serve from the public pool
		}
		source := b.proxies
		verifyLive := false
		switch {
		case b.hotHasFreshLocked(now):
			source = b.hot
		case len(proven) > 0:
			// The proven cache is the one tier that can be stale: it is rebuilt
			// at most freshRebuildInterval ago, so it may still list an entry
			// removed since. Only that tier pays the per-probe index lookup.
			source, verifyLive = proven, true
		}
		// Sample the preferred tier first: the proven entries are a small
		// minority of a big queue, so searching everything and ranking would
		// find them only by luck (at 1.5% proven, ~1 pick in 6 misses). The
		// tiers are disjoint in rank, so a proven entry always outranks a
		// stale one; the wide search is only for when the tier has nothing
		// usable, which is what the skip-aware fallback below is for.
		best := b.rankPickMask(source, probes, skip, now, verifyLive, mask)
		if best == nil {
			// Everything in the preferred tier was already tried by this
			// failover sequence, or the tier is empty. Widen to the whole
			// queue: a stale proxy is a far better outcome for the client than
			// re-picking the one that just failed.
			best = b.rankPickMask(b.proxies, probes, skip, now, false, mask)
		}
		if best == nil && mask != 0 {
			// Last resort: allow any class rather than return nothing.
			best = b.rankPickMask(b.proxies, probes, skip, now, false, 0)
		}
		if best == nil {
			// The entire queue is already tried (or filtered out by the country
			// policy). Reuse an allowed entry anyway: returning nothing fails
			// the client's request outright, which is strictly worse than one
			// more attempt at a known proxy.
			best = b.randomAllowedLocked()
			if best == nil {
				b.mu.RUnlock()
				return nil, ErrNoAllowedProxy
			}
		}
		b.mu.RUnlock()
		return best, nil
	}
}

// rankPick samples pool up to probes times and returns the best entry by
// (proof freshness, consecutive failures, latency, in-flight load), or nil if
// every sample was in skip or no longer in the queue. Callers hold at least a
// read lock.
// rankPick, betterPick, nowNanos and the freshness policy they use live in
// pick.go: this file ends at the queue itself.

// SetAllowedCountries installs the ISO 3166-1 alpha-2 allowlist for serving
// picks (server.serve_countries). An empty list disables the filter; while it
// is non-empty, a proxy with no GeoIP country is not eligible.
func (b *Bucket) SetAllowedCountries(codes []string) {
	set := make(map[string]struct{}, len(codes))
	for _, c := range codes {
		if c = strings.ToUpper(strings.TrimSpace(c)); c != "" {
			set[c] = struct{}{}
		}
	}
	b.mu.Lock()
	if len(set) == 0 {
		b.allowedCountries = nil
	} else {
		b.allowedCountries = set
	}
	b.mu.Unlock()
}

// SetAllowedASNs installs the ASN allowlist for serving picks
// (server.serve_asns). An empty list disables the filter; while non-empty a
// proxy with no ASN is not eligible. Works together with the country list.
func (b *Bucket) SetAllowedASNs(asns []string) {
	set := make(map[string]struct{}, len(asns))
	for _, a := range asns {
		if n := normalizeASN(a); n != "" {
			set[n] = struct{}{}
		}
	}
	b.mu.Lock()
	if len(set) == 0 {
		b.allowedASNs = nil
	} else {
		b.allowedASNs = set
	}
	b.mu.Unlock()
}

// normalizeASN accepts "AS12345", "as12345" or "12345" and returns the
// canonical "AS12345"; anything else returns "". Numeric ASNs only.
func normalizeASN(s string) string {
	s = strings.ToUpper(strings.TrimSpace(s))
	s = strings.TrimPrefix(s, "AS")
	if s == "" {
		return ""
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return ""
		}
	}
	return "AS" + s
}

// proxyASN returns the canonical ASN of p ("AS12345") or "".
func proxyASN(p *Proxy) string {
	if p == nil {
		return ""
	}
	asn := strings.ToUpper(strings.TrimSpace(p.GetASN()))
	if asn == "" {
		return ""
	}
	if i := strings.IndexAny(asn, " \t"); i >= 0 {
		asn = asn[:i]
	}
	return normalizeASN(asn)
}

// countryAllowedLocked reports whether p passes the country and ASN
// allowlists. Callers hold at least the read lock.
func (b *Bucket) countryAllowedLocked(p *Proxy) bool {
	if len(b.allowedCountries) == 0 && len(b.allowedASNs) == 0 {
		return true
	}
	if p == nil {
		return false
	}
	if len(b.allowedCountries) > 0 {
		c := strings.ToUpper(p.GetCountry())
		if c == "" {
			return false
		}
		if _, ok := b.allowedCountries[c]; !ok {
			return false
		}
	}
	if len(b.allowedASNs) > 0 {
		a := proxyASN(p)
		if a == "" {
			return false
		}
		if _, ok := b.allowedASNs[a]; !ok {
			return false
		}
	}
	return true
}

// CountryAllowed is the lock-taking form used by callers outside the bucket
// (pin validation in ForwardDialer.pickProxy).
func (b *Bucket) CountryAllowed(p *Proxy) bool {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.countryAllowedLocked(p)
}

// randomAllowedLocked picks a uniformly random proxy that passes the geo
// filters, or nil when none does. Callers hold at least the read lock.
func (b *Bucket) randomAllowedLocked() *Proxy {
	if len(b.allowedCountries) == 0 && len(b.allowedASNs) == 0 {
		if len(b.proxies) == 0 {
			return nil
		}
		return b.proxies[rand.IntN(len(b.proxies))] // #nosec G404 -- selection jitter, not cryptographic
	}
	var chosen *Proxy
	seen := 0
	for _, p := range b.proxies {
		if !b.countryAllowedLocked(p) {
			continue
		}
		seen++
		if rand.IntN(seen) == 0 { // #nosec G404 -- selection jitter, not cryptographic
			chosen = p
		}
	}
	return chosen
}

// Snapshot returns a defensive copy of the current queue.
func (b *Bucket) Snapshot() []*Proxy {
	b.mu.RLock()
	defer b.mu.RUnlock()
	out := make([]*Proxy, len(b.proxies))
	copy(out, b.proxies)
	return out
}

// HotSnapshot returns a defensive copy of the curated hot tail. Periodic
// revalidation refreshes these entries first; the cold queue is only a small
// rotation budget on top.
func (b *Bucket) HotSnapshot() []*Proxy {
	b.mu.RLock()
	defer b.mu.RUnlock()
	out := make([]*Proxy, len(b.hot))
	copy(out, b.hot)
	return out
}

// SnapshotWithHot returns defensive copies of the whole queue and the curated
// hot tail taken under one read lock, so a caller that splits hot from cold
// sees a membership snapshot consistent with both views (a second lock would
// let a removal or promotion slip in between).
func (b *Bucket) SnapshotWithHot() (all, hot []*Proxy) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	all = make([]*Proxy, len(b.proxies))
	copy(all, b.proxies)
	hot = make([]*Proxy, len(b.hot))
	copy(hot, b.hot)
	return all, hot
}

// poke wakes up goroutines waiting in Random (buffer 1 -> no multi-wake storms).
func (b *Bucket) poke() {
	select {
	case b.signal <- struct{}{}:
	default:
	}
}
