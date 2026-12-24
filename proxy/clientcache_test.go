package proxy

import (
	"sync/atomic"
	"testing"
	"time"
)

type testCachedClient struct {
	closed atomic.Bool
}

// The default idle TTL outlasts a revalidation cycle so hot QUIC entries reuse
// their session instead of re-handshaking every pass.
func TestProtocolClientIdleDefault(t *testing.T) {
	var c protocolClientCache[*testCachedClient]
	if got, want := c.idleTimeout(), 20*time.Minute; got != want {
		t.Fatalf("default idleTimeout = %s, want %s", got, want)
	}
}

func TestProtocolClientCacheReuseAndIdle(t *testing.T) {
	Stats.Reset()
	t.Cleanup(Stats.Reset)

	var created atomic.Int32
	cache := &protocolClientCache[*testCachedClient]{
		close: func(c *testCachedClient) { c.closed.Store(true) },
		idle:  20 * time.Millisecond,
	}
	create := func() (*testCachedClient, error) {
		created.Add(1)
		return &testCachedClient{}, nil
	}

	first, releaseFirst, err := cache.acquire("key", create)
	if err != nil {
		t.Fatal(err)
	}
	second, releaseSecond, err := cache.acquire("key", create)
	if err != nil {
		t.Fatal(err)
	}
	if first != second {
		t.Fatal("cache returned a different client for the same key")
	}
	if got := created.Load(); got != 1 {
		t.Fatalf("created %d clients, want 1", got)
	}
	if got := Stats.ProtocolClientHits.Load(); got != 1 {
		t.Fatalf("hits = %d, want 1", got)
	}
	if got := Stats.ProtocolClientMisses.Load(); got != 1 {
		t.Fatalf("misses = %d, want 1", got)
	}
	if got := Stats.ProtocolClientsActive.Load(); got != 1 {
		t.Fatalf("active = %d, want 1", got)
	}

	releaseSecond()
	releaseFirst()
	deadline := time.Now().Add(300 * time.Millisecond)
	for !first.closed.Load() && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if !first.closed.Load() {
		t.Fatal("idle client was not closed")
	}
	if got := Stats.ProtocolClientsActive.Load(); got != 0 {
		t.Fatalf("active after idle = %d, want 0", got)
	}
	if got := Stats.ProtocolClientEvictions.Load(); got != 1 {
		t.Fatalf("evictions = %d, want 1", got)
	}
}

func TestProtocolClientCacheInvalidate(t *testing.T) {
	Stats.Reset()
	t.Cleanup(Stats.Reset)

	cache := &protocolClientCache[*testCachedClient]{
		close: func(c *testCachedClient) { c.closed.Store(true) },
	}
	client, release, err := cache.acquire("key", func() (*testCachedClient, error) {
		return &testCachedClient{}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	cache.invalidate("key", client)
	release()
	if !client.closed.Load() {
		t.Fatal("invalidated client was not closed")
	}
	if got := Stats.ProtocolClientsActive.Load(); got != 0 {
		t.Fatalf("active = %d, want 0", got)
	}
	if got := Stats.ProtocolClientInvalidations.Load(); got != 1 {
		t.Fatalf("invalidations = %d, want 1", got)
	}
}

func TestProtocolClientCacheCloseAll(t *testing.T) {
	Stats.Reset()
	t.Cleanup(Stats.Reset)

	cache := &protocolClientCache[*testCachedClient]{
		close: func(c *testCachedClient) { c.closed.Store(true) },
	}
	a, releaseA, err := cache.acquire("a", func() (*testCachedClient, error) { return &testCachedClient{}, nil })
	if err != nil {
		t.Fatal(err)
	}
	b, releaseB, err := cache.acquire("b", func() (*testCachedClient, error) { return &testCachedClient{}, nil })
	if err != nil {
		t.Fatal(err)
	}
	cache.closeAll()
	if !a.closed.Load() || !b.closed.Load() {
		t.Fatal("closeAll left a client open")
	}
	if got := Stats.ProtocolClientsActive.Load(); got != 0 {
		t.Fatalf("active = %d, want 0", got)
	}
	releaseA()
	releaseB()
}
