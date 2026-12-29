package proxy

import (
	"net/http"
	"testing"
)

func TestTransportCacheEvictsLeastRecentlyUsed(t *testing.T) {
	var c transportCache
	a, b, d := &http.Transport{}, &http.Transport{}, &http.Transport{}
	c.put("a", a, 2)
	c.put("b", b, 2)
	if got, ok := c.get("a"); !ok || got != a {
		t.Fatalf("get(a) = %v, %v; want cached a", got, ok)
	}
	c.put("d", d, 2)
	if _, ok := c.get("a"); !ok {
		t.Error("a was evicted despite being just used")
	}
	if _, ok := c.get("b"); ok {
		t.Error("b survived past max after becoming least recently used")
	}
	if got, ok := c.get("d"); !ok || got != d {
		t.Fatalf("get(d) = %v, %v; want cached d", got, ok)
	}
	if _, ok := c.get("missing"); ok {
		t.Error("get(missing) reported a hit")
	}
}

func TestTransportCachePutKeepsFirstEntry(t *testing.T) {
	var c transportCache
	first := &http.Transport{}
	second := &http.Transport{}
	if got := c.put("k", first, 4); got != first {
		t.Fatalf("first put returned %v, want first", got)
	}
	if got := c.put("k", second, 4); got != first {
		t.Fatalf("raced put returned %v, want existing first", got)
	}
	if got, ok := c.get("k"); !ok || got != first {
		t.Fatalf("get(k) = %v, %v; want first", got, ok)
	}
	c.closeAll()
	if _, ok := c.get("k"); ok {
		t.Error("closeAll left an entry behind")
	}
}
