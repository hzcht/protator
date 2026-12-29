package proxy

import (
	"container/list"
	"net/http"
	"sync"
)

// transportCache is a bounded LRU of per-proxy http.Transports. Lookups promote
// the entry; inserts past max evict the least recently used one and close its
// idle connections. A sync.Map evicted in undefined Range order, which dropped
// hot entries while cold ones survived.
type transportCache struct {
	mu      sync.Mutex
	entries map[string]*list.Element
	order   *list.List // front = most recently used
}

type transportCacheEntry struct {
	key string
	tr  *http.Transport
}

// get returns the cached transport and marks it most recently used.
func (c *transportCache) get(key string) (*http.Transport, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	el, ok := c.entries[key]
	if !ok {
		return nil, false
	}
	c.order.MoveToFront(el)
	return el.Value.(*transportCacheEntry).tr, true
}

// put stores tr under key unless an entry appeared meanwhile. The loser's
// transport is closed and the winner returned. When the cache is over max, the
// least recently used entry is evicted; key is at the front, so it is never the
// eviction victim.
func (c *transportCache) put(key string, tr *http.Transport, max int) *http.Transport {
	if max < 1 {
		max = 1
	}
	c.mu.Lock()
	if c.entries == nil {
		c.entries = make(map[string]*list.Element)
		c.order = list.New()
	}
	if el, ok := c.entries[key]; ok {
		c.order.MoveToFront(el)
		existing := el.Value.(*transportCacheEntry).tr
		c.mu.Unlock()
		tr.CloseIdleConnections()
		return existing
	}
	c.entries[key] = c.order.PushFront(&transportCacheEntry{key: key, tr: tr})
	var evicted *http.Transport
	if c.order.Len() > max {
		back := c.order.Back()
		entry := back.Value.(*transportCacheEntry)
		c.order.Remove(back)
		delete(c.entries, entry.key)
		evicted = entry.tr
	}
	c.mu.Unlock()
	if evicted != nil {
		evicted.CloseIdleConnections()
	}
	return tr
}

// closeAll drops every entry and closes its idle connections.
func (c *transportCache) closeAll() {
	c.mu.Lock()
	entries := c.entries
	c.entries = make(map[string]*list.Element)
	c.order = list.New()
	c.mu.Unlock()
	for _, el := range entries {
		el.Value.(*transportCacheEntry).tr.CloseIdleConnections()
	}
}
