package proxy

import (
	"sync"
	"time"
)

// protocolClientIdle is how long a QUIC client stays alive after its last
// stream closes. Hysteria2/TUIC multiplex many TCP streams over one QUIC
// session; creating a client per stream throws that away and pays a full
// handshake for every request. 20 minutes covers the 15m revalidation cadence
// so hot entries reuse their QUIC session instead of re-handshaking every pass;
// clients still close on error invalidation and on shutdown.
const protocolClientIdle = 20 * time.Minute

type protocolClientEntry[T any] struct {
	value T
	refs  int
	idle  *time.Timer
}

type protocolClientCache[T any] struct {
	mu      sync.Mutex
	entries map[string]*protocolClientEntry[T]
	close   func(T)
	// idle overrides protocolClientIdle for tests; zero means the constant.
	idle time.Duration
}

func (c *protocolClientCache[T]) idleTimeout() time.Duration {
	if c.idle > 0 {
		return c.idle
	}
	return protocolClientIdle
}

func (c *protocolClientCache[T]) acquire(key string, create func() (T, error)) (T, func(), error) {
	c.mu.Lock()
	if e := c.entries[key]; e != nil {
		if e.idle != nil {
			e.idle.Stop()
			e.idle = nil
		}
		e.refs++
		Stats.ProtocolClientHits.Add(1)
		c.mu.Unlock()
		return e.value, c.releaseFunc(key, e), nil
	}
	c.mu.Unlock()

	Stats.ProtocolClientMisses.Add(1)
	value, err := create()
	if err != nil {
		var zero T
		return zero, nil, err
	}
	c.mu.Lock()
	if e := c.entries[key]; e != nil {
		// Another goroutine won the race; use its client and close ours.
		if e.idle != nil {
			e.idle.Stop()
			e.idle = nil
		}
		e.refs++
		c.mu.Unlock()
		c.close(value)
		return e.value, c.releaseFunc(key, e), nil
	}
	if c.entries == nil {
		c.entries = make(map[string]*protocolClientEntry[T])
	}
	e := &protocolClientEntry[T]{value: value, refs: 1}
	c.entries[key] = e
	Stats.ProtocolClientsActive.Add(1)
	c.mu.Unlock()
	return value, c.releaseFunc(key, e), nil
}

func (c *protocolClientCache[T]) releaseFunc(key string, e *protocolClientEntry[T]) func() {
	var once sync.Once
	return func() {
		once.Do(func() { c.release(key, e) })
	}
}

func (c *protocolClientCache[T]) release(key string, e *protocolClientEntry[T]) {
	c.mu.Lock()
	if e.refs > 0 {
		e.refs--
	}
	if e.refs > 0 {
		c.mu.Unlock()
		return
	}
	if e.idle != nil {
		e.idle.Stop()
	}
	e.idle = time.AfterFunc(c.idleTimeout(), func() {
		c.mu.Lock()
		if current := c.entries[key]; current == e && e.refs == 0 {
			delete(c.entries, key)
			Stats.ProtocolClientsActive.Add(-1)
			Stats.ProtocolClientEvictions.Add(1)
			c.mu.Unlock()
			c.close(e.value)
			return
		}
		c.mu.Unlock()
	})
	c.mu.Unlock()
}

func (c *protocolClientCache[T]) invalidate(key string, value T) {
	c.mu.Lock()
	e := c.entries[key]
	if e == nil || any(e.value) != any(value) {
		c.mu.Unlock()
		return
	}
	if e.refs > 1 {
		// Other streams still own this client; let them finish and let the
		// idle timer retire it.
		c.mu.Unlock()
		return
	}
	delete(c.entries, key)
	if e.idle != nil {
		e.idle.Stop()
	}
	Stats.ProtocolClientsActive.Add(-1)
	Stats.ProtocolClientInvalidations.Add(1)
	c.mu.Unlock()
	c.close(value)
}

func (c *protocolClientCache[T]) closeAll() {
	c.mu.Lock()
	entries := c.entries
	c.entries = nil
	if len(entries) > 0 {
		Stats.ProtocolClientsActive.Add(-int64(len(entries)))
	}
	c.mu.Unlock()
	for _, e := range entries {
		if e.idle != nil {
			e.idle.Stop()
		}
		c.close(e.value)
	}
}
