package proxy

import (
	"context"
	"errors"
	"testing"
)

func TestViaProxyPoolFiltersUnsupportedSchemas(t *testing.T) {
	b := NewBucket(16)
	httpProxy := &Proxy{Schema: "http", Host: "10.1.1.1", Port: 80}
	vlessProxy := &Proxy{Schema: "vless", Host: "10.1.1.3", Port: 443}
	vlessProxy.SetVLESS("uuid", "", "", "", "", "", false)
	trojanProxy := &Proxy{Schema: "trojan", Host: "10.1.1.4", Port: 443}
	trojanProxy.SetTrojan("pw", "", false)
	for _, p := range []*Proxy{
		httpProxy,
		{Schema: "socks4", Host: "10.1.1.2", Port: 1080},
		vlessProxy,
		trojanProxy,
	} {
		if !b.Add(p) {
			t.Fatalf("bucket refused %s proxy", p.Schema)
		}
	}
	before := Stats.ViaProxySchemaSkipped.Load()
	c := &Collector{bucket: b}
	pool := c.viaProxyPool(4)
	if len(pool) != 1 || pool[0] != httpProxy {
		t.Fatalf("via-proxy pool = %d entries; want only the http proxy", len(pool))
	}
	if got := Stats.ViaProxySchemaSkipped.Load() - before; got != 3 {
		t.Fatalf("skipped counter delta = %d, want 3", got)
	}
}

func TestShadowFailClosedCounter(t *testing.T) {
	b := NewBucket(16)
	if !b.Add(&Proxy{Schema: "http", Host: "10.2.2.2", Port: 80}) {
		t.Fatal("bucket refused the unproven proxy")
	}
	before := Stats.FailClosedWouldReject.Load()
	if _, err := b.PickHealthy(context.Background(), 1, nil); err != nil {
		t.Fatalf("lenient pick failed: %v", err)
	}
	if got := Stats.FailClosedWouldReject.Load() - before; got != 1 {
		t.Fatalf("shadow counter delta = %d, want 1", got)
	}
	b.SetRequireProven(true)
	if _, err := b.PickHealthy(context.Background(), 1, nil); !errors.Is(err, ErrNoProven) {
		t.Fatalf("strict pick = %v, want ErrNoProven", err)
	}
	if got := Stats.FailClosedWouldReject.Load() - before; got != 1 {
		t.Fatalf("strict pick changed the shadow counter: delta %d", got)
	}
}
