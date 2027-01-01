package app

import (
	"testing"

	"github.com/hzcht/protator/proxy"
)

func TestObservePrivateQuotaSeparateBudgets(t *testing.T) {
	s := newStatsState()
	q := proxy.NewPrivateQuota("", 1, 1)
	if !q.ChargeServe() || !q.ChargeCheck() {
		t.Fatal("charges under limits refused")
	}
	s.observePrivateQuota(q, nil)
	if proxy.Stats.PrivateQuotaExhausted.Load() != 1 || proxy.Stats.PrivateQuotaChecksExhausted.Load() != 1 {
		t.Fatalf("gauges = %d/%d, want 1/1",
			proxy.Stats.PrivateQuotaExhausted.Load(), proxy.Stats.PrivateQuotaChecksExhausted.Load())
	}
	// Check-only exhaustion leaves the serving gauge clear.
	checkOnly := proxy.NewPrivateQuota("", 0, 1)
	checkOnly.ChargeCheck()
	s.observePrivateQuota(checkOnly, nil)
	if proxy.Stats.PrivateQuotaExhausted.Load() != 0 || proxy.Stats.PrivateQuotaChecksExhausted.Load() != 1 {
		t.Fatalf("check-only gauges = %d/%d, want 0/1",
			proxy.Stats.PrivateQuotaExhausted.Load(), proxy.Stats.PrivateQuotaChecksExhausted.Load())
	}
	// Serving-only exhaustion leaves the check gauge clear.
	serveOnly := proxy.NewPrivateQuota("", 1, 0)
	serveOnly.ChargeServe()
	s.observePrivateQuota(serveOnly, nil)
	if proxy.Stats.PrivateQuotaExhausted.Load() != 1 || proxy.Stats.PrivateQuotaChecksExhausted.Load() != 0 {
		t.Fatalf("serve-only gauges = %d/%d, want 1/0",
			proxy.Stats.PrivateQuotaExhausted.Load(), proxy.Stats.PrivateQuotaChecksExhausted.Load())
	}
}
