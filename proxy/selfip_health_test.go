package proxy

import (
	"testing"
	"time"
)

func TestSelfIPHealthCoolsFailingService(t *testing.T) {
	h := newSelfIPHealth()
	now := time.Unix(1000, 0)
	urls := []string{"http://a", "http://b"}
	for i := 0; i < selfIPFailThreshold; i++ {
		h.record("http://a", false, now)
	}
	got := h.active(urls, now)
	if len(got) != 1 || got[0] != "http://b" {
		t.Fatalf("active after threshold = %v, want [http://b]", got)
	}
	// After the cooldown the service is tried again.
	later := now.Add(selfIPCooldown + time.Second)
	if got := h.active(urls, later); len(got) != 2 {
		t.Fatalf("active after cooldown = %v, want both", got)
	}
	// A success resets the failure streak.
	h.record("http://a", true, now)
	if got := h.active(urls, now); len(got) != 2 {
		t.Fatalf("active after success = %v, want both", got)
	}
}

func TestSelfIPHealthFallsBackWhenAllCooling(t *testing.T) {
	h := newSelfIPHealth()
	now := time.Unix(1000, 0)
	urls := []string{"http://a", "http://b"}
	for i := 0; i < selfIPFailThreshold; i++ {
		h.record("http://a", false, now)
		h.record("http://b", false, now)
	}
	got := h.active(urls, now)
	if len(got) != len(urls) {
		t.Fatalf("all-cooling active = %v, want the full list", got)
	}
}

func TestSelfIPHealthBelowThresholdKeepsService(t *testing.T) {
	h := newSelfIPHealth()
	now := time.Unix(1000, 0)
	urls := []string{"http://a", "http://b"}
	h.record("http://a", false, now)
	h.record("http://a", false, now)
	if got := h.active(urls, now); len(got) != 2 {
		t.Fatalf("active below threshold = %v, want both", got)
	}
}
