package proxy

import (
	"testing"
)

func TestShadowScorerPredictsAndLearns(t *testing.T) {
	s := newShadowScorer()
	cand := Candidate{Host: "1.2.3.4", Port: 8080, Schema: "http", Source: "https://public.example/list.txt"}
	if p := s.Predict(cand); p != 0.5 {
		t.Fatalf("prior prediction = %v, want 0.5", p)
	}
	for i := 0; i < 20; i++ {
		s.Observe(cand, true)
	}
	good := s.Predict(cand)
	if good <= 0.6 {
		t.Fatalf("prediction after successes = %v, want > 0.6", good)
	}
	// Same source/prefix/port/schema but a new host still benefits from the
	// shared features; a fresh unrelated failure lowers its prediction.
	peer := Candidate{Host: "1.2.3.9", Port: 8080, Schema: "http", Source: "https://public.example/list.txt"}
	if p := s.Predict(peer); p <= 0.6 {
		t.Fatalf("peer prediction = %v, want > 0.6", p)
	}
	bad := Candidate{Host: "9.9.9.9", Port: 1080, Schema: "socks5", Source: "https://bad.example/list.txt"}
	for i := 0; i < 20; i++ {
		s.Observe(bad, false)
	}
	if p := s.Predict(bad); p >= 0.4 {
		t.Fatalf("prediction after failures = %v, want < 0.4", p)
	}
	if got := shadowBrierMilli(0.9, true); got != 10 {
		t.Fatalf("brier(0.9,true) = %d, want 10", got)
	}
	if got := shadowBrierMilli(0.5, false); got != 250 {
		t.Fatalf("brier(0.5,false) = %d, want 250", got)
	}
}

func TestShadowScorerIsBounded(t *testing.T) {
	s := newShadowScorer()
	s.maxKeys = 3
	for i := 0; i < 10; i++ {
		c := Candidate{Host: "1.2." + string(rune('0'+i)) + ".4", Port: 1000 + i, Schema: "http", Source: "https://s.example/" + string(rune('a'+i))}
		s.Observe(c, true)
	}
	if len(s.sources) > 3 || len(s.prefix) > 3 || len(s.ports) > 3 || len(s.schemas) > 3 {
		t.Fatalf("shadow maps exceeded cap: %d/%d/%d/%d", len(s.sources), len(s.prefix), len(s.ports), len(s.schemas))
	}
}

func TestCheckerShadowRecordsPrediction(t *testing.T) {
	c := &Checker{shadow: newShadowScorer()}
	beforePred := Stats.ShadowPredictions.Load()
	beforeBrier := Stats.ShadowBrierMilli.Load()
	// Bad port fails before any network I/O; the shadow still predicts (0.5
	// prior) and observes the failure.
	if _, err := c.Check(Candidate{Host: "192.0.2.1", Port: 0}); err == nil {
		t.Fatal("bad port check succeeded")
	}
	if got := Stats.ShadowPredictions.Load() - beforePred; got != 1 {
		t.Fatalf("shadow predictions = %d, want 1", got)
	}
	if got := Stats.ShadowBrierMilli.Load() - beforeBrier; got != 250 {
		t.Fatalf("shadow brier milli = %d, want 250", got)
	}
}
