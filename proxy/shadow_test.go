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
		p := s.Predict(cand)
		s.Observe(cand, true, p)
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
		p := s.Predict(bad)
		s.Observe(bad, false, p)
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

func TestShadowScorerHashAndWeightsStable(t *testing.T) {
	s := newShadowScorer()
	if len(s.w) != shadowBuckets {
		t.Fatalf("weight table = %d, want %d", len(s.w), shadowBuckets)
	}
	c := Candidate{Host: "1.2.3.4", Port: 8080, Schema: "http", Source: "https://public.example/list.txt"}
	first := s.Predict(c)
	if again := s.Predict(c); again != first {
		t.Fatalf("prediction changed without observation: %v -> %v", first, again)
	}
	if first < 0 || first > 1 {
		t.Fatalf("prediction out of range: %v", first)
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
