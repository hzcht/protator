package proxy

import (
	"fmt"
	"strings"
	"testing"
)

// A single page can carry hundreds of thousands of unique tokens; Extract must
// bound the candidate slice before the collector samples it. The cap is
// deterministic so an unchanged body still yields the same candidate-set
// fingerprint.
func TestExtractCandidatesCappedDeterministically(t *testing.T) {
	e, err := NewExtractor(nil)
	if err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	for i := 1; i <= maxExtractCandidates+500; i++ {
		_, _ = fmt.Fprintf(&b, "10.%d.%d.%d:8080\n", (i>>16)&255, (i>>8)&255, i&255)
	}
	body := []byte(b.String())

	first := e.Extract(body)
	if len(first) != maxExtractCandidates {
		t.Fatalf("Extract returned %d candidates, want cap %d", len(first), maxExtractCandidates)
	}
	second := e.Extract(body)
	if len(second) != len(first) || candidateSetHash(first) != candidateSetHash(second) {
		t.Fatalf("capped extraction is not deterministic: %d vs %d candidates", len(first), len(second))
	}
	if first[0].Host != "10.0.0.1" || first[0].Port != 8080 {
		t.Fatalf("first candidate = %s:%d, want 10.0.0.1:8080", first[0].Host, first[0].Port)
	}
}
