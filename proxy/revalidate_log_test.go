package proxy

import (
	"bytes"
	"log"
	"strings"
	"testing"
	"time"
)

func TestSampleLoggerBudgetAndSummary(t *testing.T) {
	var buf bytes.Buffer
	prev := log.Writer()
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(prev) })

	now := time.Unix(1700000000, 0)
	l := &sampleLogger{name: "dropped", window: time.Minute, budget: 2, now: func() time.Time { return now }}
	for i := 0; i < 5; i++ {
		l.printf("revalidate: dropped test-%d", i)
	}
	out := buf.String()
	if got := strings.Count(out, "revalidate: dropped"); got != 2 {
		t.Fatalf("first window lines = %d, want budget 2:\n%s", got, out)
	}
	if strings.Contains(out, "suppressed") {
		t.Fatalf("summary printed before the window rolled:\n%s", out)
	}

	now = now.Add(time.Minute)
	l.printf("revalidate: dropped test-next")
	out = buf.String()
	if !strings.Contains(out, "3 more dropped lines suppressed") {
		t.Fatalf("missing suppressed summary:\n%s", out)
	}
	if got := strings.Count(out, "revalidate: dropped"); got != 3 {
		t.Fatalf("after roll lines = %d, want 3:\n%s", got, out)
	}
	if !strings.Contains(out, "test-next") {
		t.Fatalf("the first line of the new window was suppressed:\n%s", out)
	}
}
