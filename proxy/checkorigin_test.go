package proxy

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Pool re-probes are classified separately from fresh collector candidates:
// emitPoolBatch is the single choke point that tags them, and the flag is
// transient (it must not change the persisted pool line or candidate identity).
func TestEmitPoolBatchMarksReprobe(t *testing.T) {
	ch := make(chan Candidate, 1)
	fresh := Candidate{Host: "192.0.2.1", Port: 8080, Schema: "http", Source: "https://a.example/list"}
	beforeLine := poolPersistLine(fresh)
	if got := emitPoolBatch(context.Background(), ch, []Candidate{fresh}); got != 1 {
		t.Fatalf("emitPoolBatch sent %d, want 1", got)
	}
	got := <-ch
	if !got.reprobe {
		t.Fatal("pool-emitted candidate is not marked as a re-probe")
	}
	if afterLine := poolPersistLine(got); afterLine != beforeLine {
		t.Fatalf("pool line changed by transient flag: %q -> %q", beforeLine, afterLine)
	}
}

// Check files every validation into either the fresh or the re-probe bucket,
// on both failure and success paths, while leaving checks_total untouched as
// their sum.
func TestCheckOriginCounters(t *testing.T) {
	before := Stats.Snapshot()

	svc := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("your ip is 5.6.7.8, Example Domain"))
	}))
	defer svc.Close()
	addr := startTestConnectProxy(t)
	part := strings.Split(addr, ":")
	port, err := strconv.Atoi(part[len(part)-1])
	if err != nil {
		t.Fatal(err)
	}

	cfg := &Config{}
	cfg.Checker.SelfIPURLs = []string{svc.URL}
	cfg.Checker.TCPTimeout = Duration{3 * time.Second}
	cfg.Checker.ConnectT = Duration{3 * time.Second}
	cfg.Checker.TLSHandshake = Duration{3 * time.Second}
	cfg.Checker.ResponseT = Duration{5 * time.Second}
	cfg.Checker.TotalT = Duration{10 * time.Second}
	checker := &Checker{cfg: cfg, selfIP: net.ParseIP("9.9.9.9"), ipRe: reAnyIP, allowBogon: true}
	checker.tests = []ContentTest{{Name: "svc", URL: svc.URL, MustContain: []string{"Example"}}}

	// One failing fresh check (bad port) and one failing re-probe.
	if _, err := checker.Check(Candidate{Host: "192.0.2.1", Port: 0}); err == nil {
		t.Fatal("bad-port fresh check succeeded")
	}
	if _, err := checker.Check(Candidate{Host: "192.0.2.1", Port: 0, reprobe: true}); err == nil {
		t.Fatal("bad-port re-probe succeeded")
	}
	// One passing fresh check and one passing re-probe through the local
	// CONNECT proxy.
	if _, err := checker.Check(Candidate{Host: "127.0.0.1", Port: port, Schema: "http"}); err != nil {
		t.Fatalf("fresh check failed: %v", err)
	}
	if _, err := checker.Check(Candidate{Host: "127.0.0.1", Port: port, Schema: "http", reprobe: true}); err != nil {
		t.Fatalf("reprobe check failed: %v", err)
	}

	after := Stats.Snapshot()
	want := map[string]int64{
		"checks_total":                4,
		"checks_passed_total":         2,
		"fresh_checks_total":          2,
		"fresh_checks_passed_total":   1,
		"reprobe_checks_total":        2,
		"reprobe_checks_passed_total": 1,
	}
	for k, w := range want {
		if got := after[k] - before[k]; got != w {
			t.Errorf("%s delta = %d, want %d", k, got, w)
		}
	}
	if got := after["fresh_checks_total"] + after["reprobe_checks_total"]; got != after["checks_total"] {
		t.Errorf("fresh + reprobe = %d, checks_total = %d", got, after["checks_total"])
	}
}

// A pool line read back from disk still parses as the same candidate and the
// re-probe flag is not part of the persisted shape.
func TestCandidateReprobeNotPersisted(t *testing.T) {
	c := Candidate{Host: "192.0.2.9", Port: 3128, Schema: "socks5", Source: "https://b.example/list", reprobe: true}
	line := poolPersistLine(c)
	pl, ok := parsePoolLine(line)
	if !ok {
		t.Fatalf("parsePoolLine(%q) failed", line)
	}
	if pl.cand.reprobe {
		t.Fatal("parsed pool line inherited a re-probe flag")
	}
	c.reprobe = false
	if !reflect.DeepEqual(pl.cand, c) {
		t.Fatalf("round-trip candidate mismatch: %+v vs %+v", pl.cand, c)
	}
}
