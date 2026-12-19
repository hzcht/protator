package proxy

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

func TestCandidateSetHashOrderIndependent(t *testing.T) {
	a := []Candidate{
		{Schema: "http", Host: "192.0.2.1", Port: 8080},
		{Schema: "socks5", Host: "192.0.2.2", Port: 1080},
	}
	b := []Candidate{a[1], a[0]}
	if candidateSetHash(a) != candidateSetHash(b) {
		t.Fatal("candidateSetHash must not depend on order")
	}
	if candidateSetHash(a) == candidateSetHash(a[:1]) {
		t.Fatal("candidateSetHash ignored an added candidate")
	}
	// Credential rotation on the same host:port is a different candidate.
	credA := []Candidate{{Schema: "http", Host: "192.0.2.1", Port: 8080, ProxyAuth: "user:pass-a"}}
	credB := []Candidate{{Schema: "http", Host: "192.0.2.1", Port: 8080, ProxyAuth: "user:pass-b"}}
	if candidateSetHash(credA) == candidateSetHash(credB) {
		t.Fatal("candidateSetHash ignored a credential change")
	}
	// Per-protocol options (VLESS flow/security) belong to the identity too.
	optA := []Candidate{{Schema: "vless", Host: "192.0.2.2", Port: 443, VLESSUUID: "test-uuid", VLESSFlow: "xtls-rprx-vision"}}
	optB := []Candidate{{Schema: "vless", Host: "192.0.2.2", Port: 443, VLESSUUID: "test-uuid", VLESSFlow: ""}}
	if candidateSetHash(optA) == candidateSetHash(optB) {
		t.Fatal("candidateSetHash ignored VLESS options")
	}
}

func TestCollectorSkipsUnchangedBodyAndCandidateSet(t *testing.T) {
	var mu sync.Mutex
	body := "192.0.2.1:8080\n"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		_, _ = w.Write([]byte(body))
	}))
	defer srv.Close()

	cfg := &Config{}
	cfg.Collector.HTTPTimeout = Duration{5 * time.Second}
	cfg.Collector.SiteMaxFails = 3
	cfg.Collector.SiteCooldown = Duration{time.Minute}
	col, err := NewCollector(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	out := make(chan Candidate, 8)

	if n := col.fetch(ctx, srv.URL, out); n != 1 {
		t.Fatalf("first fetch emitted %d, want 1", n)
	}
	if len(out) != 1 {
		t.Fatalf("first fetch queued %d candidates, want 1", len(out))
	}
	<-out

	// Same body: skipped before emit.
	if n := col.fetch(ctx, srv.URL, out); n != 0 {
		t.Fatalf("unchanged fetch emitted %d, want 0", n)
	}
	if s := col.stats.Site(srv.URL); s.Unchanged != 1 || s.Found != 1 || s.Emitted != 0 {
		t.Fatalf("after unchanged fetch: %+v", s)
	}

	// Changed body with the same socket set (timestamp/comment edit) is still
	// unchanged for emission purposes.
	mu.Lock()
	body = "# updated\n192.0.2.1:8080\n"
	mu.Unlock()
	if n := col.fetch(ctx, srv.URL, out); n != 0 {
		t.Fatalf("same candidate set emitted %d, want 0", n)
	}
	if s := col.stats.Site(srv.URL); s.Unchanged != 2 {
		t.Fatalf("Unchanged = %d, want 2", s.Unchanged)
	}

	// New content emits again and resets the streak.
	mu.Lock()
	body = "192.0.2.2:8080\n"
	mu.Unlock()
	if n := col.fetch(ctx, srv.URL, out); n != 1 {
		t.Fatalf("changed fetch emitted %d, want 1", n)
	}
	if len(out) != 1 {
		t.Fatalf("changed fetch queued %d candidates, want 1", len(out))
	}
	<-out
	if s := col.stats.Site(srv.URL); s.Unchanged != 0 || s.BodyHash == "" {
		t.Fatalf("after changed fetch: %+v", s)
	}
}

func TestCollectorUnchangedBodySkipsExtraction(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("192.0.2.1:8080\n"))
	}))
	defer srv.Close()

	cfg := &Config{}
	cfg.Collector.HTTPTimeout = Duration{5 * time.Second}
	cfg.Collector.SiteMaxFails = 3
	cfg.Collector.SiteCooldown = Duration{time.Minute}
	col, err := NewCollector(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	out := make(chan Candidate, 4)
	if n := col.fetch(context.Background(), srv.URL, out); n != 1 {
		t.Fatalf("first fetch emitted %d, want 1", n)
	}
	<-out

	// The stored body hash must short-circuit before extraction; touching the
	// removed extractor would panic, and the stored candidate count must carry
	// over to the unchanged record.
	col.ext = nil
	if n := col.fetch(context.Background(), srv.URL, out); n != 0 {
		t.Fatalf("unchanged fetch emitted %d, want 0", n)
	}
	s := col.stats.Site(srv.URL)
	if s == nil || s.Unchanged != 1 || s.Found != 1 || s.CandCount != 1 || s.Emitted != 0 {
		t.Fatalf("after unchanged fetch: %+v", s)
	}
}

func TestExtractorFingerprintChanges(t *testing.T) {
	a, err := NewExtractor(nil)
	if err != nil {
		t.Fatal(err)
	}
	b, err := NewExtractor(nil)
	if err != nil {
		t.Fatal(err)
	}
	if a.fingerprint() == "" || a.fingerprint() != b.fingerprint() {
		t.Fatalf("empty extractor fingerprints: %q vs %q", a.fingerprint(), b.fingerprint())
	}
	c, err := NewExtractor([]string{`(\d+\.\d+\.\d+\.\d+):(\d+)`})
	if err != nil {
		t.Fatal(err)
	}
	if c.fingerprint() == a.fingerprint() {
		t.Fatal("extractor fingerprint ignored regexp.txt patterns")
	}
	if got := (&Extractor{}).fingerprint(); got != "" {
		t.Fatalf("zero-value Extractor fingerprint = %q, want empty", got)
	}
}

func TestCollectorRecordsExtractorFingerprint(t *testing.T) {
	cfg := &Config{}
	cfg.Collector.HTTPTimeout = Duration{5 * time.Second}
	col, err := NewCollector(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := col.stats.extractorFingerprint, col.ext.fingerprint(); got == "" || got != want {
		t.Fatalf("collector extractor fingerprint = %q, want %q", got, want)
	}
}

func TestCollector304IsHealthyAndBacksOff(t *testing.T) {
	var mu sync.Mutex
	fetches := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		fetches++
		mu.Unlock()
		if r.Header.Get("If-None-Match") == `"v1"` {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", `"v1"`)
		_, _ = w.Write([]byte("192.0.2.10:8080\n"))
	}))
	defer srv.Close()

	cfg := &Config{}
	cfg.Collector.HTTPTimeout = Duration{5 * time.Second}
	cfg.Collector.SiteMaxFails = 2
	cfg.Collector.SiteCooldown = Duration{time.Minute}
	col, err := NewCollector(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	out := make(chan Candidate, 4)
	if n := col.fetch(context.Background(), srv.URL, out); n != 1 {
		t.Fatalf("first fetch emitted %d, want 1", n)
	}
	<-out
	if n := col.fetch(context.Background(), srv.URL, out); n != 0 {
		t.Fatalf("304 fetch emitted %d, want 0", n)
	}
	s := col.stats.Site(srv.URL)
	if s == nil || !s.OK || s.Unchanged != 1 {
		t.Fatalf("after 304: %+v", s)
	}
	if s.NextDue.Before(time.Now().Add(20 * time.Minute)) {
		t.Fatalf("unchanged source not backed off: NextDue=%v", s.NextDue)
	}
}
