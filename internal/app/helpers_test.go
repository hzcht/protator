package app

import (
	"bytes"
	"encoding/csv"
	"path/filepath"
	"testing"
	"time"

	"github.com/hzcht/protator/proxy"
)

func TestParseRunOptions(t *testing.T) {
	def := parseRunOptions(nil)
	if def.config != "config/config.toml" || def.checkOnly || def.showVersion || def.debug {
		t.Fatalf("defaults = %+v", def)
	}
	got := parseRunOptions([]string{"-config", "/tmp/x.toml", "-check", "-debug", "-version"})
	if got.config != "/tmp/x.toml" || !got.checkOnly || !got.showVersion || !got.debug {
		t.Fatalf("parsed = %+v", got)
	}
}

func TestDeltaPerMin(t *testing.T) {
	cases := []struct {
		now, prev int64
		mins      float64
		want      float64
	}{
		{100, 100, 2, 0},
		{90, 100, 2, 0},
		{120, 100, 2, 10},
		{101, 100, 0.5, 2},
	}
	for _, tc := range cases {
		if got := deltaPerMin(tc.now, tc.prev, tc.mins); got != tc.want {
			t.Errorf("deltaPerMin(%d, %d, %v) = %v, want %v", tc.now, tc.prev, tc.mins, got, tc.want)
		}
	}
}

func TestPerSec(t *testing.T) {
	if got := perSec(60, 60); got != 0 {
		t.Errorf("flat perSec = %v", got)
	}
	if got := perSec(50, 60); got != 0 {
		t.Errorf("decreasing perSec = %v", got)
	}
	if got := perSec(120, 60); got != 1 {
		t.Errorf("perSec(120,60) = %v, want 1", got)
	}
}

// recordStatsSample computes per-minute rates from its own previous snapshot,
// not from the scrape window, and the 24h ring must stay capped and copied.
func TestRecordStatsSampleAndHistory(t *testing.T) {
	proxy.Stats.Reset()
	t.Cleanup(proxy.Stats.Reset)
	a, bucket, _ := newTestAdminBucket(t, 10)
	for _, line := range []string{"http://1.2.3.4:80", "http://5.6.7.8:8080"} {
		p, err := proxy.ParseProxyLine(line)
		if err != nil {
			t.Fatal(err)
		}
		bucket.Add(p)
	}

	snap := proxy.Stats.Snapshot()
	a.statsMu.Lock()
	a.histPrev = map[string]int64{
		"requests_total":      snap["requests_total"],
		"checks_total":        snap["checks_total"],
		"dial_failures_total": snap["dial_failures_total"],
	}
	a.histPrevAt = time.Now().Add(-2 * time.Minute)
	a.statsMu.Unlock()
	proxy.Stats.HTTPRequests.Add(10)
	proxy.Stats.Checks.Add(4)
	proxy.Stats.DialFailures.Add(2)

	a.recordStatsSample()
	hist := a.statsHistory()
	if len(hist) != 1 {
		t.Fatalf("history len = %d, want 1", len(hist))
	}
	s := hist[0]
	if s.QueueLive != 2 {
		t.Errorf("QueueLive = %d, want 2", s.QueueLive)
	}
	if s.RequestsPerMin < 4.5 || s.RequestsPerMin > 5.5 {
		t.Errorf("RequestsPerMin = %v, want ~5", s.RequestsPerMin)
	}
	if s.ChecksPerMin < 1.8 || s.ChecksPerMin > 2.2 {
		t.Errorf("ChecksPerMin = %v, want ~2", s.ChecksPerMin)
	}
	if s.DialFailPerMin < 0.8 || s.DialFailPerMin > 1.2 {
		t.Errorf("DialFailPerMin = %v, want ~1", s.DialFailPerMin)
	}

	// statsHistory returns a copy: mutating it must not touch the ring.
	hist[0].QueueLive = 999
	if got := a.statsHistory()[0].QueueLive; got != 2 {
		t.Fatalf("statsHistory shared its slice: QueueLive = %d", got)
	}

	// The ring keeps the newest 1440 samples.
	a.statsMu.Lock()
	a.statsHist = make([]statsSample, 1440)
	for i := range a.statsHist {
		a.statsHist[i].QueueLive = i
	}
	a.statsMu.Unlock()
	a.recordStatsSample()
	capped := a.statsHistory()
	if len(capped) != 1440 {
		t.Fatalf("ring len = %d, want 1440", len(capped))
	}
	if capped[len(capped)-1].QueueLive != 2 || capped[0].QueueLive != 1 {
		t.Fatalf("ring rotation wrong: first=%d last=%d", capped[0].QueueLive, capped[len(capped)-1].QueueLive)
	}
}

func TestExportCSV(t *testing.T) {
	rows := []liveRow{{
		URL: "http://1.2.3.4:8080", Schema: "http", Host: "1.2.3.4", Port: 8080,
		Source: "https://list.example/a?x=1,b=2", Country: "US", ASN: "AS64500",
		Latency: 42, OK: 3, Fails: 1, Consec: 0, Age: 1.5,
		Served: true, Checked: true, InFlight: 2,
	}}
	recs, err := csv.NewReader(bytes.NewReader(exportCSV(rows))).ReadAll()
	if err != nil {
		t.Fatalf("exportCSV produced invalid CSV: %v", err)
	}
	if len(recs) != 2 || len(recs[0]) != 15 || len(recs[1]) != 15 {
		t.Fatalf("CSV shape = %d rows, header %d cols, row %d cols", len(recs), len(recs[0]), len(recs[1]))
	}
	row := recs[1]
	want := map[int]string{
		0: "http://1.2.3.4:8080", 1: "http", 2: "1.2.3.4", 3: "8080",
		4: "https://list.example/a?x=1,b=2", 5: "US", 6: "AS64500",
		7: "42", 8: "3", 9: "1", 10: "0", 11: "1.500", 12: "true", 13: "true", 14: "2",
	}
	for i, w := range want {
		if row[i] != w {
			t.Errorf("column %d (%s) = %q, want %q", i, recs[0][i], row[i], w)
		}
	}
}

// saveQueue clears dirty before snapshotting, writes the queue + proven index
// and counts a failed write while re-dirtying the bucket for the next tick.
func TestSaveQueueSuccessAndFailure(t *testing.T) {
	dir := t.TempDir()
	cfg := &proxy.Config{}
	cfg.Storage.QueueFile = filepath.Join(dir, "queue.lst")
	cfg.Storage.MaxBytes = 1 << 20
	cfg.Storage.ProvenFile = filepath.Join(dir, "proven.lst")
	cfg.Server.PickFreshWindow = proxy.Duration{Duration: time.Hour}
	bucket := proxy.NewBucket(10)
	p, err := proxy.ParseProxyLine("http://1.2.3.4:8080")
	if err != nil {
		t.Fatal(err)
	}
	bucket.Add(p)
	if !saveQueue(cfg, bucket) {
		t.Fatal("saveQueue failed on a writable temp dir")
	}
	loaded := proxy.ReadQueue(cfg.Storage.QueueFile)
	if len(loaded) != 1 || loaded[0].URL() != p.URL() {
		t.Fatalf("saved queue reload = %+v", loaded)
	}

	bad := *cfg
	bad.Storage.QueueFile = t.TempDir() // a directory: the atomic rename must fail
	before := proxy.Stats.SaveFailures.Load()
	if saveQueue(&bad, bucket) {
		t.Fatal("saveQueue reported success for a directory target")
	}
	if got := proxy.Stats.SaveFailures.Load(); got != before+1 {
		t.Fatalf("SaveFailures delta = %d, want 1", got-before)
	}
}
