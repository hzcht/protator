package proxy

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDatasetWriterAndRotation(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "checker.jsonl")
	w, err := newDatasetWriter(path, 4096)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	cand := Candidate{Host: "1.2.3.4", Port: 8080, Schema: "http", Source: "https://secret.example/list.txt"}
	found := &Proxy{Schema: "http", Host: "1.2.3.4", Port: 8080, meta: &ProxyMeta{}}
	found.SetGeoIP("DE", "AS64500 Example")
	w.Log(cand, found, nil, 250*time.Millisecond, 0.75, "US", "AS64501 Entry")
	w.Log(cand, nil, stageErr(stagePredial, errors.New("dead")), 100*time.Millisecond, 0.25, "US", "AS64501 Entry")

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) != 2 {
		t.Fatalf("dataset lines = %d: %q", len(lines), raw)
	}
	var rec datasetRecord
	if err := json.Unmarshal([]byte(lines[0]), &rec); err != nil {
		t.Fatal(err)
	}
	if !rec.OK || rec.ExitCountry != "DE" || rec.ExitASN != "AS64500 Example" ||
		rec.EntryCountry != "US" || rec.EntryASN != "AS64501 Entry" ||
		rec.Prefix != "1.2.3.0/24" || rec.Schema != "http" || rec.Source == "" ||
		rec.ShadowP != 0.75 || strings.Contains(string(raw), "secret.example") {
		t.Fatalf("record = %+v raw=%s", rec, raw)
	}
	if strings.Contains(string(raw), `"host"`) || strings.Contains(string(raw), "1.2.3.4") {
		t.Fatalf("dataset leaked full host: %s", raw)
	}
	if rec.Source == cand.Source {
		t.Fatal("source was not hashed")
	}
	var fail datasetRecord
	if err := json.Unmarshal([]byte(lines[1]), &fail); err != nil || fail.OK || fail.Stage != "predial" ||
		fail.EntryCountry != "US" || fail.EntryASN != "AS64501 Entry" || fail.Prefix != "1.2.3.0/24" {
		t.Fatalf("failure record = %+v (%v)", fail, err)
	}
	if fail.ExitCountry != "" || fail.ExitASN != "" {
		t.Fatalf("failure record carried exit geo: %+v", fail)
	}

	// A hostname candidate has no network prefix and no raw host in the row.
	domCand := Candidate{Host: "secret-host.example", Port: 8080, Schema: "http"}
	before := len(lines)
	w.Log(domCand, nil, errors.New("dead"), time.Millisecond, 0, "", "")
	raw, _ = os.ReadFile(path)
	if strings.Contains(string(raw), "secret-host.example") || strings.Count(string(raw), "\n") != before+1 {
		t.Fatalf("domain row leaked host: %s", raw)
	}
	w.Close()

	// Enough rows rotate to .1 and start a fresh file.
	rotPath := filepath.Join(dir, "rot.jsonl")
	rw, err := newDatasetWriter(rotPath, 100)
	if err != nil {
		t.Fatal(err)
	}
	defer rw.Close()
	for i := 0; i < 5; i++ {
		rw.Log(cand, found, nil, 10*time.Millisecond, 0, "", "")
	}
	if _, err := os.Stat(rotPath + ".1"); err != nil {
		t.Fatalf("rotation file missing: %v", err)
	}
}
