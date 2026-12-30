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
	w.Log(cand, found, nil, 250*time.Millisecond, 0.75)
	w.Log(cand, nil, stageErr(stagePredial, errors.New("dead")), 100*time.Millisecond, 0.25)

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
	if !rec.OK || rec.Country != "DE" || rec.ASN != "AS64500 Example" || rec.Prefix != "1.2.3.0/24" ||
		rec.Schema != "http" || rec.Source == "" || rec.ShadowP != 0.75 || strings.Contains(string(raw), "secret.example") {
		t.Fatalf("record = %+v raw=%s", rec, raw)
	}
	if rec.Source == cand.Source {
		t.Fatal("source was not hashed")
	}
	var fail datasetRecord
	if err := json.Unmarshal([]byte(lines[1]), &fail); err != nil || fail.OK || fail.Stage != "predial" {
		t.Fatalf("failure record = %+v (%v)", fail, err)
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
		rw.Log(cand, found, nil, 10*time.Millisecond, 0)
	}
	if _, err := os.Stat(rotPath + ".1"); err != nil {
		t.Fatalf("rotation file missing: %v", err)
	}
}
