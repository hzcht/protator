package proxy

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"log"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// datasetRecord is one opt-in checker outcome row for offline analysis and
// statistical/ML scoring. It deliberately carries no credentials, URL, UUID,
// full host or raw source URL: the source is a salted hash and only a network
// prefix (/24 or /48) is kept alongside the port. Geo is split into the
// candidate's entry network (present on failures too) and the exit network
// (only known after a successful check).
type datasetRecord struct {
	TS           string  `json:"ts"`
	Port         int     `json:"port"`
	Schema       string  `json:"schema"`
	EntryASN     string  `json:"entry_asn,omitempty"`
	EntryCountry string  `json:"entry_country,omitempty"`
	ExitASN      string  `json:"exit_asn,omitempty"`
	ExitCountry  string  `json:"exit_country,omitempty"`
	Prefix       string  `json:"prefix,omitempty"`
	Source       string  `json:"source_hash,omitempty"`
	OK           bool    `json:"ok"`
	Stage        string  `json:"fail_stage,omitempty"`
	LatencyMs    int64   `json:"latency_ms"`
	Reprobe      bool    `json:"reprobe,omitempty"`
	ShadowP      float64 `json:"shadow_p,omitempty"`
}

type datasetWriter struct {
	mu       sync.Mutex
	path     string
	maxBytes int64
	size     int64
	f        *os.File
	failed   bool
}

func newDatasetWriter(path string, maxBytes int64) (*datasetWriter, error) {
	if maxBytes <= 0 {
		maxBytes = 64 << 20
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600) // #nosec G304 -- path comes from trusted operator config (checker.dataset_file)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	return &datasetWriter{path: path, maxBytes: maxBytes, size: info.Size(), f: f}, nil
}

func (w *datasetWriter) Log(cand Candidate, found *Proxy, checkErr error, elapsed time.Duration, shadowP float64, entryCountry, entryASN string) {
	rec := datasetRecord{
		TS:           time.Now().UTC().Format(time.RFC3339Nano),
		Port:         cand.Port,
		Schema:       cand.Schema,
		EntryASN:     entryASN,
		EntryCountry: entryCountry,
		Prefix:       hostPrefix(cand.Host),
		Source:       sourceHash(cand.Source),
		OK:           checkErr == nil,
		LatencyMs:    elapsed.Milliseconds(),
		Reprobe:      cand.reprobe,
		ShadowP:      shadowP,
	}
	if found != nil {
		rec.Schema = found.Schema
		rec.ExitASN = found.GetASN()
		rec.ExitCountry = found.GetCountry()
	}
	if checkErr != nil {
		rec.Stage = stageOf(checkErr).String()
	}
	line, err := json.Marshal(rec)
	if err != nil {
		return
	}
	line = append(line, '\n')
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.f == nil {
		return
	}
	n, err := w.f.Write(line)
	if err != nil {
		if !w.failed {
			w.failed = true
			log.Printf("checker: dataset %s: %v", w.path, err)
		}
		return
	}
	w.size += int64(n)
	if w.size >= w.maxBytes {
		w.rotateLocked()
	}
}

// Close closes the underlying file; used by tests and orderly shutdown.
func (w *datasetWriter) Close() {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.f != nil {
		_ = w.f.Close()
		w.f = nil
	}
}

func (w *datasetWriter) rotateLocked() {
	_ = w.f.Close()
	w.f = nil
	_ = os.Rename(w.path, w.path+".1")
	f, err := os.OpenFile(w.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		if !w.failed {
			w.failed = true
			log.Printf("checker: dataset rotate %s: %v", w.path, err)
		}
		return
	}
	w.f = f
	w.size = 0
}

func hostPrefix(host string) string {
	addr, err := netip.ParseAddr(strings.Trim(host, "[]"))
	if err != nil {
		return ""
	}
	bits := 48
	if addr.Is4() {
		bits = 24
	}
	return netip.PrefixFrom(addr, bits).Masked().String()
}

// sourceHash is a fixed-salt digest for joining a source across dataset rows.
// The salt is public and source URLs are listed in public sites.txt, so this is
// pseudonymization for grouping, not anonymization of the source identity.
func sourceHash(source string) string {
	if source == "" {
		return ""
	}
	sum := sha256.Sum256([]byte("protator-dataset:" + source))
	return hex.EncodeToString(sum[:12])
}
