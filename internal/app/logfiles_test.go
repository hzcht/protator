package app

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hzcht/protator/proxy"
)

func TestFileLogSinkCategories(t *testing.T) {
	dir := t.TempDir()
	sink := newFileLogSink(proxy.LoggingConfig{Dir: dir, MaxBytes: 1 << 20, Keep: 2})

	lines := []string{
		"2026/09/26 00:11:50 collector: http://site.example -> 10 candidates\n",
		"2026/09/26 00:11:51 checker: added http://1.2.3.4:80 queue=100\n",
		"2026/09/26 00:11:52 serve: CONNECT host:443 via socks5://x dial failed: boom\n",
		"2026/09/26 00:11:53 queue: live proxies = 100 (hot 5)\n",
	}
	for _, l := range lines {
		if _, err := sink.Write([]byte(l)); err != nil {
			t.Fatal(err)
		}
	}
	defer func() { _ = sink.Close() }()

	for name, want := range map[string]string{
		"collector.log": "collector: http://site.example",
		"checker.log":   "checker: added http://1.2.3.4:80",
		"serve.log":     "serve: CONNECT host:443",
		"system.log":    "queue: live proxies",
	} {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if !contains(string(b), want) {
			t.Fatalf("%s: missing %q in:\n%s", name, want, b)
		}
	}
}

// TestFileLogSinkSurvivesStderrFailure pins the write order: the category file
// is the durable copy, so a broken stderr mirror (closed pipe, full disk under
// instance_err.log) must not stop the line from reaching its file.
func TestFileLogSinkSurvivesStderrFailure(t *testing.T) {
	dir := t.TempDir()
	sink := newFileLogSink(proxy.LoggingConfig{Dir: dir, MaxBytes: 1 << 20, Keep: 2})
	defer func() { _ = sink.Close() }()

	// A file opened read-only fails every Write, deterministically on Windows
	// (a closed pipe needs platform-specific setup).
	src := filepath.Join(t.TempDir(), "stderr-target")
	if err := os.WriteFile(src, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	ro, err := os.Open(src)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ro.Close() }()

	old := os.Stderr
	os.Stderr = ro
	defer func() { os.Stderr = old }()

	if _, err := sink.Write([]byte("2026/12/16 00:00:00 checker: added socks5://***@1.2.3.4:80 queue=1\n")); err != nil {
		t.Fatalf("Write returned %v with a broken stderr; the file copy must still succeed", err)
	}
	b, err := os.ReadFile(filepath.Join(dir, "checker.log"))
	if err != nil {
		t.Fatal(err)
	}
	if !contains(string(b), "checker: added") {
		t.Fatalf("line lost from checker.log when stderr failed:\n%s", b)
	}
}

// TLS-handshake noise must never reach the files, even from a listener that
// bypassed the dampener: it is client-side handshake garbage, not signal.
func TestFileLogSinkDropsTLSHandshakeNoise(t *testing.T) {
	dir := t.TempDir()
	sink := newFileLogSink(proxy.LoggingConfig{Dir: dir, MaxBytes: 1 << 20, Keep: 2})
	defer func() { _ = sink.Close() }()
	if _, err := sink.Write([]byte("2026/10/01 13:29:25 http: TLS handshake error from 127.0.0.1:63025: remote error: tls: bad certificate\n")); err != nil {
		t.Fatal(err)
	}
	if _, err := sink.Write([]byte("2026/10/01 13:29:26 queue: live proxies = 69444 (hot 11)\n")); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(dir, "system.log"))
	if err != nil {
		t.Fatal(err)
	}
	if contains(string(b), "TLS handshake") {
		t.Fatalf("handshake noise reached system.log:\n%s", b)
	}
	if !contains(string(b), "live proxies") {
		t.Fatalf("real line lost alongside the noise:\n%s", b)
	}
}

func TestFileLogSinkRotation(t *testing.T) {
	dir := t.TempDir()
	sink := newFileLogSink(proxy.LoggingConfig{Dir: dir, MaxBytes: 64, Keep: 2})

	line := []byte("2026/09/26 00:11:50 queue: filler filler filler filler filler filler filler filler\n")
	for i := 0; i < 8; i++ {
		if _, err := sink.Write(line); err != nil {
			t.Fatal(err)
		}
	}
	defer func() { _ = sink.Close() }()

	// 8 x ~75 bytes into a 64-byte cap must force several rotations.
	for _, name := range []string{"system.log", "system.log.1", "system.log.2"} {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Fatalf("expected %s to exist: %v", name, err)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "system.log.3")); err == nil {
		t.Fatal("system.log.3 exists but keep=2 (generations .1,.2 only)")
	}
}

func TestFileLogSinkDisabledDir(t *testing.T) {
	sink := newFileLogSink(proxy.LoggingConfig{Dir: "", MaxBytes: 1 << 20, Keep: 2})
	if _, err := sink.Write([]byte("2026/09/26 00:11:50 queue: live proxies = 1\n")); err != nil {
		t.Fatal(err)
	}
	_ = sink.Close()
}

func contains(s, sub string) bool {
	return len(sub) == 0 || (len(s) >= len(sub) && indexOf(s, sub) >= 0)
}

func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}

func TestHasPrefix(t *testing.T) {
	cases := []struct {
		line, prefix string
		want         bool
	}{
		{"2026/09/26 00:11:50 collector: x", "collector:", true},
		{"collector: x", "collector:", true},
		{"2026/09/26 00:11:50 checkered: x", "checker:", false},
		{"2026/09/26 00:11:50  checker: x", "checker:", true},
		{"x collector: y", "collector:", false},
		{"x", "collector:", false},
	}
	for _, c := range cases {
		if got := hasPrefix(c.line, c.prefix); got != c.want {
			t.Errorf("hasPrefix(%q, %q) = %v, want %v", c.line, c.prefix, got, c.want)
		}
	}
}

// jsonLogLine must emit a single JSON object with ts, level, component, msg.
func TestJSONLogLine(t *testing.T) {
	ts, _ := time.Parse("2006/01/02 15:04:05", "2026/12/22 13:05:56")
	out, err := jsonLogLine("collector", "cycle done (5 sites: 3 ok)", ts)
	if err != nil {
		t.Fatal(err)
	}
	var entry map[string]any
	if err := json.Unmarshal(out, &entry); err != nil {
		t.Fatalf("not valid JSON: %s: %v", out, err)
	}
	if entry["ts"] != "2026-12-22T13:05:56Z" {
		t.Errorf("ts = %v, want 2026-12-22T13:05:56Z", entry["ts"])
	}
	if entry["level"] != "info" {
		t.Errorf("level = %v, want info", entry["level"])
	}
	if entry["component"] != "collector" {
		t.Errorf("component = %v, want collector", entry["component"])
	}
	if entry["msg"] != "cycle done (5 sites: 3 ok)" {
		t.Errorf("msg = %v, want the plain message", entry["msg"])
	}
	// No extra fields: JSON logging must stay compact.
	if len(entry) != 4 {
		t.Errorf("got %d fields, want exactly 4 (ts, level, component, msg)", len(entry))
	}
}

// A line without a parseable timestamp (e.g. from a test that bypasses
// stdlib flags) falls back to the current time.
func TestJSONLogLineFallsBackToNow(t *testing.T) {
	out, err := jsonLogLine("system", "no timestamp here", time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if !json.Valid(out) {
		t.Fatalf("not valid JSON: %s", out)
	}
	var entry map[string]any
	if err := json.Unmarshal(out, &entry); err != nil {
		t.Fatal(err)
	}
	ts, err := time.Parse(time.RFC3339, entry["ts"].(string))
	if err != nil {
		t.Fatalf("ts %q not RFC3339: %v", entry["ts"], err)
	}
	if ts.IsZero() {
		t.Error("ts must not be zero when input time was zero")
	}
	// It must be within a minute of now (clock resolution can make the
	// exact window flaky, so we check a generous bound).
	if now := time.Now(); now.Sub(ts) > time.Minute || ts.Sub(now) > time.Minute {
		t.Errorf("ts %v is not within a minute of now %v", ts, now)
	}
}

// With logging.format=json the sink writes JSON objects to both the file and
// stderr, while category routing still works by prefix.
func TestFileLogSinkJSONFormat(t *testing.T) {
	dir := t.TempDir()
	sink := newFileLogSink(proxy.LoggingConfig{Dir: dir, MaxBytes: 1 << 20, Keep: 2, Format: "json"})
	defer func() { _ = sink.Close() }()

	lines := []string{
		"2026/09/26 00:11:50 collector: http://site.example -> 10 candidates\n",
		"2026/09/26 00:11:51 checker: added http://1.2.3.4:80 queue=100\n",
		"2026/09/26 00:11:52 serve: CONNECT host:443 via socks5://x dial failed: boom\n",
		"2026/09/26 00:11:53 queue: live proxies = 100 (hot 5)\n",
	}
	for _, l := range lines {
		if _, err := sink.Write([]byte(l)); err != nil {
			t.Fatal(err)
		}
	}

	// Each line in collector.log must be valid JSON with the right fields.
	b, err := os.ReadFile(filepath.Join(dir, "collector.log"))
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		var entry map[string]any
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			t.Fatalf("collector.log line not JSON: %q: %v", line, err)
		}
		if entry["component"] != "collector" {
			t.Errorf("component = %v, want collector", entry["component"])
		}
		if entry["level"] != "info" {
			t.Errorf("level = %v, want info", entry["level"])
		}
		if !strings.HasPrefix(entry["msg"].(string), "http://site.example") {
			t.Errorf("msg = %v, want the message without timestamp/component prefix", entry["msg"])
		}
	}

	// TLS handshake noise is still dropped in JSON mode.
	if _, err := sink.Write([]byte("2026/10/01 13:29:25 http: TLS handshake error from 127.0.0.1:63025: EOF\n")); err != nil {
		t.Fatal(err)
	}
	b, err = os.ReadFile(filepath.Join(dir, "system.log"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "TLS handshake") {
		t.Fatalf("handshake noise reached system.log in JSON mode:\n%s", b)
	}
}
