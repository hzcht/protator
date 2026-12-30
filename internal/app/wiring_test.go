package app

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hzcht/protator/proxy"
	"golang.org/x/net/websocket"
)

func freeAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}
	return addr
}

func waitUntil(t *testing.T, timeout time.Duration, cond func() bool, what string) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func writeFile(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

// writeTestCertPair writes a self-signed certificate/key pair (PEM) valid for
// the given window so expiry paths can be tested with real x509 parsing.
func writeTestCertPair(t *testing.T, dir string, notBefore, notAfter time.Time) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "protator-wiring-test"},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	base := fmt.Sprintf("pair-%d", notAfter.UnixNano())
	certPath := filepath.Join(dir, base+".pem")
	keyPath := filepath.Join(dir, base+".key")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	return certPath, keyPath
}

// TestCheckConfig covers the pre-deploy validation: required files, tests
// parsing, log dir usability, GeoIP paths, TLS pair expiry and exposure
// warnings.
func TestCheckConfig(t *testing.T) {
	dir := t.TempDir()
	sites := filepath.Join(dir, "sites.txt")
	regex := filepath.Join(dir, "regexp.txt")
	checkers := filepath.Join(dir, "checkers.toml")
	writeFile(t, sites, "https://a.example/list.txt\n")
	writeFile(t, regex, "# no site patterns needed\n")
	writeFile(t, checkers, "[[tests]]\nname = \"t\"\nurl = \"https://example.invalid/\"\nmust_contain = [\"x\"]\n")

	newCfg := func() *proxy.Config {
		cfg := &proxy.Config{}
		cfg.Collector.SitesFile = sites
		cfg.Collector.RegexFile = regex
		cfg.Checker.TestsFile = checkers
		cfg.Logging.Dir = filepath.Join(dir, "logs")
		return cfg
	}
	if err := checkConfig(newCfg()); err != nil {
		t.Fatalf("valid config rejected: %v", err)
	}
	if st, err := os.Stat(filepath.Join(dir, "logs")); err != nil || !st.IsDir() {
		t.Fatalf("checkConfig did not create log dir: %v", err)
	}

	cases := []struct {
		name string
		want string
		mut  func(*proxy.Config)
	}{
		{"missing sites", "sites file", func(c *proxy.Config) { c.Collector.SitesFile = filepath.Join(dir, "nope-sites") }},
		{"missing regexp", "regexp file", func(c *proxy.Config) { c.Collector.RegexFile = filepath.Join(dir, "nope-re") }},
		{"missing checkers", "checkers file", func(c *proxy.Config) { c.Checker.TestsFile = filepath.Join(dir, "nope-checkers") }},
		{"bad checkers toml", "checkers ", func(c *proxy.Config) {
			p := filepath.Join(dir, "bad-checkers.toml")
			writeFile(t, p, "this is not = [toml\n")
			c.Checker.TestsFile = p
		}},
		{"empty checkers", "no [[tests]]", func(c *proxy.Config) {
			p := filepath.Join(dir, "empty-checkers.toml")
			writeFile(t, p, "# only a comment\n")
			c.Checker.TestsFile = p
		}},
		{"log dir blocked by file", "log dir", func(c *proxy.Config) {
			p := filepath.Join(dir, "not-a-dir")
			writeFile(t, p, "x")
			c.Logging.Dir = p
		}},
		{"missing geoip", "geoip_db_path", func(c *proxy.Config) {
			c.Checker.GeoIPDBPath = filepath.Join(dir, "missing.mmdb")
		}},
		{"missing geoip asn", "geoip_asn_db_path", func(c *proxy.Config) {
			c.Checker.GeoIPASNDBPath = filepath.Join(dir, "missing-asn.mmdb")
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := newCfg()
			tc.mut(cfg)
			err := checkConfig(cfg)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("checkConfig error = %v, want contains %q", err, tc.want)
			}
		})
	}

	t.Run("tls", func(t *testing.T) {
		now := time.Now()
		expiredCert, expiredKey := writeTestCertPair(t, dir, now.Add(-48*time.Hour), now.Add(-time.Hour))
		cfg := newCfg()
		cfg.Server.TLSCertFile, cfg.Server.TLSKeyFile = expiredCert, expiredKey
		if err := checkConfig(cfg); err == nil || !strings.Contains(err.Error(), "expired") {
			t.Fatalf("expired cert error = %v, want expired", err)
		}

		warnCert, warnKey := writeTestCertPair(t, dir, now.Add(-time.Hour), now.Add(10*24*time.Hour))
		cfg = newCfg()
		cfg.Server.TLSCertFile, cfg.Server.TLSKeyFile = warnCert, warnKey
		if err := checkConfig(cfg); err != nil {
			t.Fatalf("warning-window cert rejected: %v", err)
		}

		cfg = newCfg()
		cfg.Server.TLSCertFile = filepath.Join(dir, "missing.pem")
		cfg.Server.TLSKeyFile = filepath.Join(dir, "missing.key")
		if err := checkConfig(cfg); err == nil || !strings.Contains(err.Error(), "tls pair") {
			t.Fatalf("missing cert pair error = %v, want tls pair", err)
		}
	})

	t.Run("exposure warnings", func(t *testing.T) {
		cfg := newCfg()
		cfg.Server.Listen = "0.0.0.0:18888"
		cfg.Server.ListenHTTPS = "0.0.0.0:18443"
		cfg.Socks5.Enabled = true
		cfg.Socks5.Listen = "0.0.0.0:11080"
		cfg.Server.AdminListen = "0.0.0.0:19090"
		if err := checkConfig(cfg); err != nil {
			t.Fatalf("exposure-only config rejected: %v", err)
		}
	})
}

// TestSaveLoopPersistsDirtyQueue drives the periodic saver: a dirty bucket
// must reach disk on the tick, stamp the save beat, and a cancelled loop must
// return promptly.
func TestSaveLoopPersistsDirtyQueue(t *testing.T) {
	dir := t.TempDir()
	cfg := &proxy.Config{}
	cfg.Storage.QueueFile = filepath.Join(dir, "queue.lst")
	cfg.Storage.ProvenFile = filepath.Join(dir, "proven.idx")
	cfg.Storage.SaveInterval = proxy.Duration{Duration: 10 * time.Millisecond}
	cfg.Storage.MaxBytes = 1 << 20
	cfg.Server.PickFreshWindow = proxy.Duration{Duration: time.Hour}

	bucket := proxy.NewBucket(10)
	p, err := proxy.ParseProxyLine("http://1.2.3.4:8080")
	if err != nil {
		t.Fatal(err)
	}
	bucket.Add(p)
	beats := newBeats()
	before := beats.save.Load()

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		saveLoop(ctx, cfg, bucket, beats)
	}()
	waitUntil(t, 2*time.Second, func() bool {
		_, err := os.Stat(cfg.Storage.QueueFile)
		return err == nil && beats.save.Load() > before
	}, "saveLoop to persist the dirty queue")
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("saveLoop did not stop after cancel")
	}
	loaded := proxy.ReadQueue(cfg.Storage.QueueFile)
	if len(loaded) != 1 || loaded[0].URL() != p.URL() {
		t.Fatalf("saved queue reload = %+v", loaded)
	}
}

// A clean (non-dirty) queue still needs the save beat refreshed on every tick:
// /health used to report save_stale on quiet periods between collector cycles
// while the save loop was alive and the on-disk queue was current.
func TestSaveLoopCleanQueueRefreshesBeat(t *testing.T) {
	dir := t.TempDir()
	cfg := &proxy.Config{}
	cfg.Storage.QueueFile = filepath.Join(dir, "queue.lst")
	cfg.Storage.ProvenFile = filepath.Join(dir, "proven.idx")
	cfg.Storage.SaveInterval = proxy.Duration{Duration: 10 * time.Millisecond}
	cfg.Storage.MaxBytes = 1 << 20
	cfg.Server.PickFreshWindow = proxy.Duration{Duration: time.Hour}

	bucket := proxy.NewBucket(10) // empty and clean
	beats := newBeats()
	before := beats.save.Load()

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		saveLoop(ctx, cfg, bucket, beats)
	}()
	waitUntil(t, 2*time.Second, func() bool {
		return beats.save.Load() > before
	}, "saveLoop to refresh the beat on a clean queue")
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("saveLoop did not stop after cancel")
	}
	if _, err := os.Stat(cfg.Storage.QueueFile); err == nil {
		t.Fatal("a clean queue must not be rewritten on the tick")
	}
}

// TestExportListServerWiring covers the read-only list service startup,
// serving, refresh loop exit and the disabled/loopback helpers.
func TestExportListServerWiring(t *testing.T) {
	disabled := &proxy.Config{}
	if got := exportRefreshInterval(disabled); got != 0 {
		t.Fatalf("disabled export interval = %s, want 0", got)
	}

	addr := freeAddr(t)
	cfg := &proxy.Config{}
	cfg.Export.Enabled = true
	cfg.Export.Listen = addr
	cfg.Export.RefreshMinutes = 5
	cfg.Export.ListSize = 10
	if got := exportRefreshInterval(cfg); got != 5*time.Minute {
		t.Fatalf("enabled export interval = %s, want 5m", got)
	}

	bucket := proxy.NewBucket(10)
	p, err := proxy.ParseProxyLine("http://1.2.3.4:8080")
	if err != nil {
		t.Fatal(err)
	}
	p.MarkAlive(5 * time.Millisecond)
	bucket.Add(p)

	ctx, cancel := context.WithCancel(context.Background())
	logNoise := log.New(io.Discard, "", 0)
	startExportListServer(ctx, cfg, bucket, logNoise, &sync.WaitGroup{})

	client := &http.Client{Timeout: 2 * time.Second}
	var status int
	var body string
	waitUntil(t, 2*time.Second, func() bool {
		resp, err := client.Get("http://" + addr + "/?count=1&format=txt")
		if err != nil {
			return false
		}
		defer func() { _ = resp.Body.Close() }()
		b, err := io.ReadAll(resp.Body)
		if err != nil {
			return false
		}
		status, body = resp.StatusCode, string(b)
		return true
	}, "export listener")
	if status != http.StatusOK || !strings.Contains(body, "http://1.2.3.4:8080") {
		t.Fatalf("export response status=%d body=%q", status, body)
	}
	cancel()
	waitUntil(t, 2*time.Second, func() bool {
		c, err := net.DialTimeout("tcp", addr, 100*time.Millisecond)
		if err != nil {
			return true
		}
		_ = c.Close()
		return false
	}, "export listener shutdown")
	// Exercise the exposure warning branch too.
	warnExportExposure("0.0.0.0:8899")
}

// TestAdminShutdownAndHistory covers the admin lifecycle endpoints directly.
func TestAdminShutdownAndHistory(t *testing.T) {
	a, _, _ := newTestAdmin(t)
	status, body := doJSON(t, a, http.MethodGet, "/api/stats/history", "")
	if status != http.StatusOK {
		t.Fatalf("/api/stats/history status = %d", status)
	}
	if _, ok := body["samples"]; !ok {
		t.Fatalf("history response missing samples: %v", body)
	}

	if status, _ := doJSON(t, a, http.MethodPost, "/api/shutdown", ""); status != http.StatusServiceUnavailable {
		t.Fatalf("shutdown without procCancel status = %d, want 503", status)
	}

	var calls atomic.Int32
	a.procCancel = func() { calls.Add(1) }
	if status, _ := doJSON(t, a, http.MethodGet, "/api/shutdown", ""); status != http.StatusMethodNotAllowed {
		t.Fatalf("GET shutdown status = %d, want 405", status)
	}
	status, body = doJSON(t, a, http.MethodPost, "/api/shutdown", "")
	if status != http.StatusOK || body["ok"] != true {
		t.Fatalf("POST shutdown status=%d body=%v", status, body)
	}
	waitUntil(t, time.Second, func() bool { return calls.Load() == 1 }, "delayed procCancel")
}

// TestAdminWebSocketState covers the upgrade handler and the initial state
// frame, including client registration and removal.
func TestAdminWebSocketState(t *testing.T) {
	a, _, _ := newTestAdmin(t)
	srv := httptest.NewServer(a.routes())
	defer srv.Close()

	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/ws"
	ws, err := websocket.Dial(wsURL, "", srv.URL)
	if err != nil {
		t.Fatalf("websocket dial: %v", err)
	}
	_ = ws.SetDeadline(time.Now().Add(2 * time.Second))
	var raw string
	if err := websocket.Message.Receive(ws, &raw); err != nil {
		_ = ws.Close()
		t.Fatalf("receive initial state: %v", err)
	}
	var msg struct {
		Type   string                 `json:"type"`
		Health map[string]interface{} `json:"health"`
	}
	if err := json.Unmarshal([]byte(raw), &msg); err != nil {
		_ = ws.Close()
		t.Fatalf("state json: %v", err)
	}
	if msg.Type != "state" || msg.Health == nil {
		_ = ws.Close()
		t.Fatalf("initial ws message = %q", raw)
	}
	waitUntil(t, time.Second, func() bool { return a.ws.count() == 1 }, "ws client registration")
	_ = ws.Close()
	waitUntil(t, 2*time.Second, func() bool { return a.ws.count() == 0 }, "ws client removal")
}

// TestIsClosedWhenRemoved pins the hub's closed flag used by the writer loop.
func TestIsClosedWhenRemoved(t *testing.T) {
	a, _, _ := newTestAdmin(t)
	c := wsClient(t, a)
	if a.ws.isClosed(c) {
		t.Fatal("new client reported closed")
	}
	a.ws.remove(c)
	if !a.ws.isClosed(c) {
		t.Fatal("removed client reported open")
	}
}

// newWiringConfig writes a complete temp config (temp files and free loopback
// ports) and loads it through the real TOML loader so defaults are applied.
func newWiringConfig(t *testing.T) (*proxy.Config, *httptest.Server) {
	t.Helper()
	dir := t.TempDir()
	selfSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("9.9.9.9"))
	}))
	t.Cleanup(selfSrv.Close)

	httpAddr := freeAddr(t)
	httpsAddr := freeAddr(t)
	adminAddr := freeAddr(t)
	socksAddr := freeAddr(t)

	sites := filepath.Join(dir, "sites.txt")
	regex := filepath.Join(dir, "regexp.txt")
	checkers := filepath.Join(dir, "checkers.toml")
	writeFile(t, sites, "# no sources in the wiring test\n")
	writeFile(t, regex, "# universal patterns are built in\n")
	writeFile(t, checkers, "[[tests]]\nname = \"local\"\nurl = \"https://example.invalid/\"\nmust_contain = [\"Example\"]\n")

	q := func(p string) string { return strconv.Quote(filepath.ToSlash(p)) }
	cfgText := fmt.Sprintf(`
[server]
listen = %s
listen_https = %s
admin_listen = %s
admin_token = "wiring-test-token"
shutdown_timeout = "750ms"

[socks5]
enabled = true
listen = %s

[checker]
self_ip_urls = [%s]
tests_file = %s
workers = 1
channel_size = 16
tls_probe_host = "off"

[collector]
sites_file = %s
regex_file = %s
state_file = %s
cycle_sleep = "1h"
site_cooldown = "1h"

[storage]
queue_file = %s
good_file = %s
proven_file = %s
candidates_file = %s
debug_proxies_file = %s
save_interval = "20ms"
revalidate_interval = "1h"

[logging]
dir = %s

[export]
enabled = false
`,
		q(httpAddr), q(httpsAddr), q(adminAddr), q(socksAddr),
		q(selfSrv.URL), q(checkers),
		q(sites), q(regex), q(filepath.Join(dir, "sites.idx")),
		q(filepath.Join(dir, "queue.lst")),
		q(filepath.Join(dir, "good.lst")),
		q(filepath.Join(dir, "proven.idx")),
		q(filepath.Join(dir, "cands.lst")),
		q(filepath.Join(dir, "debug.lst")),
		q(filepath.Join(dir, "logs")),
	)
	cfgPath := filepath.Join(dir, "config.toml")
	writeFile(t, cfgPath, cfgText)
	cfg, err := proxy.LoadConfig(cfgPath)
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	return cfg, selfSrv
}

// TestRunServiceWiring drives the complete service wiring against loopback
// temp ports: pipeline, supervised workers, HTTP/HTTPS/SOCKS fronts, admin
// listener with token gate, export-disabled path, background loops and the
// graceful shutdown path. The queue is deliberately empty, so no upstream
// dial or check ever leaves the machine.
func TestRunServiceWiring(t *testing.T) {
	oldLog := log.Writer()
	t.Cleanup(func() { log.SetOutput(oldLog) })
	proxy.Stats.Reset()
	t.Cleanup(proxy.Stats.Reset)

	cfg, _ := newWiringConfig(t)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		if err := runService(ctx, cancel, cfg); err != nil {
			t.Errorf("runService: %v", err)
		}
	}()
	stopped := false
	t.Cleanup(func() {
		if stopped {
			return
		}
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
		}
	})

	httpClient := &http.Client{Timeout: 500 * time.Millisecond}
	healthURL := "http://" + cfg.Server.AdminListen + "/health"
	var healthStatus int
	waitUntil(t, 5*time.Second, func() bool {
		resp, err := httpClient.Get(healthURL)
		if err != nil {
			return false
		}
		_ = resp.Body.Close()
		healthStatus = resp.StatusCode
		return true
	}, "admin /health")
	if healthStatus != http.StatusOK {
		t.Fatalf("/health status = %d, want 200", healthStatus)
	}

	// The token gate protects data endpoints; /health stays public.
	resp, err := httpClient.Get("http://" + cfg.Server.AdminListen + "/api/metrics")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("/api/metrics without token status = %d, want 401", resp.StatusCode)
	}
	req, err := http.NewRequest(http.MethodGet, "http://"+cfg.Server.AdminListen+"/api/metrics", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+cfg.Server.AdminToken)
	resp, err = httpClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	metricsBody, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("/api/metrics with token status = %d", resp.StatusCode)
	}
	for _, key := range []string{"fresh_checks_total", "reprobe_checks_total", "cert_alerts_total"} {
		if !strings.Contains(string(metricsBody), key) {
			t.Errorf("metrics missing %s", key)
		}
	}

	readyResp, err := httpClient.Get("http://" + cfg.Server.AdminListen + "/ready")
	if err != nil {
		t.Fatal(err)
	}
	_ = readyResp.Body.Close()
	if readyResp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("/ready on empty queue status = %d, want 503", readyResp.StatusCode)
	}

	// HTTP front: the empty queue never gets dialed because the destination
	// ACL rejects the loopback target with 403.
	httpProxyURL, err := url.Parse("http://" + cfg.Server.Listen)
	if err != nil {
		t.Fatal(err)
	}
	front := &http.Client{
		Timeout:   2 * time.Second,
		Transport: &http.Transport{Proxy: http.ProxyURL(httpProxyURL)},
	}
	resp, err = front.Get("http://127.0.0.1:1/")
	if err != nil {
		t.Fatalf("HTTP front request: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("HTTP front denied target status = %d, want 403", resp.StatusCode)
	}

	// HTTPS front: generated self-signed certificate, same ACL response.
	httpsProxyURL, err := url.Parse("https://" + cfg.Server.ListenHTTPS)
	if err != nil {
		t.Fatal(err)
	}
	tlsFront := &http.Client{
		Timeout: 2 * time.Second,
		Transport: &http.Transport{
			Proxy:           http.ProxyURL(httpsProxyURL),
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, // #nosec G402 -- test client speaks to the generated self-signed front cert
		},
	}
	resp, err = tlsFront.Get("http://127.0.0.1:1/")
	if err != nil {
		t.Fatalf("HTTPS front request: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("HTTPS front denied target status = %d, want 403", resp.StatusCode)
	}

	// SOCKS5 front: greeting then a denied CONNECT gets the RFC ruleset reply.
	var conn net.Conn
	waitUntil(t, 2*time.Second, func() bool {
		c, err := net.DialTimeout("tcp", cfg.Socks5.Listen, 200*time.Millisecond)
		if err != nil {
			return false
		}
		conn = c
		return true
	}, "SOCKS5 listener")
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		t.Fatal(err)
	}
	var greet [2]byte
	if _, err := io.ReadFull(conn, greet[:]); err != nil {
		t.Fatalf("SOCKS5 greeting: %v", err)
	}
	if greet != [2]byte{0x05, 0x00} {
		t.Fatalf("SOCKS5 greeting reply = %v, want [5 0]", greet)
	}
	connectReq := []byte{0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, 0, 1}
	if _, err := conn.Write(connectReq); err != nil {
		t.Fatal(err)
	}
	var reply [10]byte
	if _, err := io.ReadFull(conn, reply[:]); err != nil {
		t.Fatalf("SOCKS5 connect reply: %v", err)
	}
	if reply[1] != 0x02 {
		t.Fatalf("SOCKS5 denied CONNECT reply code = %d, want 2", reply[1])
	}
	_ = conn.Close()

	cancel()
	select {
	case <-done:
		stopped = true
	case <-time.After(5 * time.Second):
		t.Fatal("runService did not shut down within 5s")
	}
}

// TestBeatTrackerAndExposureHelpers covers the beat tracker goroutine start
// and the remaining small helpers not reached through the full wiring test.
func TestBeatTrackerAndExposureHelpers(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	b := newBeats()
	startBeatTracker(ctx, b)
	cancel()

	warnFrontExposure(&proxy.Config{Server: proxy.ServerConfig{Listen: "0.0.0.0:8888"}, Socks5: proxy.Socks5Config{Enabled: true, Listen: "0.0.0.0:1080"}})
	warnAdminExposure("0.0.0.0:9090", "")
	if !loopbackAddr("127.0.0.1:9090") || loopbackAddr("0.0.0.0:9090") {
		t.Fatal("loopbackAddr misclassified addresses")
	}

	// sameHost: authorities compare including the port; an omitted port is the
	// scheme default (80/443), and hostnames fold case like net/http.
	if !sameHost("https", "example.com", "https", "example.com:443") || !sameHost("http", "example.com:80", "http", "example.com") {
		t.Error("sameHost rejected same host with default-port spellings")
	}
	if sameHost("http", "example.com:8080", "http", "example.com:9090") || sameHost("http", "a.example", "http", "b.example") {
		t.Error("sameHost accepted different ports or hosts")
	}

	// The nested-layout wrapper logs when cwd is a subdirectory of a checkout.
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	sub := filepath.Join(root, "main")
	writeFile(t, filepath.Join(sub, ".keep"), "")
	t.Chdir(sub)
	warnNestedLayout()

	// The WS notifier with no audience drops pending work and returns.
	a, _, _ := newTestAdmin(t)
	a.ws.requestNotify()
	a.notifyWSChangedSafe()

	// ctxRoundTripper delegates to the wrapped transport.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()
	req, err := http.NewRequest(http.MethodGet, srv.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := (&ctxRoundTripper{rt: http.DefaultTransport}).RoundTrip(req, nil)
	if err != nil {
		t.Fatalf("ctxRoundTripper.RoundTrip: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("RoundTrip status = %d", resp.StatusCode)
	}

	// warnRevalCapacity: quiet when capacity fits or inputs are unset, loud
	// when the warm tier exceeds one interval's reach.
	bucket := proxy.NewBucket(10)
	for _, line := range []string{"http://1.1.1.1:8080", "http://2.2.2.2:8080"} {
		p, err := proxy.ParseProxyLine(line)
		if err != nil {
			t.Fatal(err)
		}
		p.MarkServeOK(time.Millisecond)
		bucket.Add(p)
		bucket.Promote(p)
	}
	cfg := &proxy.Config{}
	warnRevalCapacity(cfg, bucket) // zero knobs: no-op
	cfg.Server.PickFreshWindow = proxy.Duration{Duration: 10 * time.Minute}
	cfg.Storage.RevalidateInterval = proxy.Duration{Duration: 10 * time.Minute}
	cfg.Storage.RevalidateMaxPerPass = 1
	warnRevalCapacity(cfg, bucket) // warm 2 > capacity 1: logs
	warnRevalCapacity(cfg, nil)    // nil bucket: no-op
}

// TestRunCLI drives Run itself through a re-executed test binary: -version and
// -check return without starting listeners, and a missing config exits non-zero
// through log.Fatalf.
func TestRunCLI(t *testing.T) {
	if os.Getenv("PROTATOR_RUN_HELPER") == "1" {
		switch os.Getenv("PROTATOR_RUN_MODE") {
		case "version":
			os.Args = []string{"protator", "-version"}
		case "check":
			os.Args = []string{"protator", "-config", os.Getenv("PROTATOR_RUN_CONFIG"), "-check"}
		}
		Run()
		return
	}
	cfg, _ := newWiringConfig(t)
	run := func(mode, cfgPath string) (string, error) {
		cmd := exec.Command(os.Args[0], "-test.run=^TestRunCLI$")
		cmd.Env = append(os.Environ(), "PROTATOR_RUN_HELPER=1", "PROTATOR_RUN_MODE="+mode)
		if cfgPath != "" {
			cmd.Env = append(cmd.Env, "PROTATOR_RUN_CONFIG="+cfgPath)
		}
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	if out, err := run("version", ""); err != nil || !strings.Contains(out, "protator "+protatorVersion) {
		t.Fatalf("Run -version: %v\n%s", err, out)
	}
	if out, err := run("check", cfg.Path()); err != nil || !strings.Contains(out, "config OK") {
		t.Fatalf("Run -check valid: %v\n%s", err, out)
	}
	if out, err := run("check", filepath.Join(t.TempDir(), "missing.toml")); err == nil || !strings.Contains(out, "config:") {
		t.Fatalf("Run -check missing: err=%v out=%s", err, out)
	}
}
