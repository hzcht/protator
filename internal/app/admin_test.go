package app

import (
	"crypto/tls"
	"encoding/json"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hzcht/protator/proxy"
)

func newTestAdmin(t *testing.T) (*admin, *proxy.Bucket, string) {
	t.Helper()
	return newTestAdminBucket(t, 100)
}

// newTestAdminBucket is newTestAdmin with a queue cap the test controls: the
// default is sized for a few entries, and a test that must hit a render cap
// brings a bigger bucket.
func newTestAdminBucket(t *testing.T, max int) (*admin, *proxy.Bucket, string) {
	t.Helper()
	bucket := proxy.NewBucket(max)
	cfg := &proxy.Config{}
	cfg.Collector.SitesFile = filepath.Join(t.TempDir(), "sites.txt")
	if err := os.WriteFile(cfg.Collector.SitesFile, []byte(
		"# curated sources\nhttps://a.example/list.txt\n\nhttps://b.example/list.txt\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	pool := proxy.NewCandidatePool(filepath.Join(t.TempDir(), "pool.lst"), 1<<20, 10)
	t.Cleanup(func() { pool.Close() })
	cfg.Collector.SiteMaxFails = 2
	cfg.Collector.SiteCooldown = proxy.Duration{Duration: 10 * time.Minute}
	// These tests share one httptest peer address across dozens of mutating
	// calls; the production default would (correctly) throttle them. The
	// limiter itself is covered in adminrate_test.go.
	cfg.Server.AdminRatePerMinute = 100000
	a := &admin{cfg: cfg, bucket: bucket, pool: pool, started: time.Now(), ws: newWSHub(), cfgPath: "config/config.toml"}
	return a, bucket, cfg.Collector.SitesFile
}

// call runs a request through the real mux, so routing is covered too.
func (c *adminCall) do(t *testing.T) *httptest.ResponseRecorder {
	t.Helper()
	var body io.Reader
	if c.body != "" {
		body = strings.NewReader(c.body)
	}
	req := httptest.NewRequest(c.method, c.target, body)
	rec := httptest.NewRecorder()
	c.a.routes().ServeHTTP(rec, req)
	return rec
}

type adminCall struct {
	a      *admin
	method string
	target string
	body   string
}

func (a *admin) call(method, target, body string) *adminCall {
	return &adminCall{a: a, method: method, target: target, body: body}
}

// doJSON asserts a JSON response and decodes it.
func doJSON(t *testing.T, a *admin, method, target, body string) (int, map[string]interface{}) {
	t.Helper()
	rec := a.call(method, target, body).do(t)
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Fatalf("%s %s: content-type %q, body %s", method, target, ct, rec.Body.String())
	}
	var out map[string]interface{}
	if rec.Body.Len() > 0 {
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("%s %s: bad json: %v\n%s", method, target, err, rec.Body.String())
		}
	}
	return rec.Code, out
}

func TestAdminHealthAndReady(t *testing.T) {
	a, _, _ := newTestAdmin(t)
	status, body := doJSON(t, a, http.MethodGet, "/health", "")
	if status != 200 {
		t.Fatalf("/health status %d", status)
	}
	if body["queue_live"].(float64) != 0 {
		t.Fatalf("queue_live = %v", body["queue_live"])
	}
	// An empty queue must report not-ready so a supervisor can act on it.
	if status, _ := doJSON(t, a, http.MethodGet, "/ready", ""); status != http.StatusServiceUnavailable {
		t.Fatalf("/ready status %d, want 503", status)
	}
	// An entry with no proof of life must NOT make the queue ready: a queue of
	// seeded-but-unverified addresses answers "is anything in the queue" with
	// yes while every dial fails. Proof (a served response or a passed check)
	// is what flips it.
	a.bucket.Add(&proxy.Proxy{Schema: "http", Host: "1.2.3.4", Port: 8080})
	if status, _ := doJSON(t, a, http.MethodGet, "/ready", ""); status != http.StatusServiceUnavailable {
		t.Fatalf("/ready status %d after adding an unproven proxy, want 503", status)
	}
	proven, _ := proxy.ParseProxyLine("http://5.6.7.8:8080")
	proven.MarkServeOK(time.Second)
	a.bucket.Add(proven)
	a.bucket.Promote(proven)
	if status, _ := doJSON(t, a, http.MethodGet, "/ready", ""); status != 200 {
		t.Fatalf("/ready status %d, want 200", status)
	}
}

func TestAdminIndexAndAssets(t *testing.T) {
	a, _, _ := newTestAdmin(t)
	rec := a.call(http.MethodGet, "/", "").do(t)
	if rec.Code != 200 {
		t.Fatalf("/ status %d", rec.Code)
	}
	body := rec.Body.String()
	for _, want := range []string{"protator", "Live proxies", "Sources", "sites.txt", "Logs", "shutdown", "siteUrls", "logTail", "beats"} {
		if !strings.Contains(body, want) {
			t.Errorf("index page missing %q", want)
		}
	}
	if rec := a.call(http.MethodGet, "/static/admin.css", "").do(t); rec.Code != 200 ||
		!strings.HasPrefix(rec.Header().Get("Content-Type"), "text/css") {
		t.Errorf("css: status %d type %q", rec.Code, rec.Header().Get("Content-Type"))
	}
	if rec := a.call(http.MethodGet, "/static/admin.js", "").do(t); rec.Code != 200 ||
		!strings.HasPrefix(rec.Header().Get("Content-Type"), "application/javascript") {
		t.Errorf("js: status %d type %q", rec.Code, rec.Header().Get("Content-Type"))
	} else {
		js := rec.Body.String()
		for _, want := range []string{"renderTiles", "loadLogs", "dropButton", "rateSeries", "siteUrls"} {
			if !strings.Contains(js, want) {
				t.Errorf("admin.js missing %q", want)
			}
		}
	}
	if rec := a.call(http.MethodGet, "/nope", "").do(t); rec.Code != 404 {
		t.Errorf("unknown path: status %d, want 404", rec.Code)
	}
}

// The whole reason for mixedListener: the same port has to answer a plaintext
// request and a TLS one, so a browser pointed at https:// does not get
// ERR_SSL_RECORD_TOO_LONG.
func TestMixedListenerServesHTTPAndHTTPS(t *testing.T) {
	a, _, _ := newTestAdmin(t)
	cert, err := proxy.LoadOrCreateTLS("", "")
	if err != nil {
		t.Fatal(err)
	}
	ln, err := listenMixed("127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12,
	})
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: a.routes(), ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = srv.Serve(ln) }()
	defer func() { _ = srv.Close() }()

	addr := ln.Addr().String()
	client := &http.Client{Timeout: 5 * time.Second}
	plain, err := client.Get("http://" + addr + "/health")
	if err != nil {
		t.Fatalf("plain http on the mixed port: %v", err)
	}
	if b := readBody(t, plain); !strings.Contains(b, "queue_live") {
		t.Errorf("plain request body = %q", b)
	}

	// InsecureSkipVerify: the listener uses a generated self-signed cert, the
	// same one the proxy front-end already uses.
	tlsClient := &http.Client{
		Timeout:   5 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}},
	}
	secure, err := tlsClient.Get("https://" + addr + "/health")
	if err != nil {
		t.Fatalf("https on the mixed port: %v", err)
	}
	if b := readBody(t, secure); !strings.Contains(b, `"tls":true`) {
		t.Errorf("tls request body = %q, want tls=true", b)
	}
}

// A connection that dies before sending its first byte must not wedge the
// accept loop for everyone else.
func TestMixedListenerSurvivesSilentClient(t *testing.T) {
	a, _, _ := newTestAdmin(t)
	ln, err := listenMixed("127.0.0.1:0", nil)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: a.routes(), ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = srv.Serve(ln) }()
	defer func() { _ = srv.Close() }()

	stalled, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	_ = stalled.Close() // connected, then gone without a byte

	resp, err := (&http.Client{Timeout: 5 * time.Second}).Get("http://" + ln.Addr().String() + "/health")
	if err != nil {
		t.Fatalf("after a silent client: %v", err)
	}
	if b := readBody(t, resp); !strings.Contains(b, "queue_live") {
		t.Errorf("body = %q", b)
	}
}

// The admin mixed port takes TLS handshakes; without the dampener on ErrorLog
// every failed handshake (untrusted self-signed cert, scanners, wrong scheme)
// lands raw in stderr — the flood this guards against.
func TestAdminServerUsesNoiseDampener(t *testing.T) {
	a, _, _ := newTestAdmin(t)
	lg := log.New(io.Discard, "", 0)
	if srv := newAdminServer(a, lg); srv.ErrorLog != lg {
		t.Fatal("admin server bypasses the noise dampener")
	}
}

func readBody(t *testing.T, resp *http.Response) string {
	t.Helper()
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	return string(b)
}

// --- metrics -------------------------------------------------------------
