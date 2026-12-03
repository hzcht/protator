package proxy

import (
	"bufio"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// startDropConnectProxy is like startTestConnectProxy but establishes the
// tunnel (200) and then immediately kills it: a proxy that dials fine and
// never answers the request — the "response-level" failure class.
func startDropConnectProxy(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go handleTestConnectDrop(c)
		}
	}()
	return ln.Addr().String()
}

func handleTestConnectDrop(client net.Conn) {
	defer func() { _ = client.Close() }()
	br := bufio.NewReader(client)
	if _, err := br.ReadString('\n'); err != nil {
		return
	}
	for {
		h, err := br.ReadString('\n')
		if err != nil || h == "\r\n" || h == "\n" {
			break
		}
	}
	if _, err := client.Write([]byte("HTTP/1.1 200 Connection established\r\n\r\n")); err != nil {
		return
	}
	time.Sleep(100 * time.Millisecond) // let the client commit its request bytes
}

// startStaticConnectProxy runs a CONNECT proxy that ignores the requested
// target and tunnels every connection to a fixed upstream. Used to pin which
// far target each proxy visits, so failover outcomes are deterministic.
func startStaticConnectProxy(t *testing.T, upstream string) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(client net.Conn) {
				handleTestConnectStatic(client, upstream)
			}(c)
		}
	}()
	return ln.Addr().String()
}

func handleTestConnectStatic(client net.Conn, upstream string) {
	br := bufio.NewReader(client)
	if _, err := br.ReadString('\n'); err != nil {
		_ = client.Close()
		return
	}
	for {
		h, err := br.ReadString('\n')
		if err != nil || h == "\r\n" || h == "\n" {
			break
		}
	}
	up, err := net.DialTimeout("tcp", upstream, 5*time.Second)
	if err != nil {
		_, _ = client.Write([]byte("HTTP/1.1 502 Bad Gateway\r\n\r\n"))
		_ = client.Close()
		return
	}
	defer func() { _ = up.Close() }()
	defer func() { _ = client.Close() }()
	if _, err := client.Write([]byte("HTTP/1.1 200 Connection established\r\n\r\n")); err != nil {
		return
	}
	// Mirror production pipe(): a clean client EOF is a half-close —
	// propagate the FIN so the far side can finish its response. Only a
	// copy error tears the upstream down wholesale. Without the split, a
	// client that request/half-closes/reads never gets its response
	// through this helper (and the earlier full-close version also leaked
	// the upstream conn when the client vanished mid-response).
	go func() {
		if _, err := io.Copy(up, br); err == nil {
			if cw, ok := up.(interface{ CloseWrite() error }); ok {
				_ = cw.CloseWrite()
				return
			}
		}
		_ = up.Close()
	}()
	_, _ = io.Copy(client, up)
}

func mustProxy(t *testing.T, line string) *Proxy {
	t.Helper()
	p, err := ParseProxyLine(line)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func testServerConfig(retries, maxFails int) *Config {
	cfg := &Config{}
	cfg.Server.ServeRetries = retries
	cfg.Server.ServeMaxFails = maxFails
	cfg.Server.PickProbes = 2
	cfg.Server.DialTimeout = Duration{2 * time.Second}
	cfg.Server.TLSHandshake = Duration{2 * time.Second}
	cfg.Server.ResponseHeader = Duration{2 * time.Second}
	cfg.Server.MaxIdleConns = 16
	cfg.Server.IdleConnTimeout = Duration{30 * time.Second}
	cfg.Server.ServePinTTL = Duration{time.Minute}
	cfg.Server.ServePinMax = 16
	return cfg
}

// TestProxyTransportRetriesAfterNoResponse verifies the full serving chain:
// a proxy that answers CONNECT but kills the tunnel before any HTTP response
// is charged at the response level, evicted after serve_max_fails, its pin
// dropped, and the request transparently re-served through a healthy proxy.
func TestProxyTransportRetriesAfterNoResponse(t *testing.T) {
	var hits int64
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&hits, 1)
		_, _ = w.Write([]byte("content-A"))
	}))
	defer target.Close()

	pBad := mustProxy(t, "http://"+startDropConnectProxy(t))
	pGood := mustProxy(t, "http://"+startTestConnectProxy(t))
	b := NewBucket(16)
	if !b.Add(pBad) || !b.Add(pGood) {
		t.Fatal("bucket add")
	}

	cfg := testServerConfig(2, 1)
	fwd := NewForwardDialer(b, cfg)
	pt := NewProxyTransport(cfg, fwd)
	defer pt.base.(*http.Transport).CloseIdleConnections()
	fwd.pins.Set("k", pBad) // force the dying proxy first

	req, err := http.NewRequest("GET", target.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	req = req.WithContext(WithConnKey(req.Context(), "k"))

	resp, err := pt.RoundTrip(req)
	if err != nil {
		t.Fatalf("RoundTrip: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if string(body) != "content-A" {
		t.Fatalf("body = %q", body)
	}
	if atomic.LoadInt64(&hits) != 1 {
		t.Fatalf("target hits = %d, want 1", hits)
	}
	if pBad.ConsecFails() != 1 {
		t.Fatalf("bad proxy fails = %d, want 1", pBad.ConsecFails())
	}
	if pBad.InFlight() != 0 {
		t.Fatalf("bad proxy in-flight leaked: %d", pBad.InFlight())
	}
	if pGood.ConsecFails() != 0 {
		t.Fatalf("good proxy was marked failed")
	}
	if b.Len() != 1 {
		t.Fatalf("bucket len = %d, want 1 (bad proxy evicted)", b.Len())
	}
	if got := fwd.pins.Get("k"); got != pGood {
		t.Fatal("pin must remap to the healthy proxy after failover")
	}
}

// TestProxyTransportInterstitialRetry verifies the block-page detector: a pin
// pinned to a proxy whose exit targets serve an interstitial page gets remapped
// and the request is re-served through another proxy (the block page comes from
// the far target based on the caller's IP, so the retry needs a different
// exit). The proxies here tunnel to *fixed* upstreams for determinism.
func TestProxyTransportInterstitialRetry(t *testing.T) {
	var blockHits int64
	blockSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&blockHits, 1)
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<html><title>Human verification</title><p>captcha required</p></html>"))
	}))
	defer blockSrv.Close()
	var goodHits int64
	goodSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&goodHits, 1)
		_, _ = w.Write([]byte("content-B"))
	}))
	defer goodSrv.Close()

	pBlock := mustProxy(t, "http://"+startStaticConnectProxy(t, blockSrv.Listener.Addr().String()))
	pGood := mustProxy(t, "http://"+startStaticConnectProxy(t, goodSrv.Listener.Addr().String()))
	b := NewBucket(16)
	b.Add(pGood) // pBlock lives only behind the pin, not in the pool

	cfg := testServerConfig(2, 3)
	cfg.Server.ServeBlockDetect = true
	cfg.Server.ServeBlockMaxBytes = 4096
	fwd := NewForwardDialer(b, cfg)
	pt := NewProxyTransport(cfg, fwd)
	defer pt.base.(*http.Transport).CloseIdleConnections()
	fwd.pins.Set("k2", pBlock)

	req, err := http.NewRequest("GET", "http://example.com/", nil)
	if err != nil {
		t.Fatal(err)
	}
	req = req.WithContext(WithConnKey(req.Context(), "k2"))

	resp, err := pt.RoundTrip(req)
	if err != nil {
		t.Fatalf("RoundTrip: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if string(body) != "content-B" {
		t.Fatalf("body = %q, want content-B (did not fail over)", body)
	}
	if atomic.LoadInt64(&blockHits) != 1 {
		t.Fatalf("block server hits = %d, want 1", blockHits)
	}
	if atomic.LoadInt64(&goodHits) != 1 {
		t.Fatalf("good server hits = %d, want 1", goodHits)
	}
	if pBlock.ConsecFails() != 0 {
		t.Fatalf("block page must not count as a health failure")
	}
	if got := fwd.pins.Get("k2"); got != pGood {
		t.Fatal("pin must remap to the healthy proxy after a block page")
	}
	if b.Len() != 1 {
		t.Fatalf("bucket len = %d, want 1", b.Len())
	}
}

// TestProxyTransportInterstitialNoAlternative verifies that when the block
// detector fires and no other proxy helps, the final block page is returned
// as-is (upstream content, not an artificial error).
func TestProxyTransportInterstitialNoAlternative(t *testing.T) {
	var blockHits int64
	blockSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&blockHits, 1)
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<p>access denied by capture.captcha.ui</p>"))
	}))
	defer blockSrv.Close()

	p := mustProxy(t, "http://"+startTestConnectProxy(t))
	b := NewBucket(16)
	b.Add(p)

	cfg := testServerConfig(2, 3)
	cfg.Server.ServeBlockDetect = true
	fwd := NewForwardDialer(b, cfg)
	pt := NewProxyTransport(cfg, fwd)
	defer pt.base.(*http.Transport).CloseIdleConnections()

	req, _ := http.NewRequest("GET", blockSrv.URL, nil)
	resp, err := pt.RoundTrip(req)
	if err != nil {
		t.Fatalf("RoundTrip: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if !strings.Contains(string(body), "captcha") {
		t.Fatalf("block page not returned as-is: %q", body)
	}
	if atomic.LoadInt64(&blockHits) != 2 {
		t.Fatalf("block hits = %d, want 2 (first + one retry)", blockHits)
	}
	if p.ConsecFails() != 0 {
		t.Fatalf("block page must not count as a health failure")
	}
}

// TestProxyTransportInterstitialFinalGetsNoCredit verifies the no-alternative
// block-page case settles neutrally: the page is returned as-is, but the proxy
// that served it must not earn proof-of-life — crediting burned IPs with
// MarkServeOK is how they entrenched themselves in the hot tail, and the
// picker samples the tail first.
func TestProxyTransportInterstitialFinalGetsNoCredit(t *testing.T) {
	blockSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<p>access denied by capture.captcha.ui</p>"))
	}))
	defer blockSrv.Close()

	p := mustProxy(t, "http://"+startTestConnectProxy(t))
	b := NewBucket(16)
	b.Add(p)

	cfg := testServerConfig(2, 3)
	cfg.Server.ServeBlockDetect = true
	fwd := NewForwardDialer(b, cfg)
	pt := NewProxyTransport(cfg, fwd)
	defer pt.base.(*http.Transport).CloseIdleConnections()

	req, _ := http.NewRequest("GET", blockSrv.URL, nil)
	resp, err := pt.RoundTrip(req)
	if err != nil {
		t.Fatalf("RoundTrip: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if !strings.Contains(string(body), "captcha") {
		t.Fatalf("block page not returned as-is: %q", body)
	}
	if p.OKTotal() != 0 {
		t.Fatalf("proxy earned %d successes for serving a block page", p.OKTotal())
	}
	if !p.LastServed().IsZero() {
		t.Fatalf("proxy stamped lastOK for serving a block page")
	}
	if b.HotLen() != 0 {
		t.Fatalf("hot tail = %d, want 0 (block page is not proof of life)", b.HotLen())
	}
	if p.ConsecFails() != 0 {
		t.Fatalf("block page must not count as a health failure either")
	}
}

// TestProxyTransportChargesDeviceJunk verifies that a proxy whose far target
// answers with a tiny 400 (a Plex/UPnP/device, not a forwarding proxy — the
// class that swamped the live pool: it always "works" so it was never evicted)
// is charged as a serving failure, evicted after serve_max_fails, its pin
// dropped, and the request transparently re-served through a healthy proxy.
func TestProxyTransportChargesDeviceJunk(t *testing.T) {
	var junkHits int64
	junkSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&junkHits, 1)
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte("Bad Request"))
	}))
	defer junkSrv.Close()
	var goodHits int64
	goodSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&goodHits, 1)
		_, _ = w.Write([]byte("content-C"))
	}))
	defer goodSrv.Close()

	pJunk := mustProxy(t, "http://"+startStaticConnectProxy(t, junkSrv.Listener.Addr().String()))
	pGood := mustProxy(t, "http://"+startStaticConnectProxy(t, goodSrv.Listener.Addr().String()))
	b := NewBucket(16)
	b.Add(pGood) // pJunk lives only behind the pin, not in the pool

	cfg := testServerConfig(2, 1)
	cfg.Server.ServeBlockDetect = true
	fwd := NewForwardDialer(b, cfg)
	pt := NewProxyTransport(cfg, fwd)
	defer pt.base.(*http.Transport).CloseIdleConnections()
	fwd.pins.Set("k3", pJunk)

	req, err := http.NewRequest("GET", "http://example.com/", nil)
	if err != nil {
		t.Fatal(err)
	}
	req = req.WithContext(WithConnKey(req.Context(), "k3"))

	resp, err := pt.RoundTrip(req)
	if err != nil {
		t.Fatalf("RoundTrip: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if string(body) != "content-C" {
		t.Fatalf("body = %q, want content-C (did not fail over)", body)
	}
	if atomic.LoadInt64(&junkHits) != 1 {
		t.Fatalf("junk server hits = %d, want 1", junkHits)
	}
	if atomic.LoadInt64(&goodHits) != 1 {
		t.Fatalf("good server hits = %d, want 1", goodHits)
	}
	if pJunk.ConsecFails() != 1 {
		t.Fatalf("junk proxy fails = %d, want 1", pJunk.ConsecFails())
	}
	if pGood.ConsecFails() != 0 {
		t.Fatalf("good proxy was marked failed")
	}
	if b.Len() != 1 {
		t.Fatalf("bucket len = %d, want 1 (junk proxy evicted)", b.Len())
	}
	if got := fwd.pins.Get("k3"); got != pGood {
		t.Fatal("pin must remap to the healthy proxy after junk failover")
	}
}

// TestProxyTransportDeviceJunkNoAlternative verifies the no-alternative case:
// when every proxy answers with device junk, the last junk response is returned
// as-is (upstream content, not an artificial error) and each junk proxy was
// charged.
func TestProxyTransportDeviceJunkNoAlternative(t *testing.T) {
	var junkHits int64
	junkSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&junkHits, 1)
		w.WriteHeader(http.StatusNotImplemented)
		_, _ = w.Write([]byte("501 method not implemented"))
	}))
	defer junkSrv.Close()

	p := mustProxy(t, "http://"+startStaticConnectProxy(t, junkSrv.Listener.Addr().String()))
	b := NewBucket(16)
	b.Add(p)

	cfg := testServerConfig(2, 3)
	cfg.Server.ServeBlockDetect = true
	fwd := NewForwardDialer(b, cfg)
	pt := NewProxyTransport(cfg, fwd)
	defer pt.base.(*http.Transport).CloseIdleConnections()

	req, _ := http.NewRequest("GET", "http://example.com/", nil)
	resp, err := pt.RoundTrip(req)
	if err != nil {
		t.Fatalf("RoundTrip: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if !strings.Contains(string(body), "501") {
		t.Fatalf("junk response not returned as-is: %q", body)
	}
	if atomic.LoadInt64(&junkHits) != 2 {
		t.Fatalf("junk hits = %d, want 2 (first + one retry)", junkHits)
	}
	if p.ConsecFails() != 2 {
		t.Fatalf("junk proxy fails = %d, want 2 (charged on every retried pick)", p.ConsecFails())
	}
}

type stubRoundTrip struct {
	responses []struct {
		resp *http.Response
		err  error
	}
	calls int
}

func (s *stubRoundTrip) RoundTrip(req *http.Request) (*http.Response, error) {
	i := s.calls
	s.calls++
	if i < len(s.responses) {
		return s.responses[i].resp, s.responses[i].err
	}
	return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("ok")), ContentLength: 2}, nil
}

// TestProxyTransportNoRetryWhenUnattributable verifies that a transport-level
// failure with no proxy attribution (no dial ever happened) is not retried.
func TestProxyTransportNoRetryWhenUnattributable(t *testing.T) {
	p := mustProxy(t, "http://127.0.0.1:1")
	b := NewBucket(16)
	b.Add(p)

	cfg := testServerConfig(3, 1)
	fwd := NewForwardDialer(b, cfg)
	pt := NewProxyTransport(cfg, fwd)
	stub := &stubRoundTrip{responses: []struct {
		resp *http.Response
		err  error
	}{{err: errors.New("boom before dial")}}}
	pt.base = stub

	req, _ := http.NewRequest("GET", "http://example.com/", nil)
	resp, err := pt.RoundTrip(req)
	if err == nil {
		t.Fatal("expected error")
	}
	if resp != nil {
		_ = resp.Body.Close()
	}
	if stub.calls != 1 {
		t.Fatalf("base called %d times, want 1 (no retry without attribution)", stub.calls)
	}
	if p.ConsecFails() != 0 {
		t.Fatalf("proxy must not be marked failed")
	}
}

func sr(status int, ct, body string) *http.Response {
	return &http.Response{
		StatusCode:    status,
		Header:        http.Header{"Content-Type": []string{ct}},
		Body:          io.NopCloser(strings.NewReader(body)),
		ContentLength: int64(len(body)),
	}
}
