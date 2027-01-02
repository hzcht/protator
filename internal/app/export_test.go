package app

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/hzcht/protator/proxy"
)

// exportTestSnapshot builds a fixed three-row snapshot: one plain http, one
// socks5, one credentialed (the credential line must ride ParseProxyLine —
// the canonical constructor — so the raw percent-encoded auth survives into
// the rendered URL).
func exportTestSnapshot(t *testing.T) *exportSnapshot {
	t.Helper()
	credentialed, err := proxy.ParseProxyLine("http://user:pass@9.9.9.9:8080")
	if err != nil {
		t.Fatalf("ParseProxyLine: %v", err)
	}
	return &exportSnapshot{list: []*proxy.Proxy{
		{Schema: "http", Host: "1.1.1.1", Port: 8080},
		{Schema: "socks5", Host: "2.2.2.2", Port: 1080},
		credentialed,
	}, built: time.Now()}
}

func TestExportHandler(t *testing.T) {
	svc := &exportService{listSize: 100}
	svc.snap.Store(exportTestSnapshot(t))

	const txtAll = "http://1.1.1.1:8080\nsocks5://2.2.2.2:1080\nhttp://user:pass@9.9.9.9:8080\n"
	const jsonAll = `[{"url":"http://1.1.1.1:8080","schema":"http","host":"1.1.1.1","port":8080},` +
		`{"url":"socks5://2.2.2.2:1080","schema":"socks5","host":"2.2.2.2","port":1080},` +
		`{"url":"http://user:pass@9.9.9.9:8080","schema":"http","host":"9.9.9.9","port":8080}]` + "\n"

	cases := []struct {
		name   string
		method string
		target string
		status int
		wantCT string
		want   string
		allow  string
	}{
		{"txt is the default format", http.MethodGet, "/", 200, "text/plain; charset=utf-8", txtAll, ""},
		{"count slices the head", http.MethodGet, "/?count=1", 200, "text/plain; charset=utf-8", "http://1.1.1.1:8080\n", ""},
		{"count equal to the list serves the whole list", http.MethodGet, "/?count=3", 200, "text/plain; charset=utf-8", txtAll, ""},
		{"count is clamped, not refused", http.MethodGet, "/?count=999999", 200, "text/plain; charset=utf-8", txtAll, ""},
		{"json carries url+schema+host+port", http.MethodGet, "/?format=json", 200, "application/json", jsonAll, ""},
		{"schema filters the snapshot", http.MethodGet, "/?schema=socks5", 200, "text/plain; charset=utf-8", "socks5://2.2.2.2:1080\n", ""},
		{"schema keeps credentials on the rendered URL", http.MethodGet, "/?schema=http", 200, "text/plain; charset=utf-8", "http://1.1.1.1:8080\nhttp://user:pass@9.9.9.9:8080\n", ""},
		{"schema and count compose", http.MethodGet, "/?schema=http&count=1", 200, "text/plain; charset=utf-8", "http://1.1.1.1:8080\n", ""},
		{"schema with no matches is an empty list", http.MethodGet, "/?schema=trojan&format=json", 200, "application/json", "[]\n", ""},
		{"unknown schema is a 400", http.MethodGet, "/?schema=gopher", 400, "text/plain; charset=utf-8", "schema must be http, https, socks4, socks5, vless, trojan, ss, vmess, hy2 or tuic\n", ""},
		{"unknown format is a 400", http.MethodGet, "/?format=xml", 400, "text/plain; charset=utf-8", "format must be txt, json, singbox, clash, xray or v2rayn\n", ""},
		{"singbox requires stable", http.MethodGet, "/?format=singbox", 400, "text/plain; charset=utf-8", "format=singbox requires stable=1\n", ""},
		{"unknown stable is a 400", http.MethodGet, "/?stable=maybe", 400, "text/plain; charset=utf-8", "stable must be 0 or 1\n", ""},
		{"unparsable count is a 400", http.MethodGet, "/?count=abc", 400, "text/plain; charset=utf-8", "count must be a positive integer\n", ""},
		{"zero count is a 400", http.MethodGet, "/?count=0", 400, "text/plain; charset=utf-8", "count must be a positive integer\n", ""},
		{"negative count is a 400", http.MethodGet, "/?count=-3", 400, "text/plain; charset=utf-8", "count must be a positive integer\n", ""},
		{"other paths 404", http.MethodGet, "/list", 404, "text/plain; charset=utf-8", "404 page not found\n", ""},
		{"POST is a 405 with Allow", http.MethodPost, "/", 405, "text/plain; charset=utf-8", "list service answers GET and HEAD only\n", http.MethodGet + ", " + http.MethodHead},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			req := httptest.NewRequest(c.method, c.target, nil)
			rec := httptest.NewRecorder()
			svc.ServeHTTP(rec, req)
			if rec.Code != c.status {
				t.Fatalf("status = %d, want %d (body %q)", rec.Code, c.status, rec.Body.String())
			}
			if ct := rec.Header().Get("Content-Type"); ct != c.wantCT {
				t.Errorf("Content-Type = %q, want %q", ct, c.wantCT)
			}
			if body := rec.Body.String(); body != c.want {
				t.Errorf("body = %q, want %q", body, c.want)
			}
			if allow := rec.Header().Get("Allow"); allow != c.allow {
				t.Errorf("Allow = %q, want %q", allow, c.allow)
			}
		})
	}
}

// An empty proven set must render an EMPTY list (txt: nothing, json: []),
// not null or a 500 — a fresh install is exactly this state for the first
// refresh period.
func TestExportHandlerEmptyList(t *testing.T) {
	svc := &exportService{listSize: 100}
	svc.snap.Store(&exportSnapshot{built: time.Now()})

	req := httptest.NewRequest(http.MethodGet, "/?format=json", nil)
	rec := httptest.NewRecorder()
	svc.ServeHTTP(rec, req)
	if rec.Code != 200 || rec.Body.String() != "[]\n" {
		t.Fatalf("json on an empty list = %d %q, want 200 []", rec.Code, rec.Body.String())
	}

	req = httptest.NewRequest(http.MethodGet, "/", nil)
	rec = httptest.NewRecorder()
	svc.ServeHTTP(rec, req)
	if rec.Code != 200 || rec.Body.String() != "" {
		t.Fatalf("txt on an empty list = %d %q, want 200 empty", rec.Code, rec.Body.String())
	}
}

// A snapshot not built yet (rebuild is synchronous at startup, so this is
// defense, not a state a request should ever see) answers 503.
func TestExportHandlerNotReady(t *testing.T) {
	svc := &exportService{listSize: 100}
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rec := httptest.NewRecorder()
	svc.ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("no snapshot = %d, want 503", rec.Code)
	}
}

// rebuild must sample exactly the proven tier: entries with recent proof of
// life in, everything without proof out.
func TestExportRebuildSamplesProven(t *testing.T) {
	b := proxy.NewBucket(10)
	alive := &proxy.Proxy{Schema: "http", Host: "1.1.1.1", Port: 80}
	alive.MarkAlive(100 * time.Millisecond)
	served := &proxy.Proxy{Schema: "socks5", Host: "2.2.2.2", Port: 1080}
	served.MarkServeOK(50 * time.Millisecond)
	quiet := &proxy.Proxy{Schema: "http", Host: "3.3.3.3", Port: 80}
	for _, p := range []*proxy.Proxy{alive, served, quiet} {
		b.Add(p)
	}

	s := &exportService{bucket: b, listSize: 100}
	s.rebuild()
	snap := s.snap.Load()
	if snap == nil || len(snap.list) != 2 {
		t.Fatalf("rebuild kept %d entries, want the 2 proven ones", lenSnap(snap))
	}
	got := map[string]bool{}
	for _, p := range snap.list {
		got[p.Host] = true
	}
	if !got["1.1.1.1"] || !got["2.2.2.2"] || got["3.3.3.3"] {
		t.Fatalf("rebuild kept %v, want only the proven hosts", got)
	}
}

// listSize clamps the sample: the service never serves more proxies than the
// list holds.
func TestExportRebuildListSizeClamp(t *testing.T) {
	b := proxy.NewBucket(10)
	for i := 0; i < 5; i++ {
		p := &proxy.Proxy{Schema: "http", Host: "1.1.1.1", Port: 8080 + i}
		p.MarkAlive(time.Millisecond)
		b.Add(p)
	}
	s := &exportService{bucket: b, listSize: 2}
	s.rebuild()
	snap := s.snap.Load()
	if len(snap.list) != 2 {
		t.Fatalf("listSize=2 kept %d entries, want 2", lenSnap(snap))
	}
}

// An empty queue rebuilds to an empty snapshot without erroring.
func TestExportRebuildEmptyBucket(t *testing.T) {
	s := &exportService{bucket: proxy.NewBucket(10), listSize: 100}
	s.rebuild()
	snap := s.snap.Load()
	if snap == nil || len(snap.list) != 0 {
		t.Fatalf("empty bucket rebuilt to %v, want an empty snapshot", snap)
	}
}

func lenSnap(s *exportSnapshot) int {
	if s == nil {
		return -1
	}
	return len(s.list)
}

func vlessProxy(t *testing.T, host string, latency time.Duration) *proxy.Proxy {
	t.Helper()
	p := &proxy.Proxy{Schema: "vless", Host: host, Port: 443}
	p.SetVLESS("11111111-1111-1111-1111-111111111111", "xtls-rprx-vision", "www.microsoft.com",
		"7z_cAFCSPADPUG_UdqyR1RxRSlSbFIPLWknyOuz-vlQ", "0123abcd", "/", false)
	p.SetVLESSFP("chrome")
	p.MarkAlive(latency)
	p.MarkAlive(latency)
	return p
}

func trojanProxy(t *testing.T, host string, latency time.Duration) *proxy.Proxy {
	t.Helper()
	p := &proxy.Proxy{Schema: "trojan", Host: host, Port: 443}
	p.SetTrojan("pass", "sni.example", false)
	p.MarkAlive(latency)
	p.MarkAlive(latency)
	return p
}

func ssProxy(t *testing.T, host string, latency time.Duration) *proxy.Proxy {
	t.Helper()
	p := &proxy.Proxy{Schema: "ss", Host: host, Port: 8388}
	p.SetSS("aes-256-gcm", "secret")
	p.MarkAlive(latency)
	p.MarkAlive(latency)
	return p
}

func hy2Proxy(t *testing.T, host string, latency time.Duration) *proxy.Proxy {
	t.Helper()
	p := &proxy.Proxy{Schema: "hy2", Host: host, Port: 443}
	p.SetHy2("auth", "hy.example", false)
	p.MarkAlive(latency)
	p.MarkAlive(latency)
	return p
}

func tuicProxy(t *testing.T, host string, latency time.Duration) *proxy.Proxy {
	t.Helper()
	p := &proxy.Proxy{Schema: "tuic", Host: host, Port: 443}
	p.SetTUIC(proxy.TUICMeta{
		UUID: "11111111-1111-1111-1111-111111111111", Password: "pass",
		SNI: "tuic.example", ALPN: "h3", Congestion: "bbr", UDPRelay: "native",
		ZeroRTT: true, Heartbeat: 10 * time.Second,
	})
	p.MarkAlive(latency)
	p.MarkAlive(latency)
	return p
}

// The stable slice is the curated subset: only encrypted protocols, no
// strikes, no slow checks, no forged TLS, ranked by proof count then latency.
func TestExportStableFilterAndRank(t *testing.T) {
	b := proxy.NewBucket(100)
	fast := ssProxy(t, "1.1.1.1", 50*time.Millisecond)
	slow := ssProxy(t, "2.2.2.2", 500*time.Millisecond)
	vless := vlessProxy(t, "3.3.3.3", 100*time.Millisecond)
	trojan := trojanProxy(t, "4.4.4.4", 150*time.Millisecond)
	hy2 := hy2Proxy(t, "5.5.5.5", 200*time.Millisecond)
	tuic := tuicProxy(t, "6.6.6.6", 250*time.Millisecond)

	moreProofed := ssProxy(t, "15.0.0.1", 400*time.Millisecond)
	moreProofed.MarkAlive(400 * time.Millisecond)
	fresh := &proxy.Proxy{Schema: "ss", Host: "16.0.0.1", Port: 8388}
	fresh.SetSS("aes-256-gcm", "secret")
	fresh.MarkAlive(10 * time.Millisecond)
	restoredOnce := &proxy.Proxy{Schema: "ss", Host: "17.0.0.1", Port: 8388}
	restoredOnce.SetSS("aes-256-gcm", "secret")
	restoredOnce.RestoreProof(time.Now().UnixNano(), 0, int64(300*time.Millisecond))
	restoredChecked := &proxy.Proxy{Schema: "ss", Host: "18.0.0.1", Port: 8388}
	restoredChecked.SetSS("aes-256-gcm", "secret")
	restoredChecked.RestoreProof(time.Now().UnixNano(), 0, int64(300*time.Millisecond))
	restoredChecked.MarkAlive(300 * time.Millisecond)

	slowCheck := ssProxy(t, "7.7.7.7", 10*time.Millisecond)
	slowCheck.MarkCheckSlow(true)
	strike := ssProxy(t, "8.8.8.8", 10*time.Millisecond)
	strike.MarkCheckFail()
	serveFail := ssProxy(t, "9.9.9.9", 10*time.Millisecond)
	serveFail.MarkServeFail()
	forged := ssProxy(t, "10.10.10.10", 10*time.Millisecond)
	forged.MarkTLSHonesty(false)
	plain := &proxy.Proxy{Schema: "http", Host: "11.11.11.11", Port: 8080}
	plain.MarkAlive(10 * time.Millisecond)
	noTLS := &proxy.Proxy{Schema: "vless", Host: "12.12.12.12", Port: 80}
	noTLS.SetVLESS("11111111-1111-1111-1111-111111111111", "", "", "", "", "", true)
	noTLS.MarkAlive(10 * time.Millisecond)
	insecureHy2 := &proxy.Proxy{Schema: "hy2", Host: "13.13.13.13", Port: 443}
	insecureHy2.SetHy2("auth", "hy.example", true)
	insecureHy2.MarkAlive(10 * time.Millisecond)
	insecureTUIC := &proxy.Proxy{Schema: "tuic", Host: "14.14.14.14", Port: 443}
	insecureTUIC.SetTUIC(proxy.TUICMeta{
		UUID: "11111111-1111-1111-1111-111111111111", Password: "pass", SNI: "tuic.example", Insecure: true,
	})
	insecureTUIC.MarkAlive(10 * time.Millisecond)

	for _, p := range []*proxy.Proxy{fast, slow, vless, trojan, hy2, tuic, moreProofed, fresh, restoredOnce, restoredChecked, slowCheck, strike, serveFail, forged, plain, noTLS, insecureHy2, insecureTUIC} {
		b.Add(p)
	}

	s := &exportService{bucket: b, listSize: 100, stableSize: 10}
	s.rebuild()
	snap := s.snap.Load()
	if len(snap.stable) != 8 {
		t.Fatalf("stable = %d entries, want 8 eligible", len(snap.stable))
	}
	wantHosts := []string{"15.0.0.1", "1.1.1.1", "3.3.3.3", "4.4.4.4", "5.5.5.5", "6.6.6.6", "18.0.0.1", "2.2.2.2"}
	for i, want := range wantHosts {
		if snap.stable[i].Host != want {
			t.Errorf("stable[%d] host = %s, want %s", i, snap.stable[i].Host, want)
		}
	}

	// The restored-once entry has one persisted proof and must stay out; the
	// restored entry that got one fresh check is eligible and ranks by latency.
	// A single fresh check without restoration is still below the threshold.
	s.stableSize = 2
	s.rebuild()
	if got := len(s.snap.Load().stable); got != 2 {
		t.Fatalf("stableSize=2 kept %d, want 2", got)
	}
	if hosts := []string{s.snap.Load().stable[0].Host, s.snap.Load().stable[1].Host}; hosts[0] != "15.0.0.1" || hosts[1] != "1.1.1.1" {
		t.Fatalf("stable cap kept %v, want most-proven then fastest", hosts)
	}
}

func TestExportStableHandlerSingBox(t *testing.T) {
	rows := []*proxy.Proxy{
		vlessProxy(t, "1.1.1.1", 50*time.Millisecond),
		trojanProxy(t, "2.2.2.2", 60*time.Millisecond),
		ssProxy(t, "3.3.3.3", 70*time.Millisecond),
		hy2Proxy(t, "4.4.4.4", 80*time.Millisecond),
		tuicProxy(t, "5.5.5.5", 90*time.Millisecond),
	}
	svc := &exportService{listSize: 100, stableSize: 10}
	svc.snap.Store(&exportSnapshot{list: rows[:1], stable: rows, built: time.Now()})

	req := httptest.NewRequest(http.MethodGet, "/?stable=1&format=singbox", nil)
	rec := httptest.NewRecorder()
	svc.ServeHTTP(rec, req)
	if rec.Code != 200 || rec.Header().Get("Content-Type") != "application/json" {
		t.Fatalf("singbox = %d %q", rec.Code, rec.Body.String())
	}
	var out []map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode singbox: %v", err)
	}
	if len(out) != 5 {
		t.Fatalf("singbox outbounds = %d, want 5", len(out))
	}
	seenTags := map[string]bool{}
	for _, ob := range out {
		tag, _ := ob["tag"].(string)
		if !strings.HasPrefix(tag, "pt-") || len(tag) != 13 {
			t.Errorf("bad outbound tag %q", tag)
		}
		if seenTags[tag] {
			t.Errorf("duplicate tag %q", tag)
		}
		seenTags[tag] = true
	}
	if out[0]["type"] != "vless" || out[0]["uuid"] != "11111111-1111-1111-1111-111111111111" || out[0]["flow"] != "xtls-rprx-vision" {
		t.Errorf("vless outbound = %v", out[0])
	}
	tls, ok := out[0]["tls"].(map[string]any)
	if !ok || tls["enabled"] != true || tls["server_name"] != "www.microsoft.com" {
		t.Fatalf("vless tls = %v", out[0]["tls"])
	}
	if _, ok := tls["reality"]; !ok {
		t.Errorf("vless reality missing: %v", tls)
	}
	if out[1]["type"] != "trojan" || out[1]["password"] != "pass" {
		t.Errorf("trojan outbound = %v", out[1])
	}
	if tlsMap, _ := out[1]["tls"].(map[string]any); tlsMap["insecure"] != true {
		t.Errorf("trojan tls = %v", out[1]["tls"])
	}
	if out[2]["type"] != "shadowsocks" || out[2]["method"] != "aes-256-gcm" || out[2]["password"] != "secret" {
		t.Errorf("ss outbound = %v", out[2])
	}
	if out[3]["type"] != "hysteria2" || out[3]["password"] != "auth" {
		t.Errorf("hy2 outbound = %v", out[3])
	}
	if out[4]["type"] != "tuic" || out[4]["password"] != "pass" || out[4]["congestion_control"] != "bbr" {
		t.Errorf("tuic outbound = %v", out[4])
	}
	if tlsMap, _ := out[4]["tls"].(map[string]any); tlsMap["server_name"] != "tuic.example" {
		t.Errorf("tuic tls = %v", out[4]["tls"])
	}
	if out[4]["heartbeat"] != "10s" || out[4]["zero_rtt_handshake"] != true {
		t.Errorf("tuic options = %v", out[4])
	}

	// stable=1 also serves the existing txt/json formats from the stable slice.
	req = httptest.NewRequest(http.MethodGet, "/?stable=true&format=json", nil)
	rec = httptest.NewRecorder()
	svc.ServeHTTP(rec, req)
	var entries []exportEntry
	if err := json.Unmarshal(rec.Body.Bytes(), &entries); err != nil || len(entries) != 5 {
		t.Fatalf("stable json = %d err=%v body=%s", len(entries), err, rec.Body.String())
	}
	req = httptest.NewRequest(http.MethodGet, "/?stable=1&schema=ss&format=txt", nil)
	rec = httptest.NewRecorder()
	svc.ServeHTTP(rec, req)
	if rec.Code != 200 || !strings.HasPrefix(rec.Body.String(), "ss://") || strings.Count(rec.Body.String(), "\n") != 1 {
		t.Fatalf("stable ss txt = %d %q", rec.Code, rec.Body.String())
	}
}

// A trojan share-link password is stored URL-encoded (dialTrojan decodes it
// with QueryUnescape); the sing-box outbound must carry the decoded value.
func TestSingBoxOutboundDecodesTrojanPassword(t *testing.T) {
	p := &proxy.Proxy{Schema: "trojan", Host: "trojan.example", Port: 443}
	p.SetTrojan("p%40ss%2Fword", "trojan.example", false)
	p.MarkAlive(20 * time.Millisecond)
	p.MarkAlive(20 * time.Millisecond)
	ob, ok := singBoxOutbound(p)
	if !ok {
		t.Fatal("singBoxOutbound rejected eligible trojan")
	}
	if got := ob["password"]; got != "p@ss/word" {
		t.Fatalf("trojan outbound password = %q, want decoded", got)
	}
}

// An unencrypted transport or a single proof is not stable enough; an
// empty stable list is served as [] (not null) by the singbox format.
func TestExportStableEmpty(t *testing.T) {
	svc := &exportService{bucket: proxy.NewBucket(10), listSize: 100, stableSize: 10}
	svc.rebuild()
	req := httptest.NewRequest(http.MethodGet, "/?stable=1&format=singbox", nil)
	rec := httptest.NewRecorder()
	svc.ServeHTTP(rec, req)
	if rec.Code != 200 || strings.TrimSpace(rec.Body.String()) != "[]" {
		t.Fatalf("empty singbox = %d %q, want []", rec.Code, rec.Body.String())
	}
}

// The Clash/Xray/V2RayN converters render the same snapshot rows in client
// dialects; unsupported schemas for a dialect are skipped rather than guessed.
func TestExportFormatsClashXrayV2RayN(t *testing.T) {
	vless, err := proxy.ParseProxyLine("vless://d342d11e-d424-4583-b36e-524ab1f0afa4@10.0.0.1:443?security=reality&sni=example.com&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=12&fp=chrome&flow=xtls-rprx-vision")
	if err != nil {
		t.Fatalf("vless parse: %v", err)
	}
	trojan, err := proxy.ParseProxyLine("trojan://s3cret@10.0.0.2:443")
	if err != nil {
		t.Fatalf("trojan parse: %v", err)
	}
	ss, err := proxy.ParseProxyLine("ss://YWVzLTI1Ni1nY206cGFzcw@10.0.0.3:8388")
	if err != nil {
		t.Fatalf("ss parse: %v", err)
	}
	httpP, err := proxy.ParseProxyLine("http://user:pass@10.0.0.4:8080")
	if err != nil {
		t.Fatalf("http parse: %v", err)
	}
	socksP, err := proxy.ParseProxyLine("socks5://10.0.0.5:1080")
	if err != nil {
		t.Fatalf("socks5 parse: %v", err)
	}
	svc := &exportService{listSize: 100}
	svc.snap.Store(&exportSnapshot{list: []*proxy.Proxy{vless, trojan, ss, httpP, socksP}, built: time.Now()})

	// Clash YAML: proxies list with every supported schema.
	req := httptest.NewRequest(http.MethodGet, "/?format=clash", nil)
	rec := httptest.NewRecorder()
	svc.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("clash status = %d", rec.Code)
	}
	clash := rec.Body.String()
	for _, want := range []string{
		"proxies:",
		`type: "vless"`,
		`type: "trojan"`,
		`type: "ss"`,
		`type: "http"`,
		`type: "socks5"`,
		`servername: "example.com"`,
		`public-key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"`,
		`short-id: "12"`,
	} {
		if !strings.Contains(clash, want) {
			t.Errorf("clash output missing %q:\n%s", want, clash)
		}
	}

	// Xray JSON: outbounds array; hy2/tuic absent but all our schemas present.
	req = httptest.NewRequest(http.MethodGet, "/?format=xray", nil)
	rec = httptest.NewRecorder()
	svc.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("xray status = %d", rec.Code)
	}
	var xrayDoc struct {
		Outbounds []map[string]any `json:"outbounds"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &xrayDoc); err != nil {
		t.Fatalf("xray output not JSON: %v\n%s", err, rec.Body.String())
	}
	if len(xrayDoc.Outbounds) != 5 {
		t.Fatalf("xray outbounds = %d, want 5", len(xrayDoc.Outbounds))
	}
	protos := map[string]bool{}
	for _, ob := range xrayDoc.Outbounds {
		protos[ob["protocol"].(string)] = true
	}
	for _, want := range []string{"vless", "trojan", "shadowsocks", "http", "socks"} {
		if !protos[want] {
			t.Errorf("xray missing protocol %q: %v", want, protos)
		}
	}

	// V2RayN: base64 of share-link lines.
	req = httptest.NewRequest(http.MethodGet, "/?format=v2rayn", nil)
	rec = httptest.NewRecorder()
	svc.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("v2rayn status = %d", rec.Code)
	}
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(rec.Body.String()))
	if err != nil {
		t.Fatalf("v2rayn not base64: %v", err)
	}
	for _, want := range []string{"vless://", "trojan://", "ss://", "http://", "socks5://"} {
		if !strings.Contains(string(decoded), want) {
			t.Errorf("v2rayn decoded missing %q: %s", want, decoded)
		}
	}
}
