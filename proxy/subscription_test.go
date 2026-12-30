package proxy

import (
	"context"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"
)

const subTestUUID = "d342d11e-d424-4583-b36e-524ab1f0afa4"

func TestParseSubscriptionXrayJSON(t *testing.T) {
	body := `[
	 {"remarks":"plain","outbounds":[
	  {"protocol":"vless","settings":{"vnext":[{"address":"1.2.3.4","port":8443,"users":[{"id":"` + subTestUUID + `","encryption":"none"}]}]},"streamSettings":{"network":"tcp","security":"none"}},
	  {"protocol":"trojan","settings":{"servers":[{"address":"2.3.4.5","port":443,"password":"p@ss"}]},"streamSettings":{"network":"tcp","security":"tls","tlsSettings":{"serverName":"t.example"}}},
	  {"protocol":"shadowsocks","settings":{"servers":[{"address":"3.4.5.6","port":8388,"method":"aes-256-gcm","password":"secret"}]}},
	  {"protocol":"vmess","settings":{}},
	  {"protocol":"vless","settings":{"vnext":[{"address":"4.5.6.7","port":443,"users":[{"id":"` + subTestUUID + `"}]}]},"streamSettings":{"network":"ws","security":"tls"}}
	 ]},
	 {"remarks":"reality","outbounds":[
	  {"protocol":"vless","settings":{"vnext":[{"address":"5.6.7.8","port":443,"users":[{"id":"` + subTestUUID + `","flow":"xtls-rprx-vision"}]}]},"streamSettings":{"network":"tcp","security":"reality","realitySettings":{"serverName":"www.microsoft.com","publicKey":"7z_cAFCSPADPUG_UdqyR1RxRSlSbFIPLWknyOuz-vlQ","shortId":"0123abcd","spiderX":"/","fingerprint":"chrome"}}}
	 ]}
	]`
	cands, ok := ParseSubscription([]byte(body))
	if !ok {
		t.Fatal("Xray subscription not recognised")
	}
	if len(cands) != 5 {
		t.Fatalf("got %d candidates (%+v), want 5", len(cands), cands)
	}
	byHost := map[string]Candidate{}
	for _, c := range cands {
		byHost[c.Host] = c
	}
	if c := byHost["1.2.3.4"]; c.Schema != "vless" || c.Port != 8443 || !c.VLESSNoTLS || c.VLESSUUID != subTestUUID {
		t.Errorf("plain vless = %+v", c)
	}
	if c := byHost["2.3.4.5"]; c.Schema != "trojan" || c.TrojanSNI != "t.example" || c.TrojanNoTLS {
		t.Errorf("trojan = %+v", c)
	} else if pw, err := url.QueryUnescape(c.TrojanPassword); err != nil || pw != "p@ss" {
		t.Errorf("trojan password round trip = %q, %v", c.TrojanPassword, err)
	}
	if c := byHost["3.4.5.6"]; c.Schema != "ss" || c.SSMethod != "aes-256-gcm" || c.SSPassword != "secret" {
		t.Errorf("ss = %+v", c)
	}
	if c := byHost["5.6.7.8"]; c.Schema != "vless" || c.VLESSPbk != "7z_cAFCSPADPUG_UdqyR1RxRSlSbFIPLWknyOuz-vlQ" || c.VLESSSid != "0123abcd" || c.VLESSFlow != "xtls-rprx-vision" || c.VLESSNoTLS {
		t.Errorf("reality vless = %+v", c)
	}
	if c := byHost["4.5.6.7"]; c.Schema != "vless" || c.Transport != "ws" {
		t.Errorf("ws vless = %+v", c)
	}

	// Through the production extractor: same candidates, no regex junk from the
	// JSON text.
	e := liveExtractor(t)
	got := e.Extract([]byte(body))
	if len(got) != len(cands) {
		t.Fatalf("Extract returned %d candidates, want %d", len(got), len(cands))
	}
}

func TestParseSubscriptionSingBoxJSON(t *testing.T) {
	body := `{"outbounds":[
	 {"type":"vless","server":"1.2.3.4","server_port":443,"uuid":"` + subTestUUID + `","flow":"xtls-rprx-vision",
	  "tls":{"enabled":true,"server_name":"www.microsoft.com","utls":{"enabled":true,"fingerprint":"chrome"},"reality":{"enabled":true,"public_key":"7z_cAFCSPADPUG_UdqyR1RxRSlSbFIPLWknyOuz-vlQ","short_id":"abcd"}}},
	 {"type":"trojan","server":"2.3.4.5","server_port":443,"password":"secret","tls":{"enabled":true,"server_name":"t.example"}},
	 {"type":"shadowsocks","server":"3.4.5.6","server_port":8388,"method":"aes-256-gcm","password":"sspass"},
	 {"type":"hysteria2","server":"4.5.6.7","server_port":443,"password":"hy2pass","tls":{"enabled":true,"server_name":"hy.example","insecure":true}},
	 {"type":"tuic","server":"5.6.7.8","server_port":443,"uuid":"` + subTestUUID + `","password":"tuicpass","congestion_control":"bbr","udp_relay_mode":"native","tls":{"enabled":true,"server_name":"tuic.example","insecure":true}},
	 {"type":"direct","tag":"direct"},
	 {"type":"vless","server":"6.7.8.9","server_port":443,"uuid":"` + subTestUUID + `","transport":{"type":"ws"}}
	]}`
	cands, ok := ParseSubscription([]byte(body))
	if !ok {
		t.Fatal("sing-box subscription not recognised")
	}
	if len(cands) != 6 {
		t.Fatalf("got %d candidates (%+v), want 6", len(cands), cands)
	}
	byHost := map[string]Candidate{}
	for _, c := range cands {
		byHost[c.Host] = c
	}
	if c := byHost["1.2.3.4"]; c.Schema != "vless" || c.VLESSPbk != "7z_cAFCSPADPUG_UdqyR1RxRSlSbFIPLWknyOuz-vlQ" || c.VLESSSid != "abcd" || c.VLESSFlow != "xtls-rprx-vision" {
		t.Errorf("vless reality = %+v", c)
	}
	if c := byHost["2.3.4.5"]; c.Schema != "trojan" || c.TrojanSNI != "t.example" {
		t.Errorf("trojan = %+v", c)
	}
	if c := byHost["3.4.5.6"]; c.Schema != "ss" || c.SSMethod != "aes-256-gcm" {
		t.Errorf("ss = %+v", c)
	}
	if c := byHost["4.5.6.7"]; c.Schema != "hy2" || c.Hy2SNI != "hy.example" || !c.Hy2Insecure {
		t.Errorf("hy2 = %+v", c)
	}
	if c := byHost["5.6.7.8"]; c.Schema != "tuic" || c.TUIC.Password != "tuicpass" || c.TUIC.Congestion != "bbr" || !c.TUIC.Insecure {
		t.Errorf("tuic = %+v", c)
	}
	if c := byHost["6.7.8.9"]; c.Schema != "vless" || c.Transport != "ws" {
		t.Errorf("ws vless = %+v", c)
	}
}

func TestParseSubscriptionClashYAML(t *testing.T) {
	body := `proxies:
  - name: vless-r
    type: vless
    server: 1.2.3.4
    port: 443
    uuid: ` + subTestUUID + `
    flow: xtls-rprx-vision
    tls: true
    servername: www.microsoft.com
    client-fingerprint: chrome
    reality-opts:
      public-key: 7z_cAFCSPADPUG_UdqyR1RxRSlSbFIPLWknyOuz-vlQ
      short-id: abcd
  - name: trojan-t
    type: trojan
    server: 2.3.4.5
    port: 443
    password: secret
    sni: t.example
  - name: ss-1
    type: ss
    server: 3.4.5.6
    port: 8388
    cipher: aes-256-gcm
    password: secret
  - name: hy2-1
    type: hysteria2
    server: 4.5.6.7
    port: 443
    password: hy2pass
    sni: hy.example
    skip-cert-verify: true
  - name: tuic-1
    type: tuic
    server: 5.6.7.8
    port: 443
    uuid: ` + subTestUUID + `
    password: tuicpass
    sni: tuic.example
    alpn:
      - h3
    congestion-controller: bbr
    skip-cert-verify: true
  - name: vmess-1
    type: vmess
    server: 6.7.8.9
    port: 443
    uuid: ` + subTestUUID + `
`
	cands, ok := ParseSubscription([]byte(body))
	if !ok {
		t.Fatal("Clash YAML not recognised")
	}
	if len(cands) != 6 {
		t.Fatalf("got %d candidates (%+v), want 6", len(cands), cands)
	}
	byHost := map[string]Candidate{}
	for _, c := range cands {
		byHost[c.Host] = c
	}
	if c := byHost["1.2.3.4"]; c.Schema != "vless" || c.VLESSPbk != "7z_cAFCSPADPUG_UdqyR1RxRSlSbFIPLWknyOuz-vlQ" || c.VLESSSid != "abcd" || c.VLESSSNI != "www.microsoft.com" {
		t.Errorf("clash vless = %+v", c)
	}
	if c := byHost["2.3.4.5"]; c.Schema != "trojan" || c.TrojanSNI != "t.example" {
		t.Errorf("clash trojan = %+v", c)
	}
	if c := byHost["3.4.5.6"]; c.Schema != "ss" || c.SSMethod != "aes-256-gcm" {
		t.Errorf("clash ss = %+v", c)
	}
	if c := byHost["4.5.6.7"]; c.Schema != "hy2" || c.Hy2SNI != "hy.example" || !c.Hy2Insecure {
		t.Errorf("clash hy2 = %+v", c)
	}
	if c := byHost["5.6.7.8"]; c.Schema != "tuic" || c.TUIC.Password != "tuicpass" || c.TUIC.Congestion != "bbr" || c.TUIC.ALPN != "h3" || !c.TUIC.Insecure {
		t.Errorf("clash tuic = %+v", c)
	}
	if c := byHost["6.7.8.9"]; c.Schema != "vmess" || c.VMessUUID != subTestUUID || c.VMessSecurity != "auto" {
		t.Errorf("clash vmess = %+v", c)
	}
}

func TestParseSubscriptionLeavesOrdinaryJSONToExtractor(t *testing.T) {
	body := []byte(`{"data":[{"ip":"1.2.3.4","port":8080,"protocol":"http"}]}`)
	if _, ok := ParseSubscription(body); ok {
		t.Fatal("ordinary API JSON misdetected as a subscription")
	}
	e := liveExtractor(t)
	cands := e.Extract(body)
	if len(cands) != 1 || cands[0].Host != "1.2.3.4" || cands[0].Port != 8080 {
		t.Fatalf("ordinary JSON extraction = %+v", cands)
	}
}

// {"proxies":["1.2.3.4:8080", ...]} is a plain address list, not a Clash
// profile. Treating it as a recognised document with zero outbounds would
// silently discard every address; it must fall through to the extractor.
func TestParseSubscriptionJSONStringProxies(t *testing.T) {
	for name, body := range map[string][]byte{
		"object": []byte(`{"proxies":["1.2.3.4:8080","5.6.7.8:3128"]}`),
		"array":  []byte(`[{"proxies":["1.2.3.4:8080","5.6.7.8:3128"]}]`),
	} {
		if _, ok := ParseSubscription(body); ok {
			t.Errorf("%s: string proxy list misdetected as a subscription", name)
		}
		cands := liveExtractor(t).Extract(body)
		got := map[string]int{}
		for _, c := range cands {
			got[c.Host] = c.Port
		}
		want := map[string]int{"1.2.3.4": 8080, "5.6.7.8": 3128}
		if len(got) != len(want) {
			t.Errorf("%s: got %v, want %v", name, got, want)
			continue
		}
		for h, p := range want {
			if got[h] != p {
				t.Errorf("%s: %s got port %d, want %d", name, h, got[h], p)
			}
		}
	}
}

func TestCollectorStaticLinks(t *testing.T) {
	path := filepath.Join(t.TempDir(), "static.txt")
	if err := os.WriteFile(path, []byte("http://1.2.3.4:8080\nhttp://5.6.7.8:3128\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := &Config{}
	cfg.Collector.StaticLinksFile = path
	c := &Collector{cfg: cfg, ext: &Extractor{}, seen: make(map[string]time.Time)}
	out := make(chan Candidate, 4)
	n := c.collectStatic(context.Background(), out)
	if n != 2 {
		t.Fatalf("collectStatic emitted %d, want 2", n)
	}
	close(out)
	for cand := range out {
		if cand.Source != "static://"+path {
			t.Errorf("source = %q, want static://<path>", cand.Source)
		}
	}
	// seenRecently suppresses a second emission of the unchanged file.
	if n := c.collectStatic(context.Background(), make(chan Candidate, 4)); n != 0 {
		t.Fatalf("unchanged static file re-emitted %d candidates", n)
	}
}
