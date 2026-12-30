package proxy

import (
	"encoding/base64"
	"testing"
)

func TestVMessShareLinkRoundTrip(t *testing.T) {
	payload := `{"v":"2","add":"node.example","port":"443","id":"` + subTestUUID + `","aid":"0","scy":"aes-128-gcm","net":"ws","type":"none","host":"cdn.example","path":"/ws","tls":"tls","sni":"node.example","fp":"chrome"}`
	link := "vmess://" + base64.StdEncoding.EncodeToString([]byte(payload))
	c, ok := parseVMessURL(link)
	if !ok {
		t.Fatal("vmess link rejected")
	}
	if c.Schema != "vmess" || c.Host != "node.example" || c.Port != 443 || c.VMessUUID != subTestUUID ||
		c.VMessSecurity != "aes-128-gcm" || c.VMessSNI != "node.example" || c.VMessFP != "chrome" ||
		c.VMessNoTLS || c.Transport != "ws" || c.TransportPath != "/ws" || c.TransportHost != "cdn.example" {
		t.Fatalf("parsed vmess = %+v", c)
	}
	p, err := ParseProxyLine(link)
	if err != nil {
		t.Fatalf("ParseProxyLine: %v", err)
	}
	if p.GetVMessUUID() != subTestUUID || p.GetVMessSecurity() != "aes-128-gcm" ||
		p.GetVMessSNI() != "node.example" || p.GetVMessFP() != "chrome" || p.GetVMessNoTLS() {
		t.Fatalf("proxy vmess metadata lost: %s", p.LogURL())
	}
	if tr, path, host := p.GetTransport(); tr != "ws" || path != "/ws" || host != "cdn.example" {
		t.Fatalf("transport = (%q, %q, %q)", tr, path, host)
	}
	q, err := ParseProxyLine(p.URL())
	if err != nil {
		t.Fatalf("reparse URL: %v", err)
	}
	if q.Key() != p.Key() || q.GetVMessUUID() != p.GetVMessUUID() || q.GetVMessSecurity() != p.GetVMessSecurity() {
		t.Fatalf("vmess round trip changed identity: %q vs %q", p.Key(), q.Key())
	}
	if _, ok := parseVMessURL("vmess://" + base64.StdEncoding.EncodeToString([]byte(`{"add":"a.example","port":"443","id":"x","scy":"rc4-md5"}`))); ok {
		t.Fatal("unsupported VMess cipher accepted")
	}
	if _, ok := parseVMessURL("vmess://not-base64!"); ok {
		t.Fatal("garbage vmess link accepted")
	}
}

func TestExtractVMessAndSubscriptions(t *testing.T) {
	raw := `{"v":"2","add":"1.2.3.4","port":"443","id":"` + subTestUUID + `","aid":"0","scy":"auto","net":"ws","path":"/x","host":"h.example","tls":"tls","sni":"s.example"}`
	body := "vmess://" + base64.StdEncoding.EncodeToString([]byte(raw)) + "\n"
	e := liveExtractor(t)
	cands := e.Extract([]byte(body))
	if len(cands) != 1 || cands[0].Schema != "vmess" || !cands[0].HasCredentials() {
		t.Fatalf("extracted vmess = %+v", cands)
	}

	xray := `{"outbounds":[{"protocol":"vmess","settings":{"vnext":[{"address":"1.2.3.4","port":443,"users":[{"id":"` + subTestUUID + `","alterId":0,"security":"auto"}]}]},"streamSettings":{"network":"ws","security":"tls","tlsSettings":{"serverName":"s.example"},"wsSettings":{"path":"/x","headers":{"Host":"h.example"}}}}]}`
	cands, ok := ParseSubscription([]byte(xray))
	if !ok || len(cands) != 1 || cands[0].Schema != "vmess" || cands[0].Transport != "ws" || cands[0].TransportPath != "/x" || cands[0].TransportHost != "h.example" || cands[0].VMessSNI != "s.example" {
		t.Fatalf("xray vmess = %+v (ok=%v)", cands, ok)
	}

	singbox := `{"outbounds":[{"type":"vmess","server":"2.3.4.5","server_port":443,"uuid":"` + subTestUUID + `","alter_id":0,"security":"chacha20-poly1305","tls":{"enabled":true,"server_name":"s2.example"},"transport":{"type":"ws","path":"/y","headers":{"Host":"h2.example"}}}]}`
	cands, ok = ParseSubscription([]byte(singbox))
	if !ok || len(cands) != 1 || cands[0].Schema != "vmess" || cands[0].VMessSecurity != "chacha20-poly1305" || cands[0].Transport != "ws" || cands[0].TransportPath != "/y" || cands[0].TransportHost != "h2.example" {
		t.Fatalf("singbox vmess = %+v (ok=%v)", cands, ok)
	}
}
