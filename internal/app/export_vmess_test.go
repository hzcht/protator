package app

import (
	"testing"
	"time"

	"github.com/hzcht/protator/proxy"
)

func TestVMessStableAndExportFormats(t *testing.T) {
	p := &proxy.Proxy{Schema: "vmess", Host: "1.2.3.4", Port: 443}
	p.SetVMess("d342d11e-d424-4583-b36e-524ab1f0afa4", "aes-128-gcm", 0, "sni.example", "chrome", false)
	p.SetTransport("ws", "/ws", "cdn.example")
	p.MarkAlive(20 * time.Millisecond)
	p.MarkAlive(15 * time.Millisecond)
	if !stableEligible(p) {
		t.Fatal("TLS VMess should be stable-eligible")
	}
	ob, ok := singBoxOutbound(p)
	if !ok || ob["type"] != "vmess" || ob["uuid"] != "d342d11e-d424-4583-b36e-524ab1f0afa4" {
		t.Fatalf("singbox vmess = %+v (ok=%v)", ob, ok)
	}
	tr, ok := ob["transport"].(map[string]any)
	if !ok || tr["type"] != "ws" || tr["path"] != "/ws" {
		t.Fatalf("singbox transport = %+v", ob["transport"])
	}
	if tls, ok := ob["tls"].(map[string]any); !ok || tls["server_name"] != "sni.example" {
		t.Fatalf("singbox tls = %+v", ob["tls"])
	}

	clash, ok := clashProxy(p)
	if !ok || !containsAll(clash, `type: "vmess"`, `network: "ws"`, `path: "/ws"`, "Host: \"cdn.example\"") {
		t.Fatalf("clash vmess = %q (ok=%v)", clash, ok)
	}
	xray, ok := xrayOutbound(p)
	if !ok || xray["protocol"] != "vmess" {
		t.Fatalf("xray vmess = %+v (ok=%v)", xray, ok)
	}
	stream, ok := xray["streamSettings"].(map[string]any)
	if !ok || stream["network"] != "ws" {
		t.Fatalf("xray stream = %+v", xray["streamSettings"])
	}

	// Plaintext or unencrypted VMess is not stable-gate material.
	plain := &proxy.Proxy{Schema: "vmess", Host: "1.2.3.4", Port: 443}
	plain.SetVMess("d342d11e-d424-4583-b36e-524ab1f0afa4", "auto", 0, "", "", true)
	plain.MarkAlive(20 * time.Millisecond)
	plain.MarkAlive(15 * time.Millisecond)
	if stableEligible(plain) {
		t.Fatal("plaintext VMess must not be stable-eligible")
	}
	none := &proxy.Proxy{Schema: "vmess", Host: "1.2.3.4", Port: 443}
	none.SetVMess("d342d11e-d424-4583-b36e-524ab1f0afa4", "none", 0, "", "", false)
	none.MarkAlive(20 * time.Millisecond)
	none.MarkAlive(15 * time.Millisecond)
	if stableEligible(none) {
		t.Fatal("VMess security=none must not be stable-eligible")
	}
}

func containsAll(s string, parts ...string) bool {
	for _, p := range parts {
		found := false
		for i := 0; i+len(p) <= len(s); i++ {
			if s[i:i+len(p)] == p {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}
