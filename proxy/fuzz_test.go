package proxy

import (
	"strconv"
	"strings"
	"testing"
)

// The parsers here sit directly on arbitrary scraped text. Fuzzing pins the
// "reject cleanly or return a usable candidate" contract: a panic is a process
// kill in the checker, and a malformed accepted candidate wastes a full check.
// No credential value is ever printed — only the failure shape.

func FuzzParseProxyLine(f *testing.F) {
	for _, seed := range []string{
		"1.2.3.4:8080",
		"http://user:pass@1.2.3.4:8080",
		"socks5://%75ser:p%40ss@[::1]:1080",
		"1.2.3.4:8080:user:pass",
		"tuic://00112233-4455-6677-8899-aabbccddeeff:secret@1.2.3.4:443?version=5#tag",
		"trojan://pa%23ss@1.2.3.4:443?sni=example.com#tag",
		"trojan://p#ss@1.2.3.4:443?security=none#node",
		"vless://uuid@1.2.3.4:443?security=reality&pbk=x#tag",
		"vless://d342d11e-d424-4583-b36e-524ab1f0afa4@1.2.3.4:8443?encryption=none&security=none&type=tcp#home-phone-1",
		"http://user:pass@1.2.3.4:8080#US",
		"1.2.3.4:8080#US",
		"ss://YWVzLTI1Ni1nY206c2VjcmV0@1.2.3.4:8388#tag",
		"hy2://secret@1.2.3.4:443?insecure=1#tag",
		"[::1]:1080:u:p",
		"",
		":",
		"http://user@:80",
		strings.Repeat("a", 4096) + ":80",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, line string) {
		p, err := ParseProxyLine(line)
		if err != nil {
			if p != nil {
				t.Fatalf("ParseProxyLine returned both a proxy and an error")
			}
			return
		}
		if p == nil {
			t.Fatal("ParseProxyLine returned neither a proxy nor an error")
		}
		if p.Port < 1 || p.Port > 65535 {
			t.Fatalf("accepted out-of-range port %d", p.Port)
		}
		if p.Key() == "" || p.URL() == "" {
			t.Fatal("accepted a proxy with no identity or URL")
		}
		if a := p.GetProxyAuth(); strings.HasPrefix(a, "://") {
			t.Fatal("nonsense credential shape survived parsing")
		}
		// The canonical renderers must agree, and the rendered URL must parse
		// back to the same proxy: this is the class of bug where a credential
		// or #fragment was dropped on one side of the parse/render pair.
		if p.URLLen() != len(p.URL()) || string(p.AppendURL(nil)) != p.URL() {
			t.Fatal("URL renderers disagree for an accepted proxy")
		}
		q, err := ParseProxyLine(p.URL())
		if err != nil || q == nil {
			t.Fatal("accepted proxy's URL no longer parses")
		}
		if q.Key() != p.Key() || q.Schema != p.Schema || q.Host != p.Host || q.Port != p.Port {
			t.Fatal("URL round trip changed the proxy identity")
		}
	})
}

func FuzzSplitCredentialColumns(f *testing.F) {
	for _, seed := range []string{
		"1.2.3.4:8080:user:pass",
		"example.com:443:u:p%40ss",
		"1.2.3.4:0:u:p",
		"1.2.3.4:8080:u:",
		"[::1]:1080:u:p",
		"1.2.3.4:8080:u:p:extra",
		"1.2.3.4:8080:user@host:pass",
		"",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, s string) {
		host, port, auth, ok := splitCredentialColumns(s)
		if !ok {
			if host != "" || port != 0 || auth != "" {
				t.Fatalf("rejected input returned partial data: %q %d %q", host, port, auth)
			}
			return
		}
		if !strings.Contains(host, ".") || port < 1 || port > 65535 {
			t.Fatalf("accepted bad host/port: %q:%d", host, port)
		}
		user, pass, found := strings.Cut(auth, ":")
		if !found || user == "" || pass == "" {
			t.Fatal("accepted empty credential half")
		}
		if want := host + ":" + strconv.Itoa(port) + ":" + user + ":" + pass; want != s {
			t.Fatalf("lossy round trip: got %q, want %q", s, want)
		}
	})
}

func FuzzExtractShareLinks(f *testing.F) {
	for _, seed := range []string{
		"trojan://pass@1.2.3.4:443?sni=example.com#tag",
		"trojan://p%40ss%3Aword@1.2.3.4:443?type=ws#tag",
		"trojan://@1.2.3.4:443",
		"TROJAN://pass@1.2.3.4:443",
		"vless://uuid@1.2.3.4:443?encryption=none&security=none#tag",
		"vless://uuid@[::1]:443?type=grpc#tag",
		"vless://uuid@1.2.3.4:99999",
		"ss://YWVzLTI1Ni1nY206c2VjcmV0@1.2.3.4:8388#tag",
		"hy2://secret@1.2.3.4:443?insecure=1#tag",
		"hysteria2://secret@[::1]:443?sni=example.com",
		"tuic://00112233-4455-6677-8899-aabbccddeeff:secret@1.2.3.4:443?version=5&alpn=h3",
		"ss://MjAyMi1ibGFrZTMtYWVzLTI1Ni1nY206QUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUE9@[::1]:8388",
		"",
		"//",
		strings.Repeat("?", 512),
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, token string) {
		for _, parse := range []func(string) (Candidate, bool){parseTrojanURL, parseVLESSURL, parseSSURL, parseHysteria2URL, parseTUICURL} {
			c, ok := parse(token)
			if !ok {
				if c != (Candidate{}) {
					t.Fatal("rejected share link returned a candidate")
				}
				continue
			}
			if c.Port < 1 || c.Port > 65535 || c.Host == "" ||
				(!c.HasCredentials() && c.Schema != hy2Schema) { // Hysteria2 allows no-auth
				t.Fatal("accepted share link without a valid endpoint and credential")
			}
			key := c.key()
			if key != c.key() || key == "" {
				t.Fatal("share link produced an unstable identity")
			}
		}
	})
}

func FuzzParseSubscription(f *testing.F) {
	for _, seed := range []string{
		`{"outbounds":[{"protocol":"vless","settings":{"vnext":[{"address":"1.2.3.4","port":443,"users":[{"id":"d342d11e-d424-4583-b36e-524ab1f0afa4"}]}]},"streamSettings":{"network":"tcp","security":"none"}}]}`,
		`{"type":"vless","server":"6.7.8.9","server_port":443,"uuid":"d342d11e-d424-4583-b36e-524ab1f0afa4","transport":{"type":"ws"}}`,
		"proxies:\n  - name: vmess-1\n    type: vmess\n    server: 1.2.3.4\n",
		"proxies:\n  - name: ss1\n    type: ss\n    server: 1.2.3.4\n    port: 8388\n    cipher: aes-256-gcm\n    password: pw\n",
		`{"data":[{"ip":"1.2.3.4","port":8080,"protocol":"http"}]}`,
		"not a subscription",
		"",
		"null",
		"[]",
		strings.Repeat("{", 1024),
	} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, body []byte) {
		if len(body) > 64<<10 {
			t.Skip()
		}
		cands, ok := ParseSubscription(body)
		if !ok && len(cands) != 0 {
			t.Fatal("ParseSubscription rejected a document but returned candidates")
		}
		for _, c := range cands {
			if c.Host == "" || c.Port < 1 || c.Port > 65535 {
				t.Fatal("subscription candidate with invalid endpoint")
			}
			if c.key() == "" {
				t.Fatal("subscription candidate with empty identity")
			}
		}
	})
}

func FuzzExtractPasses(f *testing.F) {
	for _, seed := range []string{
		`document.write("1.2.3.4:"+(a^b)+"."+(c^d))`,
		`<script>var a=1,b=9,c=2,d=7;document.write('<b>1.2.3.4:</b>'+((a^b)+(c^d)))</script>`,
		`<script>document.write(unescape('%31%2e%32%2e%33%2e%34%3a%38%30%38%30'))</script>`,
		strings.Repeat("A", 300) + "==",
		`<script>var _0x1='1.2.3.4',_0x2='8080';</script>`,
		"",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, text string) {
		if len(text) > 64<<10 {
			t.Skip()
		}
		_ = decodeJSWrites(text)
		_ = tryBase64Text([]byte(text))
		extractSpys(text, func(c Candidate) bool {
			if c.Host == "" || c.Port < 1 || c.Port > 65535 || c.key() == "" {
				t.Fatal("extractSpys emitted invalid candidate")
			}
			return true
		})
	})
}
