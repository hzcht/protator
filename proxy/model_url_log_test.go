package proxy

import (
	"strings"
	"testing"
)

// TestLogURLMasksCredentials pins the log-safe renderer: every credential
// shape the queue can hold must disappear from a log line, while URL() keeps
// carrying it (save/reload/export depend on that).
func TestLogURLMasksCredentials(t *testing.T) {
	cases := []struct {
		name    string
		line    string
		secrets []string
		masked  bool
	}{
		{
			name: "plain anonymous",
			line: "socks5://203.0.113.5:62000",
		},
		{
			name:    "plain auth",
			line:    "socks5://user:pass@203.0.113.5:62000",
			secrets: []string{"user", "pass"},
			masked:  true,
		},
		{
			name:    "percent-encoded password",
			line:    "http://alice:p%40ss@198.51.100.7:3128",
			secrets: []string{"alice", "p%40ss", "p@ss"},
			masked:  true,
		},
		{
			name:    "vless uuid and query",
			line:    "vless://d342d11e-d424-4583-b36e-524ab1f0afa4@node.example:443?security=tls&type=tcp&sni=node.example&flow=xtls-rprx-vision",
			secrets: []string{"d342d11e-d424-4583-b36e-524ab1f0afa4", "xtls-rprx-vision"},
			masked:  true,
		},
		{
			name:    "trojan password",
			line:    "trojan://s3cret-pass@node.example:443?sni=node.example",
			secrets: []string{"s3cret-pass"},
			masked:  true,
		},
		{
			name:    "shadowsocks psk",
			line:    "ss://YWVzLTI1Ni1nY206c2VjcmV0@203.0.113.9:8388",
			secrets: []string{"YWVzLTI1Ni1nY206c2VjcmV0", "secret"},
			masked:  true,
		},
		{
			name:    "hysteria2 auth",
			line:    "hysteria2://user%40x@1.2.3.4:443?sni=example.com&insecure=1",
			secrets: []string{"user%40x", "user@x"},
			masked:  true,
		},
		{
			name:    "tuic uuid and password",
			line:    "tuic://" + tuicTestUUID + ":p%40ss%3Aword%2Bx@[::1]:443?sni=example.com&alpn=h3",
			secrets: []string{tuicTestUUID, "p@ss:word+x"},
			masked:  true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p, err := ParseProxyLine(tc.line)
			if err != nil {
				t.Fatalf("ParseProxyLine(%q): %v", tc.line, err)
			}
			got := p.LogURL()
			if !strings.Contains(got, p.Addr()) {
				t.Errorf("LogURL %q lost host:port %q", got, p.Addr())
			}
			if strings.Contains(got, "?") {
				t.Errorf("LogURL %q kept the share-link query", got)
			}
			if masked := strings.Contains(got, "***@"); masked != tc.masked {
				t.Errorf("LogURL %q masked=%v, want %v", got, masked, tc.masked)
			}
			for _, secret := range tc.secrets {
				if strings.Contains(got, secret) {
					t.Errorf("LogURL %q leaked %q", got, secret)
				}
			}
			if tc.masked && len(tc.secrets) > 0 && !strings.Contains(p.URL(), tc.secrets[0]) {
				t.Errorf("URL() %q lost credential %q: LogURL must not change the lossless renderer", p.URL(), tc.secrets[0])
			}
		})
	}
}
