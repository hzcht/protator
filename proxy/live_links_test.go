package proxy

import (
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Live protocol tests over a list of share links (one per line). Opt-in:
// PROTATOR_LIVE_LINKS names a local file or http(s) URL; without it every
// test here skips, so unit runs never touch the network. Links carry real
// credentials, so nothing prints a link or a credential — subtests are named
// after the safe #remark label and failures report shape/errors only.
//
// The LAN test harness on go-srv runs sing-box on 127.0.0.1:19443-19448
// (VLESS+Vision/TLS, VLESS+REALITY, Trojan, Shadowsocks, Hysteria2, TUIC) and
// writes /opt/proj/.live/links.txt; see docs/DEVELOPER.md §5.

func loadLiveLinks(t *testing.T) []string {
	t.Helper()
	spec := strings.TrimSpace(os.Getenv("PROTATOR_LIVE_LINKS"))
	if spec == "" {
		t.Skip("PROTATOR_LIVE_LINKS not set (opt-in live protocol test)")
	}
	var raw []byte
	if strings.HasPrefix(spec, "http://") || strings.HasPrefix(spec, "https://") {
		client := &http.Client{Timeout: 10 * time.Second}
		resp, err := client.Get(spec)
		if err != nil {
			t.Fatalf("fetch live links: %v", err)
		}
		defer func() { _ = resp.Body.Close() }()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("fetch live links: status %d", resp.StatusCode)
		}
		raw, err = io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		if err != nil {
			t.Fatalf("read live links: %v", err)
		}
	} else {
		var err error
		raw, err = os.ReadFile(spec)
		if err != nil {
			t.Fatalf("read live links: %v", err)
		}
	}
	var links []string
	for _, line := range strings.Split(string(raw), "\n") {
		if line = strings.TrimSpace(line); line != "" && !strings.HasPrefix(line, "#") {
			links = append(links, line)
		}
	}
	if len(links) == 0 {
		t.Fatal("live links file is empty")
	}
	return links
}

func linkLabel(link string, i int) string {
	idx := strings.LastIndexByte(link, '#')
	if idx < 0 {
		return "link"
	}
	label := strings.TrimSpace(link[idx+1:])
	if label == "" || len(label) > 40 {
		return "link"
	}
	for _, r := range label {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_':
		default:
			return "link"
		}
	}
	return label
}

// newLiveChecker builds the full Checker used by the live tests: real IP and
// content probes through the proxy, the E2E serving-path probe enabled, and
// allowBogon on because the test servers live on the LAN/loopback. Never used
// in production. selfIP is a TEST-NET address so a real exit IP never matches.
func newLiveChecker() *Checker {
	cfg := &Config{}
	cfg.Checker.SelfIPURLs = []string{"https://api.ipify.org"}
	cfg.Checker.E2EProbe = true
	cfg.Checker.TCPTimeout = Duration{8 * time.Second}
	cfg.Checker.ConnectT = Duration{10 * time.Second}
	cfg.Checker.TLSHandshake = Duration{8 * time.Second}
	cfg.Checker.ResponseT = Duration{15 * time.Second}
	cfg.Checker.TotalT = Duration{30 * time.Second}
	cfg.Checker.Budget = Duration{60 * time.Second}
	checker := &Checker{
		cfg:        cfg,
		selfIP:     net.ParseIP("203.0.113.1"),
		ipRe:       reAnyIP,
		allowBogon: true, // LAN/loopback test servers only
	}
	checker.tests = []ContentTest{{
		Name:        "httpbin.org/ip",
		URL:         "https://httpbin.org/ip",
		MustContain: []string{`"origin":`},
	}}
	return checker
}

// checkLive runs the checker with one retry: public probe services (and the
// shared upstream) can hiccup; one retry keeps the opt-in test honest.
func checkLive(t *testing.T, checker *Checker, cand Candidate) *Proxy {
	t.Helper()
	var found *Proxy
	var err error
	for attempt := 0; attempt < 2; attempt++ {
		found, err = checker.Check(cand)
		if err == nil && found != nil {
			return found
		}
	}
	if err != nil {
		t.Fatalf("Check failed: %v", err)
	}
	t.Fatal("Check returned no proxy")
	return nil
}

func TestLiveLinks(t *testing.T) {
	links := loadLiveLinks(t)
	e := liveExtractor(t)
	for i, link := range links {
		t.Run(linkLabel(link, i), func(t *testing.T) {
			cands := e.Extract([]byte("proxies:\n" + link + "\n"))
			if len(cands) == 0 {
				t.Fatal("extractor missed the link")
			}
			cand := cands[0]
			if cand.Schema == "" {
				t.Fatalf("extracted candidate has no schema (port %d)", cand.Port)
			}
			if cand.VLESSFlow == vlessFlowVision && !vlessVisionSupported {
				t.Skip("VLESS Vision requires -tags with_utls")
			}
			if cand.VLESSPbk != "" && !vlessVisionSupported {
				t.Skip("VLESS REALITY requires -tags with_utls")
			}

			p, err := ParseProxyLine(link)
			if err != nil {
				t.Fatalf("ParseProxyLine: %v", err)
			}
			if p.Schema != cand.Schema || p.Host != cand.Host || p.Port != cand.Port {
				t.Fatalf("extract and ParseProxyLine disagree: %s://%s:%d vs %s://%s:%d",
					cand.Schema, cand.Host, cand.Port, p.Schema, p.Host, p.Port)
			}
			if p.URLLen() != len(p.URL()) || string(p.AppendURL(nil)) != p.URL() {
				t.Fatal("URL renderers disagree")
			}
			if p2, err := ParseProxyLine(p.URL()); err != nil || p2.Key() != p.Key() {
				t.Fatal("URL round trip changed the proxy")
			}

			// Serving transport path: ForwardDialer -> dialFor -> dialVLESS /
			// dialTrojan / dialSS / dialHysteria2 / dialTUIC, over real HTTPS.
			cfg := testServerConfig(2, 3)
			bucket := NewBucket(4)
			if !bucket.Add(p) {
				t.Fatal("bucket rejected the live proxy")
			}
			pt := NewProxyTransport(cfg, NewForwardDialer(bucket, cfg))
			client := &http.Client{Transport: pt, Timeout: 20 * time.Second}
			ok := false
			last := "no attempts"
			for attempt := 0; attempt < 2 && !ok; attempt++ {
				resp, err := client.Get("https://httpbin.org/ip")
				if err != nil {
					last = err.Error()
					continue
				}
				body, rerr := io.ReadAll(io.LimitReader(resp.Body, 16<<10))
				_ = resp.Body.Close()
				if rerr != nil {
					last = "body: " + rerr.Error()
					continue
				}
				last = "status " + strconv.Itoa(resp.StatusCode)
				ok = resp.StatusCode == http.StatusOK && strings.Contains(string(body), `"origin":`)
			}
			if !ok {
				t.Fatalf("HTTPS GET through the serving transport failed: %s", last)
			}
			if p.ConsecFails() != 0 {
				t.Fatalf("serving path charged %d consecutive failures to a working proxy", p.ConsecFails())
			}

			found := checkLive(t, newLiveChecker(), cand)
			if found.Schema != cand.Schema || found.GetVLESSUUID() != cand.VLESSUUID {
				t.Fatal("Check returned a different proxy")
			}
			if found.Latency() <= 0 {
				t.Fatal("Check did not record a latency")
			}
		})
	}
}
