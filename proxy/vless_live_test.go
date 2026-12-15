package proxy

import (
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Live end-to-end tests against a real VLESS server. They are opt-in:
// PROTATOR_LIVE_VLESS_SUB points at an Xray client subscription (a JSON array
// of configs, each with a vless outbound), either a local path or an http(s)
// URL. Without it every test below skips, so unit runs never touch the network.
//
// The configs carry real credentials: nothing here prints a link or a UUID;
// failures name the profile's remarks only.
//
// Run against the LAN test server (see docs/DEVELOPER.md):
//
//	PROTATOR_LIVE_VLESS_SUB=http://192.168.31.137:8080/vpn1.json \
//	  go test -tags with_utls ./proxy -run TestLiveVLESS -v

type liveXrayConfig struct {
	Remarks   string `json:"remarks"`
	Outbounds []struct {
		Protocol string `json:"protocol"`
		Settings struct {
			Vnext []struct {
				Address string `json:"address"`
				Port    int    `json:"port"`
				Users   []struct {
					ID         string `json:"id"`
					Flow       string `json:"flow"`
					Encryption string `json:"encryption"`
				} `json:"users"`
			} `json:"vnext"`
		} `json:"settings"`
		StreamSettings struct {
			Network     string `json:"network"`
			Security    string `json:"security"`
			TLSSettings *struct {
				ServerName  string `json:"serverName"`
				Fingerprint string `json:"fingerprint"`
			} `json:"tlsSettings"`
			RealitySettings *struct {
				ServerName  string `json:"serverName"`
				Fingerprint string `json:"fingerprint"`
				PublicKey   string `json:"publicKey"`
				ShortID     string `json:"shortId"`
				SpiderX     string `json:"spiderX"`
			} `json:"realitySettings"`
		} `json:"streamSettings"`
	} `json:"outbounds"`
}

type liveVLESSProfile struct {
	remarks string
	host    string
	port    int
	uuid    string
	flow    string
	noTLS   bool
	// query carries the non-default stream params (sni/pbk/sid/spider/fp).
	security string
	sni      string
	pbk      string
	sid      string
	spider   string
	fp       string
}

func (p liveVLESSProfile) link() string {
	q := url.Values{}
	q.Set("encryption", "none")
	q.Set("type", "tcp")
	q.Set("security", p.security)
	if p.flow != "" {
		q.Set("flow", p.flow)
	}
	if p.sni != "" {
		q.Set("sni", p.sni)
	}
	if p.pbk != "" {
		q.Set("pbk", p.pbk)
	}
	if p.sid != "" {
		q.Set("sid", p.sid)
	}
	if p.spider != "" {
		q.Set("spiderX", p.spider)
	}
	if p.fp != "" {
		q.Set("fp", p.fp)
	}
	u := url.URL{
		Scheme:   "vless",
		User:     url.User(p.uuid),
		Host:     net.JoinHostPort(p.host, strconv.Itoa(p.port)),
		RawQuery: q.Encode(),
		Fragment: p.remarks,
	}
	// url.URL escapes the fragment; the link is only fed to our own parsers.
	return u.String()
}

func (c liveXrayConfig) vlessProfile() (liveVLESSProfile, bool) {
	for _, ob := range c.Outbounds {
		if ob.Protocol != "vless" || len(ob.Settings.Vnext) == 0 {
			continue
		}
		v := ob.Settings.Vnext[0]
		if v.Address == "" || v.Port <= 0 || len(v.Users) == 0 || v.Users[0].ID == "" {
			continue
		}
		sec := strings.ToLower(ob.StreamSettings.Security)
		if sec == "" {
			sec = "none"
		}
		p := liveVLESSProfile{
			remarks:  c.Remarks,
			host:     v.Address,
			port:     v.Port,
			uuid:     v.Users[0].ID,
			flow:     v.Users[0].Flow,
			noTLS:    sec == "none",
			security: sec,
		}
		if ts := ob.StreamSettings.TLSSettings; ts != nil {
			p.sni, p.fp = ts.ServerName, ts.Fingerprint
		}
		if rs := ob.StreamSettings.RealitySettings; rs != nil {
			p.sni, p.fp = rs.ServerName, rs.Fingerprint
			p.pbk, p.sid, p.spider = rs.PublicKey, rs.ShortID, rs.SpiderX
		}
		return p, true
	}
	return liveVLESSProfile{}, false
}

// fetchLiveSubscription reads PROTATOR_LIVE_VLESS_SUB (file path or http(s)
// URL). Tests skip when the variable is unset.
func fetchLiveSubscription(t *testing.T) []byte {
	t.Helper()
	spec := strings.TrimSpace(os.Getenv("PROTATOR_LIVE_VLESS_SUB"))
	if spec == "" {
		t.Skip("PROTATOR_LIVE_VLESS_SUB not set (opt-in live VLESS test)")
	}
	if strings.HasPrefix(spec, "http://") || strings.HasPrefix(spec, "https://") {
		client := &http.Client{Timeout: 10 * time.Second}
		resp, err := client.Get(spec)
		if err != nil {
			t.Fatalf("fetch subscription: %v", err)
		}
		defer func() { _ = resp.Body.Close() }()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("fetch subscription: status %d", resp.StatusCode)
		}
		raw, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
		if err != nil {
			t.Fatalf("read subscription: %v", err)
		}
		return raw
	}
	raw, err := os.ReadFile(spec)
	if err != nil {
		t.Fatalf("read subscription: %v", err)
	}
	return raw
}

func parseLiveVLESSProfiles(t *testing.T, raw []byte) []liveVLESSProfile {
	t.Helper()
	var cfgs []liveXrayConfig
	if err := json.Unmarshal(raw, &cfgs); err != nil {
		t.Fatalf("parse subscription: %v", err)
	}
	var out []liveVLESSProfile
	for _, c := range cfgs {
		if p, ok := c.vlessProfile(); ok {
			out = append(out, p)
		}
	}
	if len(out) == 0 {
		t.Fatal("subscription has no vless outbound")
	}
	return out
}

// loadLiveVLESSProfiles reads PROTATOR_LIVE_VLESS_SUB (file path or http(s)
// URL) and returns one profile per config that carries a vless outbound.
func loadLiveVLESSProfiles(t *testing.T) []liveVLESSProfile {
	t.Helper()
	return parseLiveVLESSProfiles(t, fetchLiveSubscription(t))
}

// TestLiveVLESSSubscription checks that every profile in the subscription
// survives the production extraction and parse/serialize path.
func TestLiveVLESSSubscription(t *testing.T) {
	raw := fetchLiveSubscription(t)
	profiles := parseLiveVLESSProfiles(t, raw)
	// The subscription document itself is also a supported source format.
	sub, ok := ParseSubscription(raw)
	if !ok {
		t.Fatal("live subscription not recognised by ParseSubscription")
	}
	if len(sub) != len(profiles) {
		t.Fatalf("ParseSubscription returned %d candidates, want %d profiles", len(sub), len(profiles))
	}
	e := liveExtractor(t)
	for _, prof := range profiles {
		t.Run(prof.remarks, func(t *testing.T) {
			link := prof.link()
			cands := e.Extract([]byte("proxies:\n" + link + "\n"))
			var got *Candidate
			for i := range cands {
				if cands[i].Schema == "vless" {
					got = &cands[i]
					break
				}
			}
			if got == nil {
				t.Fatalf("%s: extractor missed the vless share link", prof.remarks)
			}
			if got.Host != prof.host || got.Port != prof.port || got.VLESSUUID != prof.uuid {
				t.Fatalf("%s: extracted host/port/uuid mismatch", prof.remarks)
			}
			if got.VLESSNoTLS != prof.noTLS || got.VLESSFlow != prof.flow {
				t.Fatalf("%s: extracted security/flow mismatch: noTLS=%v flow=%q", prof.remarks, got.VLESSNoTLS, got.VLESSFlow)
			}
			p, err := ParseProxyLine(link)
			if err != nil {
				t.Fatalf("%s: ParseProxyLine: %v", prof.remarks, err)
			}
			if p.Schema != "vless" || p.Host != prof.host || p.Port != prof.port || p.GetVLESSUUID() != prof.uuid {
				t.Fatalf("%s: ParseProxyLine produced a different proxy", prof.remarks)
			}
			p2, err := ParseProxyLine(p.URL())
			if err != nil {
				t.Fatalf("%s: re-parse URL: %v", prof.remarks, err)
			}
			if p2.Key() != p.Key() {
				t.Fatalf("%s: URL round trip changed the key", prof.remarks)
			}
			if p.URLLen() != len(p.URL()) || string(p.AppendURL(nil)) != p.URL() {
				t.Fatalf("%s: URL renderers disagree", prof.remarks)
			}
		})
	}
}

// TestLiveVLESSDial carries a real HTTPS request through the serving transport
// (ForwardDialer -> central dial dispatch -> dialVLESS -> sing-vmess) against
// the first profile of the subscription.
func TestLiveVLESSDial(t *testing.T) {
	profiles := loadLiveVLESSProfiles(t)
	prof := profiles[0]
	if prof.flow == vlessFlowVision && !vlessVisionSupported {
		t.Skip("VLESS Vision requires -tags with_utls")
	}
	p, err := ParseProxyLine(prof.link())
	if err != nil {
		t.Fatalf("%s: ParseProxyLine: %v", prof.remarks, err)
	}

	cfg := testServerConfig(2, 3)
	bucket := NewBucket(4)
	if !bucket.Add(p) {
		t.Fatal("bucket rejected the live proxy")
	}
	fwd := NewForwardDialer(bucket, cfg)
	pt := NewProxyTransport(cfg, fwd)
	client := &http.Client{Transport: pt, Timeout: 20 * time.Second}

	resp, err := client.Get("https://httpbin.org/ip")
	if err != nil {
		t.Fatalf("%s: GET through VLESS: %v", prof.remarks, err)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 16<<10))
	_ = resp.Body.Close()
	if err != nil {
		t.Fatalf("%s: read body: %v", prof.remarks, err)
	}
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), `"origin":`) {
		t.Fatalf("%s: unexpected response %d: %q", prof.remarks, resp.StatusCode, body)
	}
	if p.ConsecFails() != 0 {
		t.Fatalf("%s: serving path charged %d consecutive failures to a working proxy", prof.remarks, p.ConsecFails())
	}
}

// TestLiveVLESSThroughChecker runs the full validation pipeline (pre-dial,
// exit-IP, e2e tunnel probe, content test) against the real server.
func TestLiveVLESSThroughChecker(t *testing.T) {
	profiles := loadLiveVLESSProfiles(t)
	prof := profiles[0]
	if prof.flow == vlessFlowVision && !vlessVisionSupported {
		t.Skip("VLESS Vision requires -tags with_utls")
	}
	if prof.security == "reality" && !vlessVisionSupported {
		t.Skip("REALITY requires -tags with_utls")
	}
	cand := Candidate{
		Schema:      "vless",
		Host:        prof.host,
		Port:        prof.port,
		VLESSUUID:   prof.uuid,
		VLESSFlow:   prof.flow,
		VLESSSNI:    prof.sni,
		VLESSPbk:    prof.pbk,
		VLESSSid:    prof.sid,
		VLESSSpider: prof.spider,
		VLESSFP:     prof.fp,
		VLESSNoTLS:  prof.noTLS,
	}

	found := checkLive(t, newLiveChecker(), cand)
	if found.Schema != "vless" || found.GetVLESSUUID() != prof.uuid {
		t.Fatalf("%s: Check returned a different proxy", prof.remarks)
	}
	if found.Latency() <= 0 {
		t.Fatalf("%s: Check did not record a latency", prof.remarks)
	}
}
