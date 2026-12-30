package app

import (
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/hzcht/protator/proxy"
)

func TestLocalListenAddr(t *testing.T) {
	cases := []struct{ in, want string }{
		{"127.0.0.1:8888", "127.0.0.1:8888"},
		{"0.0.0.0:8888", "127.0.0.1:8888"},
		{"[::]:8443", "127.0.0.1:8443"},
		{"localhost:1080", "localhost:1080"},
		{"", ""},
		{"bad", ""},
	}
	for _, c := range cases {
		if got := localListenAddr(c.in); got != c.want {
			t.Errorf("localListenAddr(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestSmokeProxyURL(t *testing.T) {
	u := smokeProxyURL("socks5", "127.0.0.1:1080", "")
	if u.Scheme != "socks5" || u.Host != "127.0.0.1:1080" || u.User != nil {
		t.Errorf("no-auth proxy URL = %v", u)
	}
	u = smokeProxyURL("https", "127.0.0.1:8443", "alice:s3cret")
	if u.Scheme != "https" || u.User == nil {
		t.Fatalf("auth proxy URL = %v", u)
	}
	pass, _ := u.User.Password()
	if u.User.Username() != "alice" || pass != "s3cret" {
		t.Errorf("credentials not round-tripped: %v", u.User)
	}
}

// The smoke must go through the front with the configured proxy auth and
// count two successful requests.
func TestRunSmokeThroughAuthHTTPProxy(t *testing.T) {
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		want := "Basic " + base64.StdEncoding.EncodeToString([]byte("alice:s3cret"))
		if r.Header.Get("Proxy-Authorization") != want {
			w.WriteHeader(http.StatusProxyAuthRequired)
			return
		}
		hits.Add(1)
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	cfg := &proxy.Config{}
	cfg.Server.Listen = srv.Listener.Addr().String()
	cfg.Server.ListenHTTPS = "" // skip the HTTPS front in this test
	cfg.Server.ProxyAuth = []string{"alice:s3cret"}
	cfg.Server.SmokeURL = "http://smoke.invalid/"
	runSmoke(context.Background(), cfg)
	if got := hits.Load(); got != smokeRequestsPerFront {
		t.Fatalf("smoke hits = %d, want %d", got, smokeRequestsPerFront)
	}
}

func TestSmokeFrontsIncludesEnabledOnly(t *testing.T) {
	cfg := &proxy.Config{}
	cfg.Server.Listen = "127.0.0.1:8888"
	cfg.Server.ListenHTTPS = "127.0.0.1:8443"
	fronts := smokeFronts(cfg)
	if len(fronts) != 2 || fronts[0].name != "http" || fronts[1].name != "https" {
		t.Fatalf("fronts without socks5 = %+v", fronts)
	}
	cfg.Socks5.Enabled = true
	cfg.Socks5.Listen = "127.0.0.1:1080"
	fronts = smokeFronts(cfg)
	if len(fronts) != 3 || fronts[2].name != "socks5" || fronts[2].scheme != "socks5" {
		t.Fatalf("fronts with socks5 = %+v", fronts)
	}
	if !strings.Contains(strings.Join([]string{fronts[0].name, fronts[1].name, fronts[2].name}, ","), "socks5") {
		t.Fatal("socks5 front missing")
	}
}
