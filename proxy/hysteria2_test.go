package proxy

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	hy2server "github.com/hzcht/protator/third_party/hysteria/server"
)

func TestParseHysteria2URL(t *testing.T) {
	cases := []struct {
		name     string
		url      string
		auth     string
		sni      string
		insecure bool
		schema   string
	}{
		{"hy2", "hy2://secret@1.2.3.4:443?sni=example.com&insecure=1", "secret", "example.com", true, "hy2"},
		{"hysteria2", "hysteria2://secret@1.2.3.4:443", "secret", "", false, "hy2"},
		{"no auth", "hy2://1.2.3.4:443?sni=example.com", "", "example.com", false, "hy2"},
		{"auth query", "hy2://ignored@1.2.3.4:443?auth=secret", "secret", "", false, "hy2"},
		{"encoded auth", "hy2://user%40example.com@1.2.3.4:443", "user@example.com", "", false, "hy2"},
		{"peer", "hy2://secret@1.2.3.4:443?peer=example.com", "secret", "example.com", false, "hy2"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, ok := parseHysteria2URL(tc.url)
			if !ok {
				t.Fatalf("parseHysteria2URL(%q) rejected", tc.url)
			}
			if c.Schema != tc.schema || c.Host != "1.2.3.4" || c.Port != 443 ||
				c.Hy2Auth != tc.auth || c.Hy2SNI != tc.sni || c.Hy2Insecure != tc.insecure {
				t.Fatalf("unexpected candidate: %+v", c)
			}
		})
	}
}

func TestParseHysteria2URLRejectsUnsupported(t *testing.T) {
	for _, raw := range []string{
		"hy2://secret@1.2.3.4", "hy2://secret@1.2.3.4:99999",
		"hy2://secret@1.2.3.4:443?obfs=salamander",
		"hy2://secret@1.2.3.4:443?obfs=salamander&obfs-password=x",
		"hy2://secret@1.2.3.4:443?mport=10000-20000",
		"hy2://secret@1.2.3.4:443?pinSHA256=abc",
		"hy2://secret@1.2.3.4:443?insecure=maybe",
		"hysteria2://secret@bad host:443", "http://secret@1.2.3.4:443",
	} {
		if c, ok := parseHysteria2URL(raw); ok {
			t.Fatalf("accepted unsupported %q: %+v", raw, c)
		}
	}
}

func TestHysteria2URLRoundTrip(t *testing.T) {
	p, err := ParseProxyLine("hysteria2://user%40x@1.2.3.4:443?sni=example.com&insecure=1#tag")
	if err != nil {
		t.Fatal(err)
	}
	if p.Schema != "hy2" || p.GetHy2Auth() != "user@x" || p.GetHy2SNI() != "example.com" || !p.GetHy2Insecure() {
		t.Fatalf("unexpected proxy: %+v", p)
	}
	q, err := ParseProxyLine(p.URL())
	if err != nil {
		t.Fatal(err)
	}
	if q.URL() != p.URL() || q.Key() != p.Key() || q.GetHy2Auth() != p.GetHy2Auth() || q.GetHy2SNI() != p.GetHy2SNI() || q.GetHy2Insecure() != p.GetHy2Insecure() {
		t.Fatalf("round trip mismatch: %q -> %q", p.URL(), q.URL())
	}
}

func TestExtractHysteria2Links(t *testing.T) {
	e, err := NewExtractor(nil)
	if err != nil {
		t.Fatal(err)
	}
	got := e.Extract([]byte("a hy2://secret@1.2.3.4:443?insecure=1 b HYSTERIA2://secret@[::1]:443 c"))
	if len(got) != 2 {
		t.Fatalf("got %+v", got)
	}
	for _, c := range got {
		if c.Schema != "hy2" || c.Hy2Auth != "secret" {
			t.Fatalf("unexpected candidate: %+v", c)
		}
	}
}

// hy2TestOutbound is a real Hysteria2 server outbound backed by TCP.
type hy2TestOutbound struct{}

func (hy2TestOutbound) TCP(_ *hy2server.RequestInfo, reqAddr string) (net.Conn, error) {
	return net.DialTimeout("tcp", reqAddr, 5*time.Second)
}

func (hy2TestOutbound) UDP(_ *hy2server.RequestInfo, _ string) (hy2server.UDPConn, error) {
	return nil, io.ErrClosedPipe
}
func (hy2TestOutbound) CheckUDP(_ *hy2server.RequestInfo, _ string) error { return nil }

type hy2TestAuthenticator struct{ auth string }

func (a hy2TestAuthenticator) Authenticate(_ net.Addr, auth string, _ uint64) (bool, string) {
	return auth == a.auth, "test"
}

func startHy2TestServer(t *testing.T, auth string) *Proxy {
	t.Helper()
	conn, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6loopback, Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	cert, err := LoadOrCreateTLS("", "")
	if err != nil {
		_ = conn.Close()
		t.Fatal(err)
	}
	srv, err := hy2server.NewServer(&hy2server.Config{
		Conn:          conn,
		TLSConfig:     hy2server.TLSConfig{Certificates: []tls.Certificate{cert}},
		Authenticator: hy2TestAuthenticator{auth: auth},
		Outbound:      hy2TestOutbound{},
		DisableUDP:    true,
	})
	if err != nil {
		_ = conn.Close()
		t.Fatal(err)
	}
	go func() {
		defer RecoverPanic("test hysteria2 server")
		_ = srv.Serve()
	}()
	port := conn.LocalAddr().(*net.UDPAddr).Port
	p := &Proxy{Schema: hy2Schema, Host: "::1", Port: port, meta: &ProxyMeta{}}
	p.SetHy2(auth, "", true)
	p.keyCache = p.URL()
	t.Cleanup(func() { _ = srv.Close() })
	return p
}

func startTCPEcho(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		defer RecoverPanic("test echo server")
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				_, _ = io.Copy(c, c)
			}(c)
		}
	}()
	t.Cleanup(func() { _ = ln.Close() })
	return ln.Addr().String()
}

func TestHysteria2EndToEndStress(t *testing.T) {
	hy2 := startHy2TestServer(t, "secret")
	echo := startTCPEcho(t)
	const workers = 12
	const rounds = 4
	payload := make([]byte, 32*1024)
	for i := range payload {
		payload[i] = byte(i)
	}
	errCh := make(chan error, workers*rounds)
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			defer RecoverPanic("test hysteria2 worker")
			for r := 0; r < rounds; r++ {
				if err := hy2RoundTrip(hy2, echo, payload); err != nil {
					errCh <- err
					return
				}
			}
		}(w)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}
}

func hy2RoundTrip(p *Proxy, target string, payload []byte) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := dialProxy(p, 10*time.Second, ctx, "tcp", target)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write(payload); err != nil {
		return err
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, got); err != nil {
		return err
	}
	if string(got) != string(payload) {
		return io.ErrUnexpectedEOF
	}
	return nil
}

func TestHysteria2HTTPTransportEndToEnd(t *testing.T) {
	hy2 := startHy2TestServer(t, "secret")
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer target.Close()
	tr := &http.Transport{
		Proxy:             nil,
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return dialHysteria2(hy2, 10*time.Second, ctx, network, addr)
		},
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: 10 * time.Second}
	for i := 0; i < 8; i++ {
		resp, err := client.Get(target.URL)
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if err != nil || string(body) != "ok" {
			t.Fatalf("response=%q err=%v", body, err)
		}
	}
}

func TestHysteria2CheckerSkipsTCPPreDial(t *testing.T) {
	hy2 := startHy2TestServer(t, "secret")
	self := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("1.1.1.1")) }))
	defer self.Close()
	cfg := &Config{}
	cfg.Checker.SelfIPURLs = []string{self.URL}
	cfg.Checker.TotalT.Duration = 10 * time.Second
	cfg.Checker.Budget.Duration = 10 * time.Second
	cfg.Checker.ConnectT.Duration = 5 * time.Second
	cfg.Checker.TCPTimeout.Duration = 5 * time.Second
	cfg.Checker.ResponseT.Duration = 5 * time.Second
	cfg.Checker.TLSHandshake.Duration = 5 * time.Second
	c := &Checker{cfg: cfg, selfIP: net.ParseIP("9.9.9.9"), ipRe: reAnyIP, allowBogon: true, transportCacheMax: 10}
	cand := Candidate{Schema: hy2Schema, Host: hy2.Host, Port: hy2.Port, Hy2Auth: "secret", Hy2Insecure: true}
	got, err := c.Check(cand)
	if err != nil {
		t.Fatalf("checker rejected hysteria2: %v", err)
	}
	if got.Schema != hy2Schema || got.GetHy2Auth() != "secret" || !got.GetHy2Insecure() {
		t.Fatalf("unexpected checked proxy: %+v", got)
	}
}
