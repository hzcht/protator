package proxy

import (
	"context"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

func TestProxyAuthMapAndAllowed(t *testing.T) {
	users, err := ProxyAuthMap([]string{"alice:s3cret", "bob:p:a:ss"})
	if err != nil {
		t.Fatal(err)
	}
	if !ProxyAuthAllowed(users, "alice", "s3cret") || !ProxyAuthAllowed(users, "bob", "p:a:ss") {
		t.Fatal("valid credentials rejected")
	}
	if ProxyAuthAllowed(users, "alice", "wrong") || ProxyAuthAllowed(users, "eve", "s3cret") {
		t.Fatal("invalid credentials accepted")
	}
	if ProxyAuthAllowed(nil, "", "") {
		t.Fatal("empty auth map must refuse every credential")
	}
	for _, bad := range [][]string{{"nocolon"}, {":pass"}, {"user:"}, {"a:1", "a:2"}} {
		if _, err := ProxyAuthMap(bad); err == nil {
			t.Errorf("ProxyAuthMap(%q) accepted", bad)
		}
	}
}

func TestParseProxyBasicAuth(t *testing.T) {
	tok := base64.StdEncoding.EncodeToString([]byte("user:p@ss:word"))
	for _, h := range []string{"Basic " + tok, "basic " + tok, "BASIC " + tok} {
		u, p, ok := ParseProxyBasicAuth(h)
		if !ok || u != "user" || p != "p@ss:word" {
			t.Errorf("ParseProxyBasicAuth(%q) = %q %q %v", h, u, p, ok)
		}
	}
	for _, bad := range []string{"", "Bearer x", "Basic !!!", "Basic " + base64.StdEncoding.EncodeToString([]byte("nocolon"))} {
		if _, _, ok := ParseProxyBasicAuth(bad); ok {
			t.Errorf("ParseProxyBasicAuth(%q) accepted", bad)
		}
	}
}

func TestDestinationDenylist(t *testing.T) {
	deny, err := ParseDestinationDenylist([]string{"10.0.0.0/8", "127.0.0.1", "fc00::/7"})
	if err != nil {
		t.Fatal(err)
	}
	denied := []string{"10.1.2.3", "127.0.0.1", "localhost", "foo.localhost", "fd12::1"}
	for _, h := range denied {
		if !DestinationDenied(deny, h) {
			t.Errorf("%s should be denied", h)
		}
	}
	if !DestinationDenied(deny, "::ffff:10.0.0.1") {
		t.Error("IPv4-mapped private address should be denied")
	}
	for _, h := range []string{"8.8.8.8", "example.com", "11.0.0.1"} {
		if DestinationDenied(deny, h) {
			t.Errorf("%s should be allowed", h)
		}
	}
	if DestinationDenied(nil, "127.0.0.1") || DestinationDenied(nil, "localhost") {
		t.Error("empty denylist must allow all")
	}
	for _, bad := range []string{"10.0.0.0/99", "not-an-ip", "1.2.3.4/33"} {
		if _, err := ParseDestinationDenylist([]string{bad}); err == nil {
			t.Errorf("bad denylist entry %q accepted", bad)
		}
	}
}

func TestListenAddrLoopback(t *testing.T) {
	for _, a := range []string{"127.0.0.1:80", "[::1]:8080", "localhost:9000"} {
		if !ListenAddrLoopback(a) {
			t.Errorf("%s should be loopback", a)
		}
	}
	for _, a := range []string{"0.0.0.0:80", ":8080", "[::]:80", "192.168.1.2:80"} {
		if ListenAddrLoopback(a) {
			t.Errorf("%s should not be loopback", a)
		}
	}
}

func TestFrontSecurityConfigValidation(t *testing.T) {
	base := func() *Config {
		c := &Config{}
		c.Server.Listen = "0.0.0.0:8080"
		c.Server.ListenHTTPS = "0.0.0.0:8443"
		c.Socks5.Enabled = true
		c.Socks5.Listen = "0.0.0.0:1080"
		return c
	}
	c := base()
	if err := c.fillServerDefaults(); err != nil {
		t.Fatalf("server defaults rejected: %v", err)
	}
	if err := c.validateFrontSecurity(); err != nil {
		t.Fatalf("security defaults rejected: %v", err)
	}
	if len(c.Server.DenyDestinations) == 0 {
		t.Fatal("default deny_destinations missing")
	}

	c = base()
	c.Server.DenyDestinations = []string{"bad-cidr"}
	if err := c.validateFrontSecurity(); err == nil {
		t.Fatal("invalid deny_destinations accepted")
	}

	c = base()
	c.Server.DenyDestinations = []string{"127.0.0.1"}
	c.Server.ProxyAuth = []string{"nocolon"}
	if err := c.validateFrontSecurity(); err == nil {
		t.Fatal("invalid proxy_auth accepted")
	}

	c = base()
	c.Server.DenyDestinations = []string{"127.0.0.1"}
	c.Server.RequireProxyAuth = true
	if err := c.validateFrontSecurity(); err == nil {
		t.Fatal("require_proxy_auth accepted a non-loopback open listener")
	}

	c = base()
	c.Server.Listen = "127.0.0.1:8080"
	c.Server.ListenHTTPS = "127.0.0.1:8443"
	c.Socks5.Listen = "127.0.0.1:1080"
	c.Server.DenyDestinations = []string{"127.0.0.1"}
	c.Server.RequireProxyAuth = true
	if err := c.validateFrontSecurity(); err != nil {
		t.Fatalf("require_proxy_auth rejected loopback: %v", err)
	}

	c = base()
	c.Server.DenyDestinations = []string{"127.0.0.1"}
	c.Server.RequireProxyAuth = true
	c.Server.ProxyAuth = []string{"user:pass"}
	if err := c.validateFrontSecurity(); err != nil {
		t.Fatalf("require_proxy_auth rejected authenticated listener: %v", err)
	}
}

func TestForwardDialerDeniesTarget(t *testing.T) {
	cfg := testServerConfig(1, 1)
	cfg.Server.DenyDestinations = []string{"127.0.0.0/8"}
	fwd := NewForwardDialer(NewBucket(4), cfg)
	before := Stats.DestinationDenied.Load()
	_, err := fwd.DialContext(context.Background(), "tcp", "127.0.0.1:80")
	if !errors.Is(err, ErrDestinationDenied) {
		t.Fatalf("DialContext = %v, want ErrDestinationDenied", err)
	}
	if got := Stats.DestinationDenied.Load(); got != before+1 {
		t.Fatalf("DestinationDenied delta = %d, want 1", got-before)
	}

	// Invalid configuration fails closed rather than becoming open.
	badCfg := testServerConfig(1, 1)
	badCfg.Server.DenyDestinations = []string{"not-a-cidr"}
	bad := NewForwardDialer(NewBucket(4), badCfg)
	if _, err := bad.DialContext(context.Background(), "tcp", "8.8.8.8:80"); !errors.Is(err, ErrDestinationDenied) {
		t.Fatalf("broken denylist did not fail closed: %v", err)
	}
}

func TestServeConnectDeniesTarget(t *testing.T) {
	cfg := testServerConfig(1, 1)
	cfg.Server.DenyDestinations = []string{"127.0.0.0/8"}
	fwd := NewForwardDialer(NewBucket(4), cfg)
	client, server := net.Pipe()
	defer func() { _ = client.Close() }()
	errc := make(chan error, 1)
	go func() { errc <- fwd.ServeConnect(context.Background(), server, "tcp", "127.0.0.1:443") }()
	_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
	data, _ := io.ReadAll(client)
	if err := <-errc; !errors.Is(err, ErrDestinationDenied) {
		t.Fatalf("ServeConnect = %v, want ErrDestinationDenied", err)
	}
	if !strings.Contains(string(data), "403 Forbidden") {
		t.Fatalf("CONNECT denial = %q, want 403", data)
	}
}

// socksAuthConn runs a SOCKS5 session through handle with a configured auth
// map, over net.Pipe, and returns the server-side result after the client
// script finishes. The target request is expected to be denied by policy so
// no upstream bucket is needed.
func TestSocks5UserPassAuth(t *testing.T) {
	cfg := testServerConfig(1, 1)
	cfg.Server.ProxyAuth = []string{"alice:s3cret"}
	cfg.Server.DenyDestinations = []string{"127.0.0.0/8"}
	cfg.Socks5.DialTimeout = Duration{5 * time.Second}
	cfg.Socks5.IdleTimeout = Duration{5 * time.Second}
	fwd := NewForwardDialer(NewBucket(4), cfg)
	srv := NewSocks5Server(cfg, fwd)

	// No-auth greeting when auth is required: 0xFF, no request proceeds.
	c, s := net.Pipe()
	done := make(chan struct{})
	go func() { srv.handle(s); close(done) }()
	_, _ = c.Write([]byte{0x05, 0x01, 0x00})
	var reply [2]byte
	if _, err := io.ReadFull(c, reply[:]); err != nil || reply != [2]byte{0x05, 0xFF} {
		t.Fatalf("no-auth greeting reply = %v, %v; want [5 255]", reply, err)
	}
	_ = c.Close()
	<-done

	// Wrong password: RFC 1929 failure status.
	authFrame := func(user, pass string) []byte {
		frame := []byte{0x01, byte(len(user))}
		frame = append(frame, user...)
		frame = append(frame, byte(len(pass)))
		return append(frame, pass...)
	}
	c, s = net.Pipe()
	done = make(chan struct{})
	go func() { srv.handle(s); close(done) }()
	_, _ = c.Write([]byte{0x05, 0x01, 0x02})
	if _, err := io.ReadFull(c, reply[:]); err != nil || reply != [2]byte{0x05, 0x02} {
		t.Fatalf("greeting reply = %v, %v; want [5 2]", reply, err)
	}
	_, _ = c.Write(authFrame("alice", "wrong!"))
	var authReply [2]byte
	if _, err := io.ReadFull(c, authReply[:]); err != nil || authReply != [2]byte{0x01, 0x01} {
		t.Fatalf("wrong-password auth reply = %v, %v; want [1 1]", authReply, err)
	}
	_ = c.Close()
	<-done

	// Correct credentials, then a denied target: auth succeeds, CONNECT gets
	// 0x02 (not allowed by ruleset).
	c, s = net.Pipe()
	done = make(chan struct{})
	go func() { srv.handle(s); close(done) }()
	_, _ = c.Write([]byte{0x05, 0x01, 0x02})
	if _, err := io.ReadFull(c, reply[:]); err != nil || reply != [2]byte{0x05, 0x02} {
		t.Fatalf("greeting reply = %v, %v; want [5 2]", reply, err)
	}
	_, _ = c.Write(authFrame("alice", "s3cret"))
	if _, err := io.ReadFull(c, authReply[:]); err != nil || authReply != [2]byte{0x01, 0x00} {
		t.Fatalf("good auth reply = %v, %v; want [1 0]", authReply, err)
	}
	_, _ = c.Write([]byte{0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, 0, 80})
	var connReply [10]byte
	if _, err := io.ReadFull(c, connReply[:]); err != nil {
		t.Fatalf("CONNECT reply: %v", err)
	}
	if connReply[0] != 0x05 || connReply[1] != 0x02 {
		t.Fatalf("CONNECT denied reply = %v, want code 0x02", connReply)
	}
	_ = c.Close()
	<-done
}
