package proxy

import (
	"io"
	"net"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/websocket"
)

func TestWebSocketTransportRoundTrip(t *testing.T) {
	for _, line := range []string{
		"vless://d342d11e-d424-4583-b36e-524ab1f0afa4@node.example:443?security=tls&type=ws&path=%2Fws&host=cdn.example",
		"trojan://pw@host.example:443?security=tls&type=ws&path=%2Fws&host=cdn.example",
	} {
		p, err := ParseProxyLine(line)
		if err != nil {
			t.Fatalf("parse %q: %v", line, err)
		}
		tr, path, host := p.GetTransport()
		if tr != "ws" || path != "/ws" || host != "cdn.example" {
			t.Fatalf("%q: transport = (%q, %q, %q)", line, tr, path, host)
		}
		u := p.URL()
		if !strings.Contains(u, "type=ws") || !strings.Contains(u, "path=%2Fws") || !strings.Contains(u, "host=cdn.example") {
			t.Fatalf("%q: rendered URL lost transport: %q", line, u)
		}
		q, err := ParseProxyLine(u)
		if err != nil {
			t.Fatalf("reparse %q: %v", u, err)
		}
		tr2, path2, host2 := q.GetTransport()
		if q.Key() != p.Key() || tr2 != tr || path2 != path || host2 != host {
			t.Fatalf("round trip changed transport: %q -> %q", line, u)
		}
	}
	if _, err := ParseProxyLine("vless://d342d11e-d424-4583-b36e-524ab1f0afa4@node.example:443?type=ws&flow=xtls-rprx-vision"); err == nil {
		t.Fatal("VLESS Vision over ws must be rejected")
	}
	if _, ok := parseVLESSURL("vless://d342d11e-d424-4583-b36e-524ab1f0afa4@node.example:443?type=ws&flow=xtls-rprx-vision"); ok {
		t.Fatal("VLESS Vision over ws must be rejected at extraction")
	}
}

func TestWrapWSConnHandshake(t *testing.T) {
	var gotPath, gotHost string
	srv := httptest.NewServer(websocket.Handler(func(ws *websocket.Conn) {
		gotPath = ws.Request().URL.Path
		gotHost = ws.Request().Host
		buf := make([]byte, 4)
		n, err := ws.Read(buf)
		if err != nil {
			return
		}
		_, _ = ws.Write(buf[:n])
	}))
	defer srv.Close()
	host, portStr, _ := net.SplitHostPort(strings.TrimPrefix(srv.URL, "http://"))
	port, _ := strconv.Atoi(portStr)
	raw, err := net.Dial("tcp", net.JoinHostPort(host, portStr))
	if err != nil {
		t.Fatal(err)
	}
	p := &Proxy{Schema: "vless", Host: host, Port: port}
	ws, err := wrapWSConn(raw, 3*time.Second, p, "/x", "ws.example")
	if err != nil {
		_ = raw.Close()
		t.Fatalf("wrapWSConn: %v", err)
	}
	defer func() { _ = ws.Close() }()
	if _, err := ws.Write([]byte("ping")); err != nil {
		t.Fatalf("write: %v", err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(ws, buf); err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(buf) != "ping" || gotPath != "/x" || gotHost != "ws.example" {
		t.Fatalf("echo=%q path=%q host=%q", buf, gotPath, gotHost)
	}
}
