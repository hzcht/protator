//go:build with_utls && !race

package proxy

import (
	"context"
	"io"
	"net"
	"testing"
	"time"

	"github.com/sagernet/sing-vmess/vless"
)

// The race build enables checkptr, which rejects sing-vmess's reflection into
// crypto/tls internals. The Vision path is exercised by the normal test builds
// (Linux/Windows, with_utls); this file skips only the race-instrumented run.
func TestVLESSVisionLocalEcho(t *testing.T) {
	host, portText := startVLESSServer(t, testVLESSUUID, vless.FlowVision)
	port, err := net.LookupPort("tcp", portText)
	if err != nil {
		t.Fatal(err)
	}
	p := &Proxy{Schema: "vless", Host: host, Port: port, meta: &ProxyMeta{}}
	p.SetVLESS(testVLESSUUID, vlessFlowVision, "localhost", "", "", "", false)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := dialVLESS(p, 5*time.Second, ctx, "tcp", "example.com:80")
	if err != nil {
		t.Fatalf("dialVLESS Vision: %v", err)
	}
	defer func() { _ = conn.Close() }()
	payload := make([]byte, 32*1024)
	for i := range payload {
		payload[i] = byte(i)
	}
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := conn.Write(payload); err != nil {
		t.Fatalf("write: %v", err)
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("read: %v", err)
	}
	for i := range got {
		if got[i] != payload[i] {
			t.Fatalf("payload mismatch at %d", i)
		}
	}
}
