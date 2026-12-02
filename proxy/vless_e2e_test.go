package proxy

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing-vmess/vless"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type vlessEchoHandler struct{}

func (vlessEchoHandler) NewConnectionEx(_ context.Context, conn net.Conn, _ M.Socksaddr, _ M.Socksaddr, onClose N.CloseHandlerFunc) {
	go func() {
		defer func() { _ = conn.Close() }()
		_, _ = io.Copy(conn, conn)
		if onClose != nil {
			onClose(nil)
		}
	}()
}

func (vlessEchoHandler) NewPacketConnectionEx(_ context.Context, _ N.PacketConn, _ M.Socksaddr, _ M.Socksaddr, _ N.CloseHandlerFunc) {
}

func startVLESSServer(t *testing.T, uuid, flow string) (string, string) {
	t.Helper()
	cert, err := LoadOrCreateTLS("", "")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = raw.Close() })
	service := vless.NewService[string](logger.NOP(), vlessEchoHandler{})
	service.UpdateUsers([]string{"test"}, []string{uuid}, []string{flow})
	ln := tls.NewListener(raw, &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"h2", "http/1.1"},
	})
	var wg sync.WaitGroup
	t.Cleanup(func() { wg.Wait() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func(c net.Conn) {
				defer wg.Done()
				if err := service.NewConnection(context.Background(), c, M.SocksaddrFromNet(c.RemoteAddr()), func(error) {}); err != nil {
					_ = c.Close()
				}
			}(conn)
		}
	}()
	host, port, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	return host, port
}

func TestVLESSPlainLocalEcho(t *testing.T) {
	host, portText := startVLESSServer(t, testVLESSUUID, "")
	port, err := net.LookupPort("tcp", portText)
	if err != nil {
		t.Fatal(err)
	}
	p := &Proxy{Schema: "vless", Host: host, Port: port, meta: &ProxyMeta{}}
	p.SetVLESS(testVLESSUUID, "", "localhost", "", "", "", false)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := dialVLESS(p, 5*time.Second, ctx, "tcp", "example.com:80")
	if err != nil {
		t.Fatalf("dialVLESS: %v", err)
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
