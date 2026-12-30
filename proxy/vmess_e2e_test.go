package proxy

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	vmess "github.com/sagernet/sing-vmess"
	M "github.com/sagernet/sing/common/metadata"
)

func TestVMessTLSLocalEcho(t *testing.T) {
	cert, err := LoadOrCreateTLS("", "")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = raw.Close() })
	service := vmess.NewService[string](vlessEchoHandler{})
	if err := service.UpdateUsers([]string{"test"}, []string{testVLESSUUID}, []int{0}); err != nil {
		t.Fatalf("UpdateUsers: %v", err)
	}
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
	host, portStr, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	port, _ := net.LookupPort("tcp", portStr)
	p := &Proxy{Schema: "vmess", Host: host, Port: port, meta: &ProxyMeta{}}
	p.SetVMess(testVLESSUUID, "auto", 0, "localhost", "", false)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := dialVMess(p, 5*time.Second, ctx, "tcp", "example.com:80")
	if err != nil {
		t.Fatalf("dialVMess: %v", err)
	}
	defer func() { _ = conn.Close() }()
	payload := make([]byte, 8*1024)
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
