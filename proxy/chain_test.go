package proxy

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"strconv"
	"testing"
	"time"
)

func startChainEchoTCP(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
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
	return ln.Addr().String()
}

// startChainHTTPProxy is a minimal HTTP CONNECT proxy that tunnels to the
// requested host:port.
func startChainHTTPProxy(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				br := bufio.NewReader(c)
				req, err := http.ReadRequest(br)
				if err != nil || req.Method != http.MethodConnect {
					return
				}
				up, err := net.Dial("tcp", req.Host)
				if err != nil {
					_, _ = c.Write([]byte("HTTP/1.1 502 Bad Gateway\r\n\r\n"))
					return
				}
				defer func() { _ = up.Close() }()
				_, _ = c.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
				go func() { _, _ = io.Copy(up, br) }()
				_, _ = io.Copy(c, up)
			}(c)
		}
	}()
	return ln.Addr().String()
}

// startChainSocks5Proxy is a minimal SOCKS5 CONNECT server (no auth).
func startChainSocks5Proxy(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				var hdr [2]byte
				if _, err := io.ReadFull(c, hdr[:]); err != nil {
					return
				}
				m := make([]byte, int(hdr[1]))
				if _, err := io.ReadFull(c, m); err != nil {
					return
				}
				_, _ = c.Write([]byte{5, 0})
				var req [4]byte
				if _, err := io.ReadFull(c, req[:]); err != nil {
					return
				}
				host, port, err := readSocks5Addr(c, req[3], false)
				if err != nil || req[1] != 1 {
					_, _ = c.Write([]byte{5, 7, 0, 1, 0, 0, 0, 0, 0, 0})
					return
				}
				up, err := net.Dial("tcp", net.JoinHostPort(host, strconv.Itoa(port)))
				if err != nil {
					_, _ = c.Write([]byte{5, 5, 0, 1, 0, 0, 0, 0, 0, 0})
					return
				}
				defer func() { _ = up.Close() }()
				_, _ = c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
				go func() { _, _ = io.Copy(up, c) }()
				_, _ = io.Copy(c, up)
			}(c)
		}
	}()
	return ln.Addr().String()
}

func TestChainDialerHTTPAndSocks5(t *testing.T) {
	target := startChainEchoTCP(t)
	cases := []struct {
		name, scheme, proxyAddr string
	}{
		{"http connect", "http", startChainHTTPProxy(t)},
		{"socks5", "socks5", startChainSocks5Proxy(t)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, err := NewChainDialer(tc.scheme + "://" + tc.proxyAddr)
			if err != nil {
				t.Fatalf("NewChainDialer: %v", err)
			}
			ctx := withChain(context.Background(), c)
			conn, err := dialTCP(ctx, 3*time.Second, "tcp", target)
			if err != nil {
				t.Fatalf("dialTCP: %v", err)
			}
			defer func() { _ = conn.Close() }()
			_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
			if _, err := conn.Write([]byte("ping")); err != nil {
				t.Fatal(err)
			}
			buf := make([]byte, 4)
			if _, err := io.ReadFull(conn, buf); err != nil {
				t.Fatal(err)
			}
			if string(buf) != "ping" {
				t.Fatalf("echo = %q, want ping", buf)
			}
		})
	}
}

func TestChainDialerValidation(t *testing.T) {
	if _, err := NewChainDialer("socks4://127.0.0.1:1080"); err == nil {
		t.Fatal("socks4 chain accepted")
	}
	if _, err := NewChainDialer("not a url"); err == nil {
		t.Fatal("bad chain URL accepted")
	}
	if _, err := NewChainDialer("http://127.0.0.1:8080"); err != nil {
		t.Fatalf("http chain rejected: %v", err)
	}
}
