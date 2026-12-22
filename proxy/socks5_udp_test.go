package proxy

import (
	"bytes"
	"io"
	"net"
	"strconv"
	"testing"
	"time"
)

func TestReadUDPDest(t *testing.T) {
	// IPv4: RSV(2) FRAG ATYP 1.2.3.4 :80 DATA
	pkt := []byte{0, 0, 0, 1, 1, 2, 3, 4, 0, 80, 'x'}
	host, port, err := readUDPDest(pkt)
	if err != nil || host != "1.2.3.4" || port != 80 {
		t.Fatalf("ipv4 = (%q,%d,%v), want (1.2.3.4,80,nil)", host, port, err)
	}
	// Domain: RSV(2) FRAG ATYP=3 len "ex.com" port
	dom := []byte{0, 0, 0, 3, 6, 'e', 'x', '.', 'c', 'o', 'm', 0x01, 0xBB}
	host, port, err = readUDPDest(dom)
	if err != nil || host != "ex.com" || port != 443 {
		t.Fatalf("domain = (%q,%d,%v)", host, port, err)
	}
	// Fragmented datagram is rejected.
	if _, _, err := readUDPDest([]byte{0, 0, 1, 1, 1, 2, 3, 4, 0, 80}); err == nil {
		t.Fatal("fragmented datagram was accepted")
	}
}

// A UDP ASSOCIATE with no SOCKS5 upstream must answer 0x07 (command not
// supported), not silently relay directly.
func TestSocks5UDPAssociateNoUpstream(t *testing.T) {
	cfg := testServerConfig(1, 1)
	cfg.Socks5.DialTimeout = Duration{2 * time.Second}
	cfg.Socks5.IdleTimeout = Duration{2 * time.Second}
	fwd := NewForwardDialer(NewBucket(4), cfg)
	srv := NewSocks5Server(cfg, fwd)

	c, s := net.Pipe()
	done := make(chan struct{})
	go func() { srv.handle(s); close(done) }()

	_, _ = c.Write([]byte{5, 1, 0})
	var mr [2]byte
	if _, err := io.ReadFull(c, mr[:]); err != nil || mr != [2]byte{5, 0} {
		t.Fatalf("greeting reply = %v err=%v", mr, err)
	}
	_, _ = c.Write([]byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0})
	var rep [10]byte
	if _, err := io.ReadFull(c, rep[:]); err != nil {
		t.Fatalf("reply read: %v", err)
	}
	if rep[0] != 5 || rep[1] != 0x07 {
		t.Fatalf("reply = %v, want code 0x07", rep)
	}
	_ = c.Close()
	<-done
}

// startFakeSocks5UDP starts a minimal SOCKS5 TCP server that accepts UDP
// ASSOCIATE and echoes every datagram back to its sender (so the test
// exercises the relay path without a real UDP target).
func startFakeSocks5UDP(t *testing.T) (addr string, closeFn func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	udp, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		_ = ln.Close()
		t.Fatal(err)
	}
	go func() {
		buf := make([]byte, 65535)
		for {
			n, from, err := udp.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = udp.WriteToUDP(buf[:n], from)
		}
	}()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				var h [2]byte
				if _, err := io.ReadFull(c, h[:]); err != nil {
					return
				}
				m := make([]byte, int(h[1]))
				if _, err := io.ReadFull(c, m); err != nil {
					return
				}
				_, _ = c.Write([]byte{5, 0})
				var req [4]byte
				if _, err := io.ReadFull(c, req[:]); err != nil {
					return
				}
				if _, _, err := readSocks5Addr(c, req[3], true); err != nil {
					return
				}
				if req[1] != 3 {
					_, _ = c.Write([]byte{5, 7, 0, 1, 0, 0, 0, 0, 0, 0})
					return
				}
				ip := net.IPv4(127, 0, 0, 1).To4()
				port := udp.LocalAddr().(*net.UDPAddr).Port
				_, _ = c.Write([]byte{5, 0, 0, 1, ip[0], ip[1], ip[2], ip[3], byte(port >> 8), byte(port)})
				_, _ = io.Copy(io.Discard, c)
			}(c)
		}
	}()
	return ln.Addr().String(), func() {
		_ = ln.Close()
		_ = udp.Close()
	}
}

func TestSocks5UDPAssociateEndToEnd(t *testing.T) {
	upAddr, closeUp := startFakeSocks5UDP(t)
	defer closeUp()
	host, portStr, _ := net.SplitHostPort(upAddr)
	port, _ := strconv.Atoi(portStr)

	cfg := testServerConfig(1, 1)
	cfg.Socks5.DialTimeout = Duration{2 * time.Second}
	cfg.Socks5.IdleTimeout = Duration{2 * time.Second}
	b := NewBucket(8)
	p := &Proxy{Schema: "socks5", Host: host, Port: port, meta: &ProxyMeta{}}
	p.keyCache = p.URL()
	if !b.Add(p) {
		t.Fatal("failed to add upstream socks5 proxy")
	}
	fwd := NewForwardDialer(b, cfg)
	srv := NewSocks5Server(cfg, fwd)

	c, s := net.Pipe()
	done := make(chan struct{})
	go func() { srv.handle(s); close(done) }()

	_, _ = c.Write([]byte{5, 1, 0})
	var mr [2]byte
	if _, err := io.ReadFull(c, mr[:]); err != nil || mr != [2]byte{5, 0} {
		t.Fatalf("greeting reply = %v err=%v", mr, err)
	}
	_, _ = c.Write([]byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0})
	var head [4]byte
	if _, err := io.ReadFull(c, head[:]); err != nil {
		t.Fatalf("associate reply head: %v", err)
	}
	if head[0] != 5 || head[1] != 0 {
		t.Fatalf("associate reply = %v, want success", head)
	}
	ahost, aport, err := readSocks5Addr(c, head[3], true)
	if err != nil {
		t.Fatalf("read bnd addr: %v", err)
	}
	if ahost == "0.0.0.0" {
		ahost = "127.0.0.1"
	}
	relay, err := net.ResolveUDPAddr("udp", net.JoinHostPort(ahost, strconv.Itoa(aport)))
	if err != nil {
		t.Fatal(err)
	}
	uc, err := net.DialUDP("udp", nil, relay)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = uc.Close() }()

	// Encapsulated datagram to 192.0.2.1:53 with payload "ping".
	pkt := []byte{0, 0, 0, 1, 192, 0, 2, 1, 0, 53}
	pkt = append(pkt, "ping"...)
	if _, err := uc.Write(pkt); err != nil {
		t.Fatal(err)
	}
	_ = uc.SetReadDeadline(time.Now().Add(3 * time.Second))
	var buf [1024]byte
	n, err := uc.Read(buf[:])
	if err != nil {
		t.Fatalf("read echoed datagram: %v", err)
	}
	if !bytes.HasSuffix(buf[:n], []byte("ping")) {
		t.Fatalf("echo payload = %q, want suffix ping", buf[:n])
	}
	_ = c.Close()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("handle did not return after control connection closed")
	}
}
