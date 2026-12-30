package proxy

import (
	"net"
	"testing"
)

func TestSocks5UserPassAuthReturnsSessionUser(t *testing.T) {
	client, server := net.Pipe()
	defer func() { _ = client.Close() }()
	defer func() { _ = server.Close() }()
	s := &Socks5Server{authUsers: map[string]string{"alice": "pw"}}
	done := make(chan struct{})
	var got string
	var ok bool
	go func() {
		defer close(done)
		got, ok = s.handleUserPassAuth(server)
	}()
	// RFC 1929: version, ulen, user, plen, pass.
	_, _ = client.Write([]byte{0x01, 5, 'a', 'l', 'i', 'c', 'e', 2, 'p', 'w'})
	reply := make([]byte, 2)
	if _, err := client.Read(reply); err != nil {
		t.Fatalf("auth reply: %v", err)
	}
	<-done
	if !ok || got != "alice" {
		t.Fatalf("auth = (%q, %v), want (alice, true)", got, ok)
	}
	if reply[0] != 0x01 || reply[1] != 0x00 {
		t.Fatalf("auth reply = %v, want [1 0]", reply)
	}
}
