package app

import (
	"net"
	"testing"
)

func TestWrapExportTLSRequiresPair(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	if _, err := wrapExportTLS("cert.pem", "", ln); err == nil {
		t.Fatal("cert without key must fail")
	}
	if _, err := wrapExportTLS("", "key.pem", ln); err == nil {
		t.Fatal("key without cert must fail")
	}
}
