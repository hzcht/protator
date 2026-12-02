package proxy

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"math/big"
	"net"
	"testing"
	"time"

	utls "github.com/metacubex/utls"
)

func TestDecodeREALITYShortID(t *testing.T) {
	id, err := decodeREALITYShortID("abcdef0102030405")
	if err != nil {
		t.Fatal(err)
	}
	want := [8]byte{0xab, 0xcd, 0xef, 1, 2, 3, 4, 5}
	if id != want {
		t.Fatalf("got %#x want %#x", id, want)
	}
	for _, bad := range []string{"0", "abcdef010203040500", "xyz", "0x01"} {
		if _, err := decodeREALITYShortID(bad); err == nil {
			t.Fatalf("accepted invalid sid %q", bad)
		}
	}
	if id, err := decodeREALITYShortID(""); err != nil || id != [8]byte{} {
		t.Fatalf("empty sid = %#x, %v", id, err)
	}
}

func TestVerifyREALITYPeerCertificateRejectsUnauthenticated(t *testing.T) {
	if err := verifyREALITYPeerCertificate(nil, []byte("key")); err == nil {
		t.Fatal("accepted missing certificate")
	}
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "REALITY"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	if err := verifyREALITYPeerCertificate([][]byte{der}, []byte("wrong auth key")); err == nil {
		t.Fatal("accepted non-REALITY certificate signature")
	}
}

func TestApplyREALITYSessionIDUpdatesWire(t *testing.T) {
	left, right := net.Pipe()
	defer func() { _ = left.Close() }()
	defer func() { _ = right.Close() }()
	uconn := utls.UClient(left, &utls.Config{
		ServerName: "example.com", InsecureSkipVerify: true,
		MinVersion: utls.VersionTLS13, MaxVersion: utls.VersionTLS13,
	}, utls.HelloChrome_Auto)
	if err := uconn.BuildHandshakeState(); err != nil {
		t.Fatal(err)
	}
	hello := uconn.HandshakeState.Hello
	before := append([]byte(nil), hello.Raw[39:71]...)
	authKey := bytes.Repeat([]byte{0x42}, 32)
	var shortID [8]byte
	copy(shortID[:], []byte{1, 2, 3, 4, 5, 6, 7, 8})
	now := time.Unix(1700000000, 0)
	if err := applyREALITYSessionID(hello, authKey, shortID, now); err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(before, hello.Raw[39:71]) {
		t.Fatal("Raw still carries the pre-REALITY session ID")
	}
	if !bytes.Equal(hello.Raw[39:71], hello.SessionId) {
		t.Fatal("Raw and SessionId diverged")
	}
	aad := append([]byte(nil), hello.Raw...)
	clear(aad[39:71])
	block, err := aes.NewCipher(authKey)
	if err != nil {
		t.Fatal(err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := aead.Open(nil, hello.Random[20:32], hello.Raw[39:71], aad)
	if err != nil {
		t.Fatalf("server-side Open: %v", err)
	}
	if got := binary.BigEndian.Uint32(plain[4:8]); got != uint32(now.Unix()) {
		t.Fatalf("timestamp = %d, want %d", got, now.Unix())
	}
	if !bytes.Equal(plain[8:16], shortID[:]) {
		t.Fatalf("short id = %x, want %x", plain[8:16], shortID)
	}
}
