package proxy

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"testing"
	"time"
)

func TestParseSSURLForms(t *testing.T) {
	method := "aes-256-gcm"
	userinfo := base64.RawURLEncoding.EncodeToString([]byte(method + ":secret"))
	cases := []struct {
		name string
		url  string
	}{
		{"sip002 base64", "ss://" + userinfo + "@1.2.3.4:8388#tag"},
		{"sip002 plain", "ss://" + method + ":secret@1.2.3.4:8388"},
		{"sip002 empty path", "ss://" + userinfo + "@1.2.3.4:8388/"},
		{"sip002 empty path before query", "ss://" + userinfo + "@1.2.3.4:8388/?x=1"},
		{"legacy whole base64", "ss://" + base64.RawURLEncoding.EncodeToString([]byte(method+":secret@1.2.3.4:8388"))},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, ok := parseSSURL(tc.url)
			if !ok {
				t.Fatalf("parseSSURL(%q) rejected", tc.url)
			}
			if c.Schema != "ss" || c.Host != "1.2.3.4" || c.Port != 8388 ||
				c.SSMethod != method || c.SSPassword != "secret" {
				t.Fatalf("unexpected candidate: %+v", c)
			}
		})
	}
}

func TestParseSSURLSS2022(t *testing.T) {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i)
	}
	password := base64.StdEncoding.EncodeToString(key)
	url := "ss://" + base64.RawURLEncoding.EncodeToString([]byte("2022-blake3-aes-256-gcm:"+password)) + "@example.com:443"
	c, ok := parseSSURL(url)
	if !ok {
		t.Fatal("SS2022 link rejected")
	}
	if c.SSMethod != "2022-blake3-aes-256-gcm" || c.SSPassword != password {
		t.Fatalf("unexpected candidate: %+v", c)
	}
	if _, err := ssMasterKey(ssSpecs[c.SSMethod], c.SSPassword); err != nil {
		t.Fatalf("master key: %v", err)
	}
}

func TestParseSSURLRejectsUnsupported(t *testing.T) {
	cases := []string{
		"ss://rc4-md5:secret@1.2.3.4:8388",
		"ss://aes-256-gcm:secret@1.2.3.4:8388?plugin=v2ray-plugin",
		"ssr://" + base64.RawURLEncoding.EncodeToString([]byte("x")),
		"ss://not-base64@1.2.3.4:8388",
	}
	for _, u := range cases {
		if c, ok := parseSSURL(u); ok {
			t.Errorf("parseSSURL(%q) accepted: %+v", u, c)
		}
	}
}

func TestSSURLRoundTrip(t *testing.T) {
	p := &Proxy{Schema: "ss", Host: "2001:db8::1", Port: 8388, meta: &ProxyMeta{}}
	p.SetSS("2022-blake3-chacha20-poly1305", "cGFzc3dvcmQ=")
	line := p.URL()
	got, err := ParseProxyLine(line)
	if err != nil {
		t.Fatalf("ParseProxyLine(%q): %v", line, err)
	}
	if got.Host != p.Host || got.Port != p.Port || got.GetSSMethod() != p.GetSSMethod() || got.GetSSPassword() != p.GetSSPassword() {
		t.Fatalf("round trip mismatch: got %+v, want %+v", got, p)
	}
}

func TestExtractSSLink(t *testing.T) {
	userinfo := base64.RawURLEncoding.EncodeToString([]byte("aes-128-gcm:secret"))
	body := "proxy: ss://" + userinfo + "@1.2.3.4:8388#node\n"
	e := &Extractor{}
	cands := e.Extract([]byte(body))
	if len(cands) != 1 {
		t.Fatalf("got %d candidates: %+v", len(cands), cands)
	}
	if cands[0].Schema != "ss" || cands[0].Host != "1.2.3.4" || cands[0].Port != 8388 {
		t.Fatalf("unexpected candidate: %+v", cands[0])
	}
}

func TestProxyForCandidateCarriesSS(t *testing.T) {
	cand := Candidate{Schema: "ss", Host: "1.2.3.4", Port: 8388, SSMethod: "aes-256-gcm", SSPassword: "secret"}
	p := proxyForCandidate(cand, "ss")
	if !p.IsSS() || p.GetSSMethod() != cand.SSMethod || p.GetSSPassword() != cand.SSPassword {
		t.Fatalf("SS metadata lost: %+v", p)
	}
	if p.Key() != "ss://"+ssUserinfo(cand.SSMethod, cand.SSPassword)+"@1.2.3.4:8388" {
		t.Fatalf("unexpected key: %q", p.Key())
	}
}

func TestDialShadowsocksLegacy(t *testing.T) {
	testDialSS(t, "aes-256-gcm", "secret")
}

func TestDialShadowsocks2022(t *testing.T) {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 1)
	}
	testDialSS(t, "2022-blake3-aes-256-gcm", base64.StdEncoding.EncodeToString(key))
}

func testDialSS(t *testing.T, method, password string) {
	t.Helper()
	spec, ok := ssSpecFor(method)
	if !ok {
		t.Fatalf("unknown test method %q", method)
	}
	master, err := ssMasterKey(spec, password)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	done := make(chan error, 1)
	go func() { done <- serveSSOnce(ln, spec, master) }()

	p := &Proxy{Schema: "ss", Host: "127.0.0.1", Port: ln.Addr().(*net.TCPAddr).Port, meta: &ProxyMeta{}}
	p.SetSS(method, password)
	conn, err := dialShadowsocks(p, 5*time.Second, context.Background(), "tcp", "example.com:80")
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer func() { _ = conn.Close() }()
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatalf("write: %v", err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(conn, buf); err != nil {
		select {
		case se := <-done:
			t.Fatalf("read: %v (server: %v)", err, se)
		case <-time.After(time.Second):
			t.Fatalf("read: %v (server still running)", err)
		}
	}
	if string(buf) != "pong" {
		t.Fatalf("got %q, want pong", buf)
	}
	if err := <-done; err != nil {
		t.Fatalf("server: %v", err)
	}
}

func serveSSOnce(ln net.Listener, spec ssSpec, master []byte) error {
	conn, err := ln.Accept()
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	peek := make([]byte, spec.keyLen)
	if _, err := io.ReadFull(conn, peek); err != nil {
		return err
	}
	subkey, err := ssSubkey(spec, master, peek)
	if err != nil {
		return err
	}
	aead, err := spec.newAEAD(subkey)
	if err != nil {
		return err
	}
	var nonce [12]byte
	if spec.is2022 {
		fixed := make([]byte, 11+aead.Overhead())
		if _, err := io.ReadFull(conn, fixed); err != nil {
			return err
		}
		plain, err := aead.Open(nil, nonce[:], fixed, nil)
		if err != nil {
			return fmt.Errorf("2022 fixed header: %w", err)
		}
		incNonceTest(&nonce)
		if plain[0] != 0 {
			return errTest("bad fixed header type")
		}
		n := int(binary.BigEndian.Uint16(plain[9:11]))
		varHeader := make([]byte, n+aead.Overhead())
		if _, err := io.ReadFull(conn, varHeader); err != nil {
			return err
		}
		if _, err := aead.Open(nil, nonce[:], varHeader, nil); err != nil {
			return fmt.Errorf("2022 var header: %w", err)
		}
		incNonceTest(&nonce)
	} else {
		head := make([]byte, 2+aead.Overhead())
		if _, err := io.ReadFull(conn, head); err != nil {
			return err
		}
		plain, err := aead.Open(nil, nonce[:], head, nil)
		if err != nil {
			return fmt.Errorf("legacy header length: %w", err)
		}
		incNonceTest(&nonce)
		n := int(binary.BigEndian.Uint16(plain))
		body := make([]byte, n+aead.Overhead())
		if _, err := io.ReadFull(conn, body); err != nil {
			return err
		}
		if _, err := aead.Open(nil, nonce[:], body, nil); err != nil {
			return fmt.Errorf("legacy header address: %w", err)
		}
		incNonceTest(&nonce)
	}
	// Read the client's payload chunk.
	head := make([]byte, 2+aead.Overhead())
	if _, err := io.ReadFull(conn, head); err != nil {
		return err
	}
	plain, err := aead.Open(nil, nonce[:], head, nil)
	if err != nil {
		return fmt.Errorf("ping length: %w", err)
	}
	incNonceTest(&nonce)
	n := int(binary.BigEndian.Uint16(plain))
	body := make([]byte, n+aead.Overhead())
	if _, err := io.ReadFull(conn, body); err != nil {
		return err
	}
	if _, err := aead.Open(nil, nonce[:], body, nil); err != nil {
		return fmt.Errorf("ping payload: %w", err)
	}
	if n != 4 {
		return errTest("unexpected payload length")
	}

	// Respond with a fresh salt and one payload chunk.
	salt := make([]byte, spec.keyLen)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return err
	}
	rsub, err := ssSubkey(spec, master, salt)
	if err != nil {
		return err
	}
	raead, err := spec.newAEAD(rsub)
	if err != nil {
		return err
	}
	var rnonce [12]byte
	var out []byte
	out = append(out, salt...)
	if spec.is2022 {
		fixed := make([]byte, 9+len(salt)+2)
		fixed[0] = 1
		binary.BigEndian.PutUint64(fixed[1:9], uint64(time.Now().Unix()))
		copy(fixed[9:9+len(salt)], peek)
		binary.BigEndian.PutUint16(fixed[9+len(salt):], 4)
		out = append(out, raead.Seal(nil, rnonce[:], fixed, nil)...)
		incNonceTest(&rnonce)
	}
	if spec.is2022 {
		// The 2022 response fixed header already carries the first payload
		// length, so the payload follows without a length chunk.
		out = append(out, raead.Seal(nil, rnonce[:], []byte("pong"), nil)...)
	} else {
		headOut := make([]byte, 2)
		binary.BigEndian.PutUint16(headOut, 4)
		out = append(out, raead.Seal(nil, rnonce[:], headOut, nil)...)
		incNonceTest(&rnonce)
		out = append(out, raead.Seal(nil, rnonce[:], []byte("pong"), nil)...)
	}
	_, err = conn.Write(out)
	return err
}

func incNonceTest(n *[12]byte) {
	for i := 0; i < len(n); i++ {
		n[i]++
		if n[i] != 0 {
			return
		}
	}
}

type errTest string

func (e errTest) Error() string { return string(e) }
