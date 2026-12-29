package proxy

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/md5" // #nosec G501 -- required by the Shadowsocks protocol
	"crypto/rand"
	"crypto/sha1" // #nosec G505 -- required by the Shadowsocks protocol
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/zeebo/blake3"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"
)

// Shadowsocks support: the 2017 AEAD methods and the 2022 (SIP022) methods
// over the same TCP transport. Both fit the existing net.Conn dialer shape:
// the proxy address is a SOCKS-style address header followed by AEAD chunks,
// so no separate transport or client lifecycle is needed.
//
// Deliberately unsupported: rc4-md5 (broken and no longer deployed), stream
// ciphers without AEAD, plugins (v2ray-plugin, simple-obfs) and UDP relay.
// Entries needing those are rejected at extraction instead of burning checks.

const ssSubkeyInfo = "ss-subkey"

const ss2022SubkeyContext = "shadowsocks 2022 session subkey"

// ssSpec describes one method's key schedule and AEAD constructor.
type ssSpec struct {
	method  string
	keyLen  int
	is2022  bool
	newAEAD func(key []byte) (cipher.AEAD, error)
}

var ssSpecs = map[string]ssSpec{
	"aes-128-gcm":                   {method: "aes-128-gcm", keyLen: 16, newAEAD: newAESGCM},
	"aes-256-gcm":                   {method: "aes-256-gcm", keyLen: 32, newAEAD: newAESGCM},
	"chacha20-ietf-poly1305":        {method: "chacha20-ietf-poly1305", keyLen: 32, newAEAD: chacha20poly1305.New},
	"2022-blake3-aes-128-gcm":       {method: "2022-blake3-aes-128-gcm", keyLen: 16, is2022: true, newAEAD: newAESGCM},
	"2022-blake3-aes-256-gcm":       {method: "2022-blake3-aes-256-gcm", keyLen: 32, is2022: true, newAEAD: newAESGCM},
	"2022-blake3-chacha20-poly1305": {method: "2022-blake3-chacha20-poly1305", keyLen: 32, is2022: true, newAEAD: chacha20poly1305.New},
}

func newAESGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func ssSpecFor(method string) (ssSpec, bool) {
	s, ok := ssSpecs[strings.ToLower(strings.TrimSpace(method))]
	return s, ok
}

// parseSSURL parses the SIP002 forms:
//
//	ss://base64(method:password)@host:port
//	ss://method:password@host:port
//	ss://base64(method:password@host:port)   (legacy whole-URL base64)
//
// A #tag is dropped and a plugin query is rejected: without the plugin the
// transport cannot validate, so the entry is not a candidate.
func parseSSURL(token string) (Candidate, bool) {
	rest := token
	if len(rest) < len("ss://") || !strings.EqualFold(rest[:5], "ss://") {
		return Candidate{}, false
	}
	rest = rest[5:]
	if i := strings.IndexByte(rest, '#'); i >= 0 {
		rest = rest[:i]
	}
	if i := strings.IndexByte(rest, '?'); i >= 0 {
		query := rest[i+1:]
		rest = rest[:i]
		if hasSSPlugin(query) {
			return Candidate{}, false
		}
	}
	// SIP002 allows an optional empty path before the query. Legacy
	// whole-URL base64 has no '@', and a trailing "/" there is base64 data.
	if strings.IndexByte(rest, '@') >= 0 {
		rest = strings.TrimSuffix(rest, "/")
	}
	return parseSSAuthority(rest, true)
}

func hasSSPlugin(query string) bool {
	for _, kv := range strings.Split(query, "&") {
		k, v, _ := strings.Cut(kv, "=")
		if strings.EqualFold(k, "plugin") && v != "" {
			return true
		}
	}
	return false
}

func parseSSAuthority(rest string, allowWholeBase64 bool) (Candidate, bool) {
	at := strings.LastIndexByte(rest, '@')
	if at < 0 {
		if !allowWholeBase64 {
			return Candidate{}, false
		}
		decoded, ok := decodeSSBase64(rest)
		if !ok || !strings.Contains(decoded, "@") {
			return Candidate{}, false
		}
		return parseSSAuthority(decoded, false)
	}
	method, password, ok := decodeSSUserinfo(rest[:at])
	if !ok {
		return Candidate{}, false
	}
	host, portStr, err := net.SplitHostPort(rest[at+1:])
	if err != nil {
		return Candidate{}, false
	}
	port, ok := parsePort(portStr)
	if !ok || !validShareHost(host) {
		return Candidate{}, false
	}
	return Candidate{
		Schema:     "ss",
		Host:       host,
		Port:       port,
		SSMethod:   method,
		SSPassword: password,
	}, true
}

func decodeSSUserinfo(raw string) (method, password string, ok bool) {
	// The plain SIP002 form starts with a known method. Check that first: a
	// password is arbitrary and may itself look like base64.
	if i := strings.IndexByte(raw, ':'); i > 0 {
		if _, known := ssSpecFor(raw[:i]); known {
			m, err := url.PathUnescape(raw[:i])
			if err != nil {
				return "", "", false
			}
			p, err := url.PathUnescape(raw[i+1:])
			if err != nil {
				return "", "", false
			}
			if p == "" || len(p) > 512 {
				return "", "", false
			}
			return strings.ToLower(m), p, true
		}
	}
	decoded, ok := decodeSSBase64(raw)
	if !ok {
		return "", "", false
	}
	i := strings.IndexByte(decoded, ':')
	if i <= 0 {
		return "", "", false
	}
	m := strings.ToLower(decoded[:i])
	p := decoded[i+1:]
	if _, known := ssSpecFor(m); !known || p == "" || len(p) > 512 {
		return "", "", false
	}
	return m, p, true
}

// decodeSSBase64 accepts padded and unpadded, standard and URL-safe base64:
// public lists contain all four spellings.
func decodeSSBase64(s string) (string, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", false
	}
	encs := []*base64.Encoding{
		base64.RawURLEncoding, base64.URLEncoding,
		base64.RawStdEncoding, base64.StdEncoding,
	}
	for _, enc := range encs {
		if b, err := enc.DecodeString(s); err == nil {
			return string(b), true
		}
	}
	return "", false
}

func ssUserinfo(method, password string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(method + ":" + password))
}

// dialShadowsocks opens a TCP connection to addr through an SS proxy.
func dialShadowsocks(p *Proxy, timeout time.Duration, ctx context.Context, network, addr string) (net.Conn, error) {
	if network != "tcp" && network != "tcp4" && network != "tcp6" {
		return nil, fmt.Errorf("shadowsocks: unsupported network %q", network)
	}
	spec, ok := ssSpecFor(p.GetSSMethod())
	if !ok {
		return nil, fmt.Errorf("shadowsocks: unsupported method %q", p.GetSSMethod())
	}
	master, err := ssMasterKey(spec, p.GetSSPassword())
	if err != nil {
		return nil, err
	}
	conn, err := dialTCP(ctx, timeout, network, p.Addr())
	if err != nil {
		return nil, err
	}
	_ = conn.SetDeadline(time.Now().Add(timeout))
	c, err := newSSConn(conn, spec, master, addr)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	_ = conn.SetDeadline(time.Time{})
	return c, nil
}

func ssMasterKey(spec ssSpec, password string) ([]byte, error) {
	if spec.is2022 {
		key, ok := decodeSSBase64(password)
		if !ok {
			return nil, errors.New("shadowsocks: invalid 2022 key encoding")
		}
		if len(key) != spec.keyLen {
			return nil, fmt.Errorf("shadowsocks: key length %d, want %d", len(key), spec.keyLen)
		}
		return []byte(key), nil
	}
	// Legacy AEAD methods still use the historical EVP_BytesToKey(MD5)
	// derivation, with no salt input at this stage.
	key := make([]byte, 0, spec.keyLen)
	var prev []byte
	for len(key) < spec.keyLen {
		h := md5.New() // #nosec G401 -- required by the Shadowsocks protocol
		h.Write(prev)
		h.Write([]byte(password))
		prev = h.Sum(nil)
		key = append(key, prev...)
	}
	return key[:spec.keyLen], nil
}

// ssConn is a net.Conn that encrypts/decrypts Shadowsocks AEAD chunks. Read
// and write directions have independent nonce counters and locks.
type ssConn struct {
	net.Conn
	spec      ssSpec
	master    []byte
	reqSalt   []byte
	readAEAD  cipher.AEAD
	writeAEAD cipher.AEAD
	rnonce    [12]byte
	wnonce    [12]byte
	rbuf      []byte
	rerr      error
	readInit  bool
	rmu       sync.Mutex
	wmu       sync.Mutex
}

func newSSConn(conn net.Conn, spec ssSpec, master []byte, target string) (*ssConn, error) {
	c := &ssConn{Conn: conn, spec: spec, master: master}
	addr, err := encodeSSAddr(target)
	if err != nil {
		return nil, err
	}
	if len(addr) > 4096 {
		return nil, errors.New("shadowsocks: target address too long")
	}
	salt := make([]byte, spec.keyLen)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return nil, err
	}
	subkey, err := ssSubkey(spec, master, salt)
	if err != nil {
		return nil, err
	}
	aead, err := spec.newAEAD(subkey)
	if err != nil {
		return nil, err
	}
	c.reqSalt = salt
	c.writeAEAD = aead

	var out []byte
	if spec.is2022 {
		// Fixed header: type 0, unix time, length of the variable header.
		padding := make([]byte, 1+int(randomByte())) // 1..256 bytes
		if _, err := io.ReadFull(rand.Reader, padding); err != nil {
			return nil, err
		}
		varHeader := make([]byte, 0, len(addr)+2+len(padding))
		varHeader = append(varHeader, addr...)
		varHeader = binary.BigEndian.AppendUint16(varHeader, uint16(len(padding))) // #nosec G115 -- padding is 1..256.
		varHeader = append(varHeader, padding...)

		fixed := make([]byte, 11)
		fixed[0] = 0 // client stream
		now := time.Now().Unix()
		if now < 0 {
			now = 0
		}
		binary.BigEndian.PutUint64(fixed[1:9], uint64(now))
		binary.BigEndian.PutUint16(fixed[9:11], uint16(len(varHeader))) // #nosec G115 -- addr <= 4096, padding <= 256.

		sealedFixed := c.seal(&c.wnonce, fixed)
		sealedVar := c.seal(&c.wnonce, varHeader)
		out = make([]byte, 0, len(salt)+len(sealedFixed)+len(sealedVar))
		out = append(out, salt...)
		out = append(out, sealedFixed...)
		out = append(out, sealedVar...)
	} else {
		// Legacy stream: salt, then an ordinary length-prefixed chunk that
		// carries the target address. Length and payload are two AEAD
		// operations and therefore consume two nonces.
		var lenBuf [2]byte
		binary.BigEndian.PutUint16(lenBuf[:], uint16(len(addr))) // #nosec G115 -- addr is bounded to 4096 above.
		sealedLen := c.seal(&c.wnonce, lenBuf[:])
		sealedAddr := c.seal(&c.wnonce, addr)
		out = make([]byte, 0, len(salt)+len(sealedLen)+len(sealedAddr))
		out = append(out, salt...)
		out = append(out, sealedLen...)
		out = append(out, sealedAddr...)
	}
	if err := ssWriteFull(conn, out); err != nil {
		return nil, err
	}
	return c, nil
}

func ssSubkey(spec ssSpec, master, salt []byte) ([]byte, error) {
	key := make([]byte, spec.keyLen)
	if spec.is2022 {
		material := make([]byte, 0, len(master)+len(salt))
		material = append(material, master...)
		material = append(material, salt...)
		blake3.DeriveKey(ss2022SubkeyContext, material, key)
		return key, nil
	}
	r := hkdf.New(sha1.New, master, salt, []byte(ssSubkeyInfo))
	if _, err := io.ReadFull(r, key); err != nil {
		return nil, err
	}
	return key, nil
}

func encodeSSAddr(addr string) ([]byte, error) {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return nil, fmt.Errorf("shadowsocks: bad target port %q", portStr)
	}
	ip := net.ParseIP(host)
	switch {
	case ip != nil && ip.To4() != nil:
		out := make([]byte, 0, 7)
		out = append(out, 1)
		out = append(out, ip.To4()...)
		return binary.BigEndian.AppendUint16(out, uint16(port)), nil
	case ip != nil:
		out := make([]byte, 0, 19)
		out = append(out, 4)
		out = append(out, ip.To16()...)
		return binary.BigEndian.AppendUint16(out, uint16(port)), nil
	default:
		if len(host) == 0 || len(host) > 255 {
			return nil, errors.New("shadowsocks: bad target hostname")
		}
		out := make([]byte, 0, 2+len(host)+2)
		out = append(out, 3, byte(len(host))) // #nosec G115 -- host is bounded to 255 above.
		out = append(out, host...)
		return binary.BigEndian.AppendUint16(out, uint16(port)), nil
	}
}

func (c *ssConn) seal(nonce *[12]byte, plain []byte) []byte {
	out := make([]byte, len(plain)+c.writeAEAD.Overhead())
	c.writeAEAD.Seal(out[:0], nonce[:], plain, nil)
	c.incNonce(nonce)
	return out
}

func (c *ssConn) open(nonce *[12]byte, ciphertext []byte) ([]byte, error) {
	out, err := c.readAEAD.Open(nil, nonce[:], ciphertext, nil)
	if err != nil {
		return nil, err
	}
	c.incNonce(nonce)
	return out, nil
}

func (c *ssConn) incNonce(n *[12]byte) {
	for i := 0; i < len(n); i++ {
		n[i]++
		if n[i] != 0 {
			return
		}
	}
}

func (c *ssConn) Write(p []byte) (int, error) {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	total := 0
	for len(p) > 0 {
		n := len(p)
		max := 0xFFFF
		if !c.spec.is2022 {
			max = 0x3FFF
		}
		if n > max {
			n = max
		}
		var lenBuf [2]byte
		binary.BigEndian.PutUint16(lenBuf[:], uint16(n))
		lenPart := c.seal(&c.wnonce, lenBuf[:])
		payloadPart := c.seal(&c.wnonce, p[:n])
		chunk := make([]byte, 0, len(lenPart)+len(payloadPart))
		chunk = append(chunk, lenPart...)
		chunk = append(chunk, payloadPart...)
		if err := ssWriteFull(c.Conn, chunk); err != nil {
			return total, err
		}
		total += n
		p = p[n:]
	}
	return total, nil
}

func (c *ssConn) Read(p []byte) (int, error) {
	c.rmu.Lock()
	defer c.rmu.Unlock()
	if len(p) == 0 {
		return 0, nil
	}
	if len(c.rbuf) == 0 && c.rerr == nil {
		if !c.readInit {
			if err := c.initRead(); err != nil {
				c.rerr = err
			}
		}
		// A 2022 response header may already carry the first payload; only
		// fall through to the next chunk when it did not.
		if c.rerr == nil && len(c.rbuf) == 0 {
			c.rbuf, c.rerr = c.readChunk()
		}
	}
	if len(c.rbuf) > 0 {
		n := copy(p, c.rbuf)
		c.rbuf = c.rbuf[n:]
		return n, nil
	}
	if c.rerr != nil {
		return 0, c.rerr
	}
	return 0, io.EOF
}

func (c *ssConn) initRead() error {
	salt := make([]byte, c.spec.keyLen)
	if _, err := io.ReadFull(c.Conn, salt); err != nil {
		return err
	}
	subkey, err := ssSubkey(c.spec, c.master, salt)
	if err != nil {
		return err
	}
	aead, err := c.spec.newAEAD(subkey)
	if err != nil {
		return err
	}
	c.readAEAD = aead
	c.readInit = true
	if !c.spec.is2022 {
		return nil
	}
	// Response header: type 1, timestamp, request salt, first-payload length.
	headerLen := 1 + 8 + len(c.reqSalt) + 2
	fixed := make([]byte, headerLen+aead.Overhead())
	if _, err := io.ReadFull(c.Conn, fixed); err != nil {
		return err
	}
	plain, err := c.open(&c.rnonce, fixed)
	if err != nil {
		return err
	}
	if len(plain) != headerLen || plain[0] != 1 {
		return errors.New("shadowsocks: malformed 2022 response header")
	}
	tsWire := binary.BigEndian.Uint64(plain[1:9])
	if tsWire > uint64(math.MaxInt64) {
		return errors.New("shadowsocks: 2022 response timestamp out of range")
	}
	ts := int64(tsWire)
	if d := time.Since(time.Unix(ts, 0)); d > 30*time.Second || d < -30*time.Second {
		return errors.New("shadowsocks: 2022 response timestamp out of range")
	}
	if !equalBytes(plain[9:9+len(c.reqSalt)], c.reqSalt) {
		return errors.New("shadowsocks: 2022 response salt mismatch")
	}
	n := int(binary.BigEndian.Uint16(plain[9+len(c.reqSalt):]))
	if n == 0 {
		return nil
	}
	body := make([]byte, n+aead.Overhead())
	if _, err := io.ReadFull(c.Conn, body); err != nil {
		return err
	}
	c.rbuf, err = c.open(&c.rnonce, body)
	return err
}

func (c *ssConn) readChunk() ([]byte, error) {
	head := make([]byte, 2+c.readAEAD.Overhead())
	if _, err := io.ReadFull(c.Conn, head); err != nil {
		return nil, err
	}
	plain, err := c.open(&c.rnonce, head)
	if err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(plain))
	if n == 0 {
		return nil, errors.New("shadowsocks: empty chunk")
	}
	if n > 0xFFFF {
		return nil, errors.New("shadowsocks: chunk too large")
	}
	body := make([]byte, n+c.readAEAD.Overhead())
	if _, err := io.ReadFull(c.Conn, body); err != nil {
		return nil, err
	}
	return c.open(&c.rnonce, body)
}

func equalBytes(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	var v byte
	for i := range a {
		v |= a[i] ^ b[i]
	}
	return v == 0
}

// randomByte returns one random byte. SS2022 padding length is 1+byte, so it
// is always nonzero; a crypto/rand failure just yields the minimal padding.
func randomByte() byte {
	var b [1]byte
	if _, err := io.ReadFull(rand.Reader, b[:]); err != nil {
		return 0
	}
	return b[0]
}

// CloseWrite passes a half-close through to the TCP socket when available.
func (c *ssConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

func ssWriteFull(w io.Writer, p []byte) error {
	for len(p) > 0 {
		n, err := w.Write(p)
		if n > 0 {
			p = p[n:]
		}
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
	}
	return nil
}
