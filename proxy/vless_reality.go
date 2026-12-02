package proxy

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"net"
	"strings"
	"time"

	utls "github.com/metacubex/utls"
	"golang.org/x/crypto/hkdf"
)

const vlessFlowVision = "xtls-rprx-vision"

// dialVLESSReality implements Xray REALITY v5-era TLS 1.3 authentication.
// REALITY does not encrypt a separate ClientHello record: it replaces the
// TLS ClientHello legacy_session_id with a 32-byte AES-GCM token. The token
// uses the same ephemeral key share uTLS sends, not a second X25519 keypair.
func dialVLESSReality(conn net.Conn, ctx context.Context, timeout time.Duration, sni, pbkB64, sidHex, fp string, base *utls.Config) (*utls.UConn, error) {
	pbk, err := decodeREALITYPublicKey(pbkB64)
	if err != nil {
		return nil, err
	}
	shortID, err := decodeREALITYShortID(sidHex)
	if err != nil {
		return nil, err
	}

	cfg := base.Clone()
	cfg.ServerName = sni
	cfg.InsecureSkipVerify = true
	cfg.SessionTicketsDisabled = true
	cfg.MinVersion = utls.VersionTLS13
	cfg.MaxVersion = utls.VersionTLS13
	cfg.ClientSessionCache = nil

	uconn := utls.UClient(conn, cfg, vlessUTLSFingerprint(fp))
	if err := uconn.BuildHandshakeState(); err != nil {
		return nil, fmt.Errorf("REALITY build ClientHello: %w", err)
	}
	hello := uconn.HandshakeState.Hello
	if len(hello.SessionId) != 32 || len(hello.Random) != 32 || len(hello.Raw) < 71 {
		return nil, errors.New("REALITY uTLS produced incompatible ClientHello")
	}
	// Xray uses fixed session-id length 32. Fingerprints that overwrite
	// session IDs (for example GoTLS) cannot be used for REALITY.
	if hello.Raw[38] != 32 {
		return nil, errors.New("REALITY uTLS fingerprint did not retain session ID")
	}

	ecdhe := uconn.HandshakeState.State13.KeyShareKeys.Ecdhe
	if ecdhe == nil {
		ecdhe = uconn.HandshakeState.State13.KeyShareKeys.MlkemEcdhe
	}
	if ecdhe == nil {
		return nil, errors.New("REALITY requires a TLS 1.3 X25519 key share")
	}
	publicKey, err := ecdh.X25519().NewPublicKey(pbk)
	if err != nil {
		return nil, fmt.Errorf("REALITY server public key: %w", err)
	}
	shared, err := ecdhe.ECDH(publicKey)
	if err != nil {
		return nil, fmt.Errorf("REALITY key agreement: %w", err)
	}
	authKey, err := realityAuthKey(shared, hello.Random[:20])
	if err != nil {
		return nil, err
	}

	if err := applyREALITYSessionID(hello, authKey, shortID, time.Now()); err != nil {
		return nil, err
	}

	// Verify REALITY's authenticated Ed25519 server certificate instead of
	// silently accepting an ordinary unauthenticated TLS certificate. Public
	// CA verification is intentionally disabled for REALITY's dummy cert.
	cfg.VerifyPeerCertificate = func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
		return verifyREALITYPeerCertificate(rawCerts, authKey)
	}

	if err := uconn.SetDeadline(time.Now().Add(timeout)); err != nil {
		return nil, err
	}
	if err := uconn.HandshakeContext(ctx); err != nil {
		_ = uconn.Close()
		return nil, err
	}
	if err := uconn.SetDeadline(time.Time{}); err != nil {
		_ = uconn.Close()
		return nil, err
	}
	if uconn.ConnectionState().Version != utls.VersionTLS13 {
		_ = uconn.Close()
		return nil, errors.New("REALITY negotiated TLS below 1.3")
	}
	return uconn, nil
}

func realityAuthKey(shared, salt []byte) ([]byte, error) {
	r := hkdf.New(sha256.New, shared, salt, []byte("REALITY"))
	key := make([]byte, 32)
	if _, err := r.Read(key); err != nil {
		return nil, err
	}
	return key, nil
}

// applyREALITYSessionID replaces the ClientHello legacy_session_id with the
// AES-GCM REALITY token. It mutates both hello.Raw (the bytes uTLS sends) and
// hello.SessionId (the value the TLS 1.3 state machine compares with the
// server echo). Updating only SessionId is a no-op on the wire.
func applyREALITYSessionID(hello *utls.PubClientHelloMsg, authKey []byte, shortID [8]byte, now time.Time) error {
	if hello == nil || len(hello.Random) != 32 || len(hello.Raw) < 71 || hello.Raw[38] != 32 {
		return errors.New("REALITY uTLS produced incompatible ClientHello")
	}
	unix := now.Unix()
	if unix < 0 || unix > math.MaxUint32 {
		return errors.New("REALITY client time out of range")
	}
	sessionID := make([]byte, 32)
	// Xray/sing-box use a real client version in the first three bytes; the
	// fourth is reserved. A server with min/max client version checks rejects
	// an invented value, so advertise an actual Xray release.
	sessionID[0], sessionID[1], sessionID[2], sessionID[3] = 1, 8, 22, 0
	binary.BigEndian.PutUint32(sessionID[4:8], uint32(unix))
	copy(sessionID[8:], shortID[:])
	// REALITY authenticates the raw ClientHello with a 32-byte zero session
	// ID, then transmits the sealed 32 bytes in the same field.
	aad := append([]byte(nil), hello.Raw...)
	clear(aad[39:71])
	block, err := aes.NewCipher(authKey)
	if err != nil {
		return err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return err
	}
	ciphertext := make([]byte, 32)
	aead.Seal(ciphertext[:0], hello.Random[20:32], sessionID[:16], aad)
	hello.SessionId = ciphertext
	copy(hello.Raw[39:71], ciphertext)
	return nil
}

func verifyREALITYPeerCertificate(rawCerts [][]byte, authKey []byte) error {
	if len(rawCerts) == 0 {
		return errors.New("REALITY server sent no certificate")
	}
	cert, err := x509.ParseCertificate(rawCerts[0])
	if err != nil {
		return fmt.Errorf("REALITY parse server certificate: %w", err)
	}
	pub, ok := cert.PublicKey.(ed25519.PublicKey)
	if !ok {
		return errors.New("REALITY server certificate is not Ed25519")
	}
	h := hmac.New(sha512.New, authKey)
	_, _ = h.Write(pub)
	if !hmac.Equal(h.Sum(nil), cert.Signature) {
		return errors.New("REALITY server authentication failed")
	}
	return nil
}

func decodeREALITYPublicKey(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, errors.New("REALITY pbk required")
	}
	var last error
	for _, enc := range []*base64.Encoding{base64.RawURLEncoding, base64.URLEncoding, base64.RawStdEncoding, base64.StdEncoding} {
		key, err := enc.DecodeString(s)
		if err == nil && len(key) == 32 {
			return key, nil
		}
		if err != nil {
			last = err
		}
	}
	if last != nil {
		return nil, fmt.Errorf("decode pbk: %w", last)
	}
	return nil, errors.New("REALITY pbk must decode to 32 bytes")
}

func decodeREALITYShortID(s string) ([8]byte, error) {
	var out [8]byte
	s = strings.TrimSpace(s)
	if s == "" {
		return out, nil
	}
	if len(s) > 16 || len(s)%2 != 0 {
		return out, errors.New("REALITY sid must be empty or 1..8 bytes in hexadecimal")
	}
	b, err := hex.DecodeString(s)
	if err != nil || len(b) > 8 {
		return out, errors.New("REALITY sid must be empty or 1..8 bytes in hexadecimal")
	}
	copy(out[:], b)
	return out, nil
}

func vlessUTLSFingerprint(fp string) utls.ClientHelloID {
	switch strings.ToLower(strings.TrimSpace(fp)) {
	case "", "chrome":
		return utls.HelloChrome_Auto
	case "firefox":
		return utls.HelloFirefox_Auto
	case "safari":
		return utls.HelloSafari_Auto
	case "edge":
		return utls.HelloEdge_Auto
	case "ios":
		return utls.HelloIOS_Auto
	case "android":
		return utls.HelloAndroid_11_OkHttp
	case "360":
		return utls.Hello360_Auto
	case "qq":
		return utls.HelloQQ_Auto
	case "random":
		return utls.HelloRandomized
	case "randomized":
		return utls.HelloRandomized
	default:
		return utls.HelloChrome_Auto
	}
}
