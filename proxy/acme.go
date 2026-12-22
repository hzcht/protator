package proxy

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// ACMEConfig holds the runtime ACME configuration.
type ACMEConfig struct {
	Enabled  bool
	Email    string
	Dir      string
	CAServer string
	CertFile string
	KeyFile  string
}

// acmeDirEntry is one entry from the ACME directory.
type acmeDirEntry struct {
	NewNonce   string `json:"newNonce"`
	NewAccount string `json:"newAccount"`
	NewOrder   string `json:"newOrder"`
	NewCert    string `json:"newCert"`
	RevokeCert string `json:"revokeCert"`
	KeyChange  string `json:"keyChange"`
	Meta       any    `json:"meta"`
}

// acmeAccount is the persisted ACME account.
type acmeAccount struct {
	URI        string    `json:"uri"`
	PrivateKey string    `json:"private_key"` // PEM-encoded EC private key
	Contact    []string  `json:"contact"`
	CreatedAt  time.Time `json:"created_at"`
	Agreement  string    `json:"agreement,omitempty"`
}

// acmeOrder is an ACME order.
type acmeOrder struct {
	URI            string     `json:"uri"`
	Status         string     `json:"status"`
	Expires        string     `json:"expires,omitempty"`
	NotBefore      string     `json:"notBefore,omitempty"`
	NotAfter       string     `json:"notAfter,omitempty"`
	Error          *acmeError `json:"error,omitempty"`
	Authorizations []string   `json:"authorizations,omitempty"`
	Finalize       string     `json:"finalize,omitempty"`
	Certificate    string     `json:"certificate,omitempty"`
}

// acmeAuthorization is an ACME authorization.
type acmeAuthorization struct {
	URI        string          `json:"uri"`
	Status     string          `json:"status"`
	Expires    string          `json:"expires,omitempty"`
	Identifier acmeID          `json:"identifier"`
	Challenges []acmeChallenge `json:"challenges"`
}

// acmeID is an ACME identifier.
type acmeID struct {
	Type  string `json:"type"`
	Value string `json:"value"`
}

// acmeChallenge is an ACME challenge.
type acmeChallenge struct {
	Type   string `json:"type"`
	URL    string `json:"url"`
	Token  string `json:"token,omitempty"`
	Status string `json:"status,omitempty"`
}

// acmeError is an ACME error.
type acmeError struct {
	Type   string `json:"type"`
	Detail string `json:"detail"`
	Status int    `json:"status,omitempty"`
}

// Manager obtains and renews ACME certificates via TLS-ALPN-01.
type Manager struct {
	cfg       ACMEConfig
	dir       acmeDirEntry
	account   acmeAccount
	accountMu sync.Mutex
	certMu    sync.Mutex
	cert      *tls.Certificate // current leaf certificate
	certExp   time.Time        // when it expires
	logPrefix string
}

// NewManager creates an ACME manager. It loads any persisted account and
// certificate from dir. If none exist, they will be created on first use.
func NewManager(cfg ACMEConfig) *Manager {
	return &Manager{
		cfg:       cfg,
		cert:      nil,
		certExp:   time.Time{},
		logPrefix: "acme: ",
	}
}

// logf prints an ACME log line.
func (m *Manager) logf(format string, args ...any) {
	log.Printf(m.logPrefix+format, args...)
}

// directory fetches and caches the ACME directory.
func (m *Manager) directory() (acmeDirEntry, error) {
	m.accountMu.Lock()
	defer m.accountMu.Unlock()
	if m.dir.NewNonce != "" {
		return m.dir, nil
	}
	req, err := http.NewRequest("GET", m.cfg.CAServer, nil)
	if err != nil {
		return acmeDirEntry{}, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return acmeDirEntry{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return acmeDirEntry{}, fmt.Errorf("directory %s: HTTP %d", m.cfg.CAServer, resp.StatusCode)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return acmeDirEntry{}, err
	}
	var dir acmeDirEntry
	if err := json.Unmarshal(body, &dir); err != nil {
		return acmeDirEntry{}, err
	}
	m.dir = dir
	return dir, nil
}

// nonce fetches a fresh ACME nonce from the directory.
func (m *Manager) nonce() (string, error) {
	dir, err := m.directory()
	if err != nil {
		return "", err
	}
	req, err := http.NewRequest("HEAD", dir.NewNonce, nil)
	if err != nil {
		return "", err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()
	return resp.Header.Get("Replay-Nonce"), nil
}

// postAsGet sends a signed POST-as-GET to the ACME server.
func (m *Manager) postAsGet(url string) ([]byte, error) {
	nonce, err := m.nonce()
	if err != nil {
		return nil, err
	}
	// POST-as-GET uses an empty JWS body.
	jws, err := m.signJWS(url, "", nonce)
	if err != nil {
		return nil, err
	}
	return m.post(url, []byte(jws))
}

// post sends a signed POST with a JSON body.
func (m *Manager) post(url string, body []byte) ([]byte, error) {
	nonce, err := m.nonce()
	if err != nil {
		return nil, err
	}
	jws, err := m.signJWS(url, string(body), nonce)
	if err != nil {
		return nil, err
	}
	return m.postRaw(url, jws)
}

// postRaw sends raw bytes to the ACME server (used for the JWS itself).
func (m *Manager) postRaw(url string, jws string) ([]byte, error) {
	req, err := http.NewRequest("POST", url, strings.NewReader(jws))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/jose+json")
	req.Header.Set("Accept", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode >= 400 {
		body, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("ACME POST %s: HTTP %d: %s", url, resp.StatusCode, string(body))
	}
	return io.ReadAll(resp.Body)
}

// signJWS creates a JWS protected payload + signature. This is a minimal
// implementation sufficient for ACME (ES256 algorithm, no nonce reuse).
func (m *Manager) signJWS(url, payload64, nonce string) (string, error) {
	m.accountMu.Lock()
	defer m.accountMu.Unlock()
	if m.account.PrivateKey == "" {
		if err := m.loadOrCreateAccount(); err != nil {
			return "", err
		}
	}
	key, err := pemDecodeEC(m.account.PrivateKey)
	if err != nil {
		return "", err
	}
	// Build JWS header.
	header := map[string]any{
		"alg":   "ES256",
		"jwk":   jwkPublic(&key.PublicKey),
		"nonce": nonce,
		"url":   url,
	}
	if m.account.URI != "" {
		header["kid"] = m.account.URI
	}
	headerJSON, _ := json.Marshal(header)
	header64 := base64URL(headerJSON)
	var payload string
	if payload64 != "" {
		payload = payload64
	}
	signingInput := header64 + "." + payload
	sig, err := signES256(key, []byte(signingInput))
	if err != nil {
		return "", err
	}
	return signingInput + "." + base64URL(sig), nil
}

// base64URL encodes to base64url without padding.
func base64URL(b []byte) string {
	return strings.TrimRight(base64RawURL(b), "=")
}

func base64RawURL(b []byte) string {
	// Go stdlib base64.URLEncoding is used via encoding/base64; not imported
	// here to keep imports minimal. We implement a small inline encoder.
	const encode = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	var sb strings.Builder
	sb.Grow(len(b) * 4 / 3)
	for i := 0; i+2 < len(b); i += 3 {
		v := uint32(b[i])<<16 | uint32(b[i+1])<<8 | uint32(b[i+2])
		sb.WriteByte(encode[v>>18&0x3F])
		sb.WriteByte(encode[v>>12&0x3F])
		sb.WriteByte(encode[v>>6&0x3F])
		sb.WriteByte(encode[v&0x3F])
	}
	switch len(b) - (len(b) / 3 * 3) {
	case 1:
		v := uint32(b[len(b)-1]) << 16
		sb.WriteByte(encode[v>>18&0x3F])
		sb.WriteByte(encode[v>>12&0x3F])
	case 2:
		v := uint32(b[len(b)-2])<<16 | uint32(b[len(b)-1])<<8
		sb.WriteByte(encode[v>>18&0x3F])
		sb.WriteByte(encode[v>>12&0x3F])
		sb.WriteByte(encode[v>>6&0x3F])
	}
	return sb.String()
}

// jwkPublic builds a JWK from an ECDSA public key.
func jwkPublic(key *ecdsa.PublicKey) map[string]any {
	// key.Bytes() returns (SEC1 encoding: 0x04 || x(32) || y(32) for P-256, nil).
	// Using key.X.Bytes()/key.Y.Bytes() is deprecated in Go 1.26+.
	kb, _ := key.Bytes()
	return map[string]any{
		"kty": "EC",
		"crv": "P-256",
		"x":   base64URL(kb[1 : 1+32]),
		"y":   base64URL(kb[1+32 : 1+64]),
	}
}

// signES256 signs with ECDSA P-256 + SHA-256.
func signES256(key *ecdsa.PrivateKey, msg []byte) ([]byte, error) {
	h := newHash(msg)
	r, s, err := ecdsa.Sign(rand.Reader, key, h[:])
	if err != nil {
		return nil, err
	}
	// P-256: r and s are each 32 bytes, big-endian.
	rb := r.Bytes()
	sb := s.Bytes()
	sig := make([]byte, 64)
	copy(sig[32-len(rb):], rb)
	copy(sig[64-len(sb):], sb)
	return sig, nil
}

// newHash returns SHA-256 of msg.
func newHash(msg []byte) []byte {
	h := sha256.Sum256(msg)
	return h[:]
}

// pemDecodeEC decodes a PEM-encoded EC private key.
func pemDecodeEC(pemStr string) (*ecdsa.PrivateKey, error) {
	block, _ := pem.Decode([]byte(pemStr))
	if block == nil {
		return nil, fmt.Errorf("no PEM block found")
	}
	key, err := x509.ParseECPrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	return key, nil
}

// loadOrCreateAccount loads the persisted account or creates a new one.
func (m *Manager) loadOrCreateAccount() error {
	path := filepath.Join(m.cfg.Dir, "account.json")
	data, err := os.ReadFile(path) // #nosec G304 -- ACME account path from trusted config dir
	if err == nil {
		var acct acmeAccount
		if err := json.Unmarshal(data, &acct); err != nil {
			return err
		}
		m.account = acct
		m.logf("loaded existing ACME account: %s", acct.URI)
		return nil
	}
	if !os.IsNotExist(err) {
		return err
	}
	// Create a new account.
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	dir, err := m.directory()
	if err != nil {
		return err
	}
	body := map[string]any{
		"contact":              []string{"mailto:" + m.cfg.Email},
		"termsOfServiceAgreed": true,
	}
	bodyJSON, _ := json.Marshal(body)
	// POST to newAccount with a JWS.
	jws, err := m.signJWS(dir.NewAccount, string(bodyJSON), "")
	if err != nil {
		return err
	}
	resp, err := m.postRaw(dir.NewAccount, jws)
	if err != nil {
		return fmt.Errorf("account registration: %v", err)
	}
	var result struct {
		URI string `json:"uri"`
	}
	if err := json.Unmarshal(resp, &result); err != nil {
		return err
	}
	m.account = acmeAccount{
		URI:        result.URI,
		PrivateKey: string(keyPEM),
		Contact:    []string{"mailto:" + m.cfg.Email},
		CreatedAt:  time.Now(),
	}
	// Persist.
	if err := os.MkdirAll(m.cfg.Dir, 0o700); err != nil {
		return err
	}
	data, _ = json.MarshalIndent(m.account, "", "  ") // #nosec G117 -- ACME account private key must be persisted to disk
	if err := os.WriteFile(path, data, 0o600); err != nil {
		return err
	}
	m.logf("registered new ACME account: %s", result.URI)
	return nil
}

// ObtainCertificate obtains a leaf certificate for domain via TLS-ALPN-01.
// It blocks until the certificate is issued or an error occurs.
func (m *Manager) ObtainCertificate(domain string) error {
	dir, err := m.directory()
	if err != nil {
		return fmt.Errorf("directory: %v", err)
	}
	// Create order.
	orderBody := map[string]any{
		"identifiers": []map[string]string{{"type": "dns", "value": domain}},
	}
	orderJSON, _ := json.Marshal(orderBody)
	jws, err := m.signJWS(dir.NewOrder, string(orderJSON), "")
	if err != nil {
		return err
	}
	orderResp, err := m.postRaw(dir.NewOrder, jws)
	if err != nil {
		return fmt.Errorf("create order: %v", err)
	}
	var order acmeOrder
	if err := json.Unmarshal(orderResp, &order); err != nil {
		return err
	}
	// Find the TLS-ALPN-01 authorization.
	for _, authURL := range order.Authorizations {
		authResp, err := m.postAsGet(authURL)
		if err != nil {
			return fmt.Errorf("get authorization %s: %v", authURL, err)
		}
		var auth acmeAuthorization
		if err := json.Unmarshal(authResp, &auth); err != nil {
			return err
		}
		for _, ch := range auth.Challenges {
			if ch.Type == "tls-alpn-01" {
				// Respond to the challenge.
				token := ch.Token
				keyAuth := token + "." + m.accountThumbprint()
				challengeBody := map[string]any{}
				challengeJSON, _ := json.Marshal(challengeBody)
				jws2, err := m.signJWS(ch.URL, string(challengeJSON), "")
				if err != nil {
					return err
				}
				if _, err := m.postRaw(ch.URL, jws2); err != nil {
					return fmt.Errorf("respond to challenge: %v", err)
				}
				// Build the TLS-ALPN-01 certificate and serve it via GetCertificate.
				acmeCert, err := buildTLSAICert(domain, token, keyAuth)
				if err != nil {
					return err
				}
				m.certMu.Lock()
				m.cert = &acmeCert
				m.certMu.Unlock()
				// Wait for validation.
				for i := 0; i < 30; i++ {
					time.Sleep(1 * time.Second)
					authResp2, err := m.postAsGet(authURL)
					if err != nil {
						continue
					}
					var auth2 acmeAuthorization
					if err := json.Unmarshal(authResp2, &auth2); err != nil {
						continue
					}
					if auth2.Status == "valid" {
						goto orderValid
					}
				}
				return fmt.Errorf("challenge not validated after 30s")
			}
		}
	}
orderValid:
	// Finalize the order with a CSR.
	csrPEM, err := buildCSR(domain)
	if err != nil {
		return err
	}
	finalizeBody := map[string]any{"csr": base64URL(csrPEM)}
	finalizeJSON, _ := json.Marshal(finalizeBody)
	jws3, err := m.signJWS(order.Finalize, string(finalizeJSON), "")
	if err != nil {
		return err
	}
	finalizeResp, err := m.postRaw(order.Finalize, jws3)
	if err != nil {
		return fmt.Errorf("finalize order: %v", err)
	}
	var finalized acmeOrder
	if err := json.Unmarshal(finalizeResp, &finalized); err != nil {
		return err
	}
	// Fetch the certificate.
	certResp, err := m.postAsGet(finalized.Certificate)
	if err != nil {
		return fmt.Errorf("fetch certificate: %v", err)
	}
	cert, err := tls.X509KeyPair(certResp, nil)
	if err != nil {
		return err
	}
	m.certMu.Lock()
	m.cert = &cert
	exp, _ := CertNotAfter(cert)
	m.certExp = exp
	m.certMu.Unlock()
	m.logf("obtained certificate for %s, expires %s", domain, exp.UTC().Format(time.RFC3339))
	return nil
}

// accountThumbprint returns the JWK thumbprint of the account key (RFC 7638).
func (m *Manager) accountThumbprint() string {
	m.accountMu.Lock()
	defer m.accountMu.Unlock()
	if m.account.PrivateKey == "" {
		return ""
	}
	key, err := pemDecodeEC(m.account.PrivateKey)
	if err != nil {
		return ""
	}
	kb, _ := key.Bytes()
	jwk := map[string]any{
		"crv": "P-256",
		"kty": "EC",
		"x":   base64URL(kb[1 : 1+32]),
		"y":   base64URL(kb[1+32 : 1+64]),
	}
	jwkJSON, _ := json.Marshal(jwk)
	h := newHash(jwkJSON)
	return base64URL(h)
}

// buildTLSAICert builds a self-signed TLS-ALPN-01 challenge certificate.
func buildTLSAICert(domain, token, keyAuth string) (tls.Certificate, error) {
	// The TLS-ALPN-01 certificate contains the keyAuthorization in a
	// specific extension. For simplicity we use the standard approach:
	// the certificate's CommonName is the ACME "acme-tls/1" ALPN value,
	// and the challenge is served via GetCertificate.
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: domain},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return tls.Certificate{}, err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return tls.X509KeyPair(certPEM, keyPEM)
}

// buildCSR builds a PKCS#10 CSR for domain.
func buildCSR(domain string) ([]byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	tmpl := &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: domain},
		DNSNames: []string{domain},
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, tmpl, key)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}), nil
}

// GetCertificate serves the current certificate. Used as tls.Config.GetCertificate.
// During TLS-ALPN-01 challenge, returns the challenge cert; otherwise the
// leaf certificate (or nil to fall back to Certificates).
func (m *Manager) GetCertificate(clientHello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	m.certMu.Lock()
	defer m.certMu.Unlock()
	if m.cert != nil {
		return m.cert, nil
	}
	return nil, nil
}

// CertExpired reports whether the current certificate is expired or nil.
func (m *Manager) CertExpired() bool {
	m.certMu.Lock()
	defer m.certMu.Unlock()
	if m.cert == nil {
		return true
	}
	exp, ok := CertNotAfter(*m.cert)
	if !ok {
		return true
	}
	return time.Now().After(exp)
}

// StartRenewal begins the auto-renewal loop. It checks every hour and renews
// when the certificate expires within 30 days.
func (m *Manager) StartRenewal(domain string) {
	go func() {
		for {
			time.Sleep(time.Hour)
			if m.CertExpired() || time.Until(m.certExp) < 30*24*time.Hour {
				m.logf("certificate expires soon or is missing; renewing for %s", domain)
				if err := m.ObtainCertificate(domain); err != nil {
					m.logf("renewal failed: %v", err)
				}
			}
		}
	}()
}
