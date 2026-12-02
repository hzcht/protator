package proxy

import (
	"net/url"
	"strings"
	"sync/atomic"
)

// Protocol metadata and its accessors: GeoIP plus the VLESS/trojan share-link
// parameters, kept out of Proxy so the hot struct stays ~120B (the meta itself
// is a pointer, allocated only when a proxy actually carries that data).
//
// The query builders live here too because they render exactly these fields
// back into a URL; AppendURL/URL/Key in model.go call them.

// ProxyMeta holds cold fields (admin/debug only) — not accessed on the hot
// serving path. Keeping these separate reduces Proxy size from ~200B to ~120B,
// reducing GC pressure.
//
// Every field is an atomic pointer because Proxy cannot carry a mutex: it is
// written by a checker goroutine (SetGeoIP / SetVLESS) and read by the admin
// page, the dialer and revalidation from any other. Plain fields there are a
// data race that -race would flag immediately and that can also hand a reader
// a torn UTF-8 string.
type ProxyMeta struct {
	country atomic.Pointer[string] // ISO 3166-1 alpha-2
	asn     atomic.Pointer[string] // "AS12345 Provider Name"

	vlessUUID   atomic.Pointer[string]
	vlessFlow   atomic.Pointer[string]
	vlessSNI    atomic.Pointer[string]
	vlessPbk    atomic.Pointer[string] // REALITY public key
	vlessSid    atomic.Pointer[string] // REALITY short ID
	vlessSpider atomic.Pointer[string] // REALITY spiderX path
	vlessFP     atomic.Pointer[string] // uTLS ClientHello fingerprint
	vlessNoTLS  atomic.Pointer[bool]   // security=none: plaintext, no TLS

	trojanPassword atomic.Pointer[string] // as it appears in the URL (still
	// percent-encoded): the handshake decodes it once, and storing the raw
	// form keeps URL()/ParseProxyLine a lossless round trip even when the
	// password contains URL-significant bytes like # or @.
	trojanSNI   atomic.Pointer[string]
	trojanNoTLS atomic.Pointer[bool] // security=none: plaintext, no TLS

	ssMethod   atomic.Pointer[string]
	ssPassword atomic.Pointer[string]

	hy2Auth     atomic.Pointer[string]
	hy2SNI      atomic.Pointer[string]
	hy2Insecure atomic.Pointer[bool]

	tuic atomic.Pointer[TUICMeta]

	// proxyAuth carries the raw userinfo ("user:pass", still percent-encoded)
	// of a plain proxy (http/https/socks5): same lossless-round-trip contract
	// as trojanPassword. Empty = no credentials. socks4 keeps none (the
	// protocol has no password auth), trojan/vless carry theirs in their own
	// fields.
	proxyAuth atomic.Pointer[string]
}

// Every accessor below returns the zero value when the field was never set, so
// callers can use them without a nil check on Proxy.meta. Setters are
// deliberately unexported: the metadata is written once by the checker and only
// read afterwards (see ProxyMeta's field comments for the exact contract).

// Country returns the ISO 3166-1 alpha-2 country code, or "".
func (p *ProxyMeta) Country() string {
	if s := p.country.Load(); s != nil {
		return *s
	}
	return ""
}

// ASN returns "AS12345 Provider Name", or "".
func (p *ProxyMeta) ASN() string {
	if s := p.asn.Load(); s != nil {
		return *s
	}
	return ""
}

// VLESSUUID returns the share-link UUID, or "".
func (p *ProxyMeta) VLESSUUID() string {
	if s := p.vlessUUID.Load(); s != nil {
		return *s
	}
	return ""
}

// VLESSFlow returns the flow control value (e.g. "xtls-rprx-vision"), or "".
func (p *ProxyMeta) VLESSFlow() string {
	if s := p.vlessFlow.Load(); s != nil {
		return *s
	}
	return ""
}

// VLESSSNI returns the server name sent in the TLS handshake, or "".
func (p *ProxyMeta) VLESSSNI() string {
	if s := p.vlessSNI.Load(); s != nil {
		return *s
	}
	return ""
}

// VLESSPbk returns the REALITY public key, or "".
func (p *ProxyMeta) VLESSPbk() string {
	if s := p.vlessPbk.Load(); s != nil {
		return *s
	}
	return ""
}

// VLESSSid returns the REALITY short ID, or "".
func (p *ProxyMeta) VLESSSid() string {
	if s := p.vlessSid.Load(); s != nil {
		return *s
	}
	return ""
}

// VLESSSpider returns the spider header value (vision transport), or "".
func (p *ProxyMeta) VLESSSpider() string {
	if s := p.vlessSpider.Load(); s != nil {
		return *s
	}
	return ""
}

// VLESSNoTLS reports security=none: the link is plaintext with no TLS layer.
func (p *ProxyMeta) VLESSNoTLS() bool {
	if b := p.vlessNoTLS.Load(); b != nil {
		return *b
	}
	return false
}

// TrojanPassword returns the trojan password as it appeared in the URL (still
// percent-encoded), or "".
func (p *ProxyMeta) TrojanPassword() string {
	if s := p.trojanPassword.Load(); s != nil {
		return *s
	}
	return ""
}

// TrojanSNI returns the trojan TLS server name, or "".
func (p *ProxyMeta) TrojanSNI() string {
	if s := p.trojanSNI.Load(); s != nil {
		return *s
	}
	return ""
}

// TrojanNoTLS reports security=none: the trojan payload is sent in plaintext.
func (p *ProxyMeta) TrojanNoTLS() bool {
	if b := p.trojanNoTLS.Load(); b != nil {
		return *b
	}
	return false
}

// SSMethod returns the Shadowsocks cipher method, or "".
func (p *ProxyMeta) SSMethod() string {
	if s := p.ssMethod.Load(); s != nil {
		return *s
	}
	return ""
}

// SSPassword returns the Shadowsocks password (legacy) or base64 PSK (2022).
func (p *ProxyMeta) SSPassword() string {
	if s := p.ssPassword.Load(); s != nil {
		return *s
	}
	return ""
}

// Hy2Auth returns Hysteria2 auth, or "".
func (p *ProxyMeta) Hy2Auth() string {
	if s := p.hy2Auth.Load(); s != nil {
		return *s
	}
	return ""
}

// Hy2SNI returns Hysteria2 TLS server name, or "".
func (p *ProxyMeta) Hy2SNI() string {
	if s := p.hy2SNI.Load(); s != nil {
		return *s
	}
	return ""
}

// Hy2Insecure reports disabled server certificate verification.
func (p *ProxyMeta) Hy2Insecure() bool {
	if b := p.hy2Insecure.Load(); b != nil {
		return *b
	}
	return false
}

func (p *ProxyMeta) set(country, asn string) {
	// Publish empty values too, so a reader never sees the pre-set state of a
	// field that was explicitly cleared.
	p.country.Store(ptrTo(country))
	p.asn.Store(ptrTo(asn))
}

func (p *ProxyMeta) setVLESS(uuid, flow, sni, pbk, sid, spider string, noTLS bool) {
	// A fresh local slot per field: readers concurrently Load the same
	// pointer, and an atomic.Pointer cannot be copied, so the value has to be
	// published through one that outlives this call.
	p.vlessUUID.Store(ptrTo(uuid))
	p.vlessFlow.Store(ptrTo(flow))
	p.vlessSNI.Store(ptrTo(sni))
	p.vlessPbk.Store(ptrTo(pbk))
	p.vlessSid.Store(ptrTo(sid))
	p.vlessSpider.Store(ptrTo(spider))
	p.vlessNoTLS.Store(ptrToBool(noTLS))
}

func (p *ProxyMeta) setTrojan(password, sni string, noTLS bool) {
	p.trojanPassword.Store(ptrTo(password))
	p.trojanSNI.Store(ptrTo(sni))
	p.trojanNoTLS.Store(ptrToBool(noTLS))
}

func (p *ProxyMeta) setSS(method, password string) {
	p.ssMethod.Store(ptrTo(method))
	p.ssPassword.Store(ptrTo(password))
}

func (p *ProxyMeta) setHy2(auth, sni string, insecure bool) {
	p.hy2Auth.Store(ptrTo(auth))
	p.hy2SNI.Store(ptrTo(sni))
	p.hy2Insecure.Store(ptrToBool(insecure))
}

func (p *ProxyMeta) setProxyAuth(raw string) {
	p.proxyAuth.Store(ptrTo(raw))
}

func ptrTo(s string) *string { return &s }

func ptrToBool(b bool) *bool { return &b }

// GetCountry returns the ISO 3166-1 alpha-2 country code.
func (p *Proxy) GetCountry() string {
	if p.meta == nil {
		return ""
	}
	return p.meta.Country()
}

// GetASN returns the ASN string (e.g., "AS12345 Provider Name").
func (p *Proxy) GetASN() string {
	if p.meta == nil {
		return ""
	}
	return p.meta.ASN()
}

// SetGeoIP sets the country and ASN for the proxy (called by checker after validation).
func (p *Proxy) SetGeoIP(country, asn string) {
	p.ensureMeta()
	p.meta.set(country, asn)
}

// GetVLESSUUID returns the VLESS UUID, or "".
func (p *Proxy) GetVLESSUUID() string {
	if p.meta == nil {
		return ""
	}
	return p.meta.VLESSUUID()
}

// GetVLESSFlow returns the VLESS flow, or "".
func (p *Proxy) GetVLESSFlow() string {
	if p.meta == nil {
		return ""
	}
	return p.meta.VLESSFlow()
}

// GetVLESSSNI returns the VLESS SNI, or "".
func (p *Proxy) GetVLESSSNI() string {
	if p.meta == nil {
		return ""
	}
	return p.meta.VLESSSNI()
}

// GetVLESSPbk returns the REALITY public key, or "".
func (p *Proxy) GetVLESSPbk() string {
	if p.meta == nil {
		return ""
	}
	return p.meta.VLESSPbk()
}

// GetVLESSSid returns the REALITY short ID, or "".
func (p *Proxy) GetVLESSSid() string {
	if p.meta == nil {
		return ""
	}
	return p.meta.VLESSSid()
}

// GetVLESSSpider returns the spider header, or "".
func (p *Proxy) GetVLESSSpider() string {
	if p.meta == nil {
		return ""
	}
	return p.meta.VLESSSpider()
}

// GetVLESSFP returns the uTLS ClientHello fingerprint, or "".
func (p *Proxy) GetVLESSFP() string {
	if p.meta == nil {
		return ""
	}
	if fp := p.meta.vlessFP.Load(); fp != nil {
		return *fp
	}
	return ""
}

// SetVLESSFP sets VLESS uTLS fingerprint.
func (p *Proxy) SetVLESSFP(fp string) {
	p.ensureMeta()
	p.meta.vlessFP.Store(ptrTo(fp))
}

// SetVLESS sets VLESS-specific fields (called by checker after validation).
func (p *Proxy) SetVLESS(uuid, flow, sni, pbk, sid, spider string, noTLS bool) {
	p.ensureMeta()
	p.meta.setVLESS(uuid, flow, sni, pbk, sid, spider, noTLS)
}

// GetVLESSNoTLS reports security=none (plaintext VLESS, no TLS layer).
func (p *Proxy) GetVLESSNoTLS() bool {
	if p.meta == nil {
		return false
	}
	return p.meta.VLESSNoTLS()
}

// GetTrojanPassword returns the trojan password in URL form, or "".
func (p *Proxy) GetTrojanPassword() string {
	if p.meta == nil {
		return ""
	}
	return p.meta.TrojanPassword()
}

// GetTrojanSNI returns the trojan SNI override, or "" (dial falls back to host).
func (p *Proxy) GetTrojanSNI() string {
	if p.meta == nil {
		return ""
	}
	return p.meta.TrojanSNI()
}

// GetTrojanNoTLS reports security=none (plaintext trojan, no TLS layer).
func (p *Proxy) GetTrojanNoTLS() bool {
	if p.meta == nil {
		return false
	}
	return p.meta.TrojanNoTLS()
}

// SetTrojan sets trojan-specific fields (called by checker after validation).
func (p *Proxy) SetTrojan(password, sni string, noTLS bool) {
	p.ensureMeta()
	p.meta.setTrojan(password, sni, noTLS)
}

// GetSSMethod returns the Shadowsocks cipher method, or "".
func (p *Proxy) GetSSMethod() string {
	if p.meta == nil {
		return ""
	}
	return p.meta.SSMethod()
}

// GetSSPassword returns the Shadowsocks password or 2022 PSK, or "".
func (p *Proxy) GetSSPassword() string {
	if p.meta == nil {
		return ""
	}
	return p.meta.SSPassword()
}

// SetSS sets Shadowsocks fields. Must run before keyCache is built.
func (p *Proxy) SetSS(method, password string) {
	p.ensureMeta()
	p.meta.setSS(method, password)
}

// GetHy2Auth returns Hysteria2 auth, or "".
func (p *Proxy) GetHy2Auth() string {
	if p.meta == nil {
		return ""
	}
	return p.meta.Hy2Auth()
}

// GetHy2SNI returns Hysteria2 TLS server name, or "".
func (p *Proxy) GetHy2SNI() string {
	if p.meta == nil {
		return ""
	}
	return p.meta.Hy2SNI()
}

// GetHy2Insecure reports disabled Hysteria2 server certificate verification.
func (p *Proxy) GetHy2Insecure() bool {
	if p.meta == nil {
		return false
	}
	return p.meta.Hy2Insecure()
}

// SetHy2 sets Hysteria2 fields. Must run before keyCache is built.
func (p *Proxy) SetHy2(auth, sni string, insecure bool) {
	p.ensureMeta()
	p.meta.setHy2(auth, sni, insecure)
}

// IsHy2 reports whether p uses Hysteria2.
func (p *Proxy) IsHy2() bool { return isHy2Schema(p.Schema) }

// GetTUIC returns an immutable copy of TUIC v5 metadata.
func (p *Proxy) GetTUIC() TUICMeta {
	if p.meta == nil {
		return TUICMeta{}
	}
	if m := p.meta.tuic.Load(); m != nil {
		return *m
	}
	return TUICMeta{}
}

// SetTUIC sets TUIC v5 fields. Must run before keyCache is built.
func (p *Proxy) SetTUIC(m TUICMeta) {
	p.ensureMeta()
	copyMeta := tuicNormalizeMeta(m)
	p.meta.tuic.Store(&copyMeta)
}

// IsTUIC reports whether p uses TUIC v5.
func (p *Proxy) IsTUIC() bool { return isTUICSchema(p.Schema) }

// GetProxyAuth returns the raw userinfo ("user:pass", still percent-encoded)
// of a plain http/https/socks5 proxy, or "".
func (p *Proxy) GetProxyAuth() string {
	if p.meta == nil {
		return ""
	}
	if s := p.meta.proxyAuth.Load(); s != nil {
		return *s
	}
	return ""
}

// SetProxyAuth stores the raw userinfo of a plain proxy. Must run before the
// identity is frozen (keyCache): the credentials are part of the URL, so a
// keyCache built without them would serve one password's transport to
// another's.
func (p *Proxy) SetProxyAuth(raw string) {
	p.ensureMeta()
	p.meta.setProxyAuth(raw)
}

// authUserinfo decodes the raw userinfo for Basic-auth use: the part before
// the first ':' is the user, the rest (a ':' is legal inside a password) the
// password; both percent-decoded. ok is false when there is no userinfo.
func (p *Proxy) authUserinfo() (user, pass string, ok bool) {
	raw := p.GetProxyAuth()
	if raw == "" {
		return "", "", false
	}
	u, pw := raw, ""
	if i := strings.IndexByte(raw, ':'); i >= 0 {
		u, pw = raw[:i], raw[i+1:]
	}
	return unescapeUserinfo(u), unescapeUserinfo(pw), true
}

// unescapeUserinfo percent-decodes one userinfo part; a malformed escape
// sequence falls back to the raw spelling (the source line is the authority).
func unescapeUserinfo(s string) string {
	if d, err := url.QueryUnescape(s); err == nil {
		return d
	}
	return s
}

// proxyURLOf renders the proxy as a *url.URL for http.Transport's Proxy field:
// userinfo (when present) becomes u.User, so net/http sends the
// Proxy-Authorization header for http/https proxies and speaks RFC 1929
// username/password auth for socks5.
func proxyURLOf(p *Proxy) *url.URL {
	s := p.Schema
	if s == "" {
		s = "http"
	}
	u := &url.URL{Scheme: s, Host: p.Addr()}
	if user, pass, ok := p.authUserinfo(); ok {
		if pass != "" {
			u.User = url.UserPassword(user, pass)
		} else {
			u.User = url.User(user)
		}
	}
	return u
}

// ensureMeta is a fallback for Proxy values built outside the known
// construction sites (checker literals, ParseProxyLine — both allocate meta
// eagerly now). SetGeoIP/SetVLESS still call it, but on the normal path it is
// a nil check that never writes: the pointer is published before the bucket
// ever sees the Proxy, so concurrent readers never race the field.
func (p *Proxy) ensureMeta() {
	if p.meta == nil {
		p.meta = &ProxyMeta{}
	}
}

// IsVLESS reports whether the proxy uses the VLESS protocol.
func (p *Proxy) IsVLESS() bool { return p.Schema == "vless" }

// IsTrojan reports whether the proxy uses the Trojan protocol.
func (p *Proxy) IsTrojan() bool { return p.Schema == "trojan" }

// IsSS reports whether the proxy uses Shadowsocks (legacy AEAD or 2022).
func (p *Proxy) IsSS() bool { return p.Schema == "ss" }

func buildVLESSQuery(p *Proxy) string {
	var params []string
	add := func(key, value string) {
		if value != "" {
			params = append(params, key+"="+url.QueryEscape(value))
		}
	}
	add("flow", p.GetVLESSFlow())
	add("sni", p.GetVLESSSNI())
	add("pbk", p.GetVLESSPbk())
	add("sid", p.GetVLESSSid())
	add("spider", p.GetVLESSSpider())
	add("fp", p.GetVLESSFP())
	if p.GetVLESSNoTLS() {
		params = append(params, "security=none")
	}
	if len(params) > 0 {
		return "?" + strings.Join(params, "&")
	}
	return ""
}

// buildTrojanQuery renders the persisted trojan parameters: only the SNI
// override (empty = dial falls back to host) and the plaintext marker.
// The password rides in userinfo, not here; transport type is always TCP
// (ws/grpc entries are rejected at extraction, so there is nothing to keep).
func buildTrojanQuery(p *Proxy) string {
	var params []string
	if p.GetTrojanSNI() != "" {
		params = append(params, "sni="+p.GetTrojanSNI())
	}
	if p.GetTrojanNoTLS() {
		params = append(params, "security=none")
	}
	if len(params) > 0 {
		return "?" + strings.Join(params, "&")
	}
	return ""
}
