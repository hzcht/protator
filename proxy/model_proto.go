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
// back into a URL; AppendURL/URL/Key in model_url.go call them.

type vlessMeta struct {
	UUID, Flow, SNI, Pbk, Sid, Spider, FP string
	Transport, Path, Host                 string
	NoTLS                                 bool
}

type trojanMeta struct {
	Password, SNI         string
	Transport, Path, Host string
	NoTLS                 bool
}

type ssMeta struct {
	Method, Password string
}

type hy2Meta struct {
	Auth, SNI string
	Insecure  bool
}

// ProxyMeta holds cold fields (admin/debug only) - not accessed on the hot
// serving path. Keeping these separate reduces Proxy size from ~200B to ~120B,
// reducing GC pressure.
//
// Each protocol is one immutable struct behind an atomic pointer. A checker
// goroutine publishes a complete value (SetGeoIP / SetVLESS) and readers
// (admin, dialer, revalidation) load it from any goroutine; replacing the
// whole value keeps the fields mutually consistent and makes a new protocol
// field a one-line struct change instead of another atomic pointer plus getter.
type ProxyMeta struct {
	country atomic.Pointer[string] // ISO 3166-1 alpha-2
	asn     atomic.Pointer[string] // "AS12345 Provider Name"

	vless  atomic.Pointer[vlessMeta]
	trojan atomic.Pointer[trojanMeta]
	vmess  atomic.Pointer[vmessMeta]
	ss     atomic.Pointer[ssMeta]
	hy2    atomic.Pointer[hy2Meta]
	tuic   atomic.Pointer[TUICMeta]

	// proxyAuth carries the raw userinfo ("user:pass", still percent-encoded)
	// of a plain proxy (http/https/socks5): same lossless-round-trip contract
	// as trojanPassword. Empty = no credentials. socks4 keeps none (the
	// protocol has no password auth), trojan/vless carry theirs in their own
	// fields.
	proxyAuth atomic.Pointer[string]
}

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

func (p *ProxyMeta) vlessValue() vlessMeta {
	if m := p.vless.Load(); m != nil {
		return *m
	}
	return vlessMeta{}
}

func (p *ProxyMeta) trojanValue() trojanMeta {
	if m := p.trojan.Load(); m != nil {
		return *m
	}
	return trojanMeta{}
}

func (p *ProxyMeta) ssValue() ssMeta {
	if m := p.ss.Load(); m != nil {
		return *m
	}
	return ssMeta{}
}

func (p *ProxyMeta) hy2Value() hy2Meta {
	if m := p.hy2.Load(); m != nil {
		return *m
	}
	return hy2Meta{}
}

// VLESSUUID returns the share-link UUID, or "".
func (p *ProxyMeta) VLESSUUID() string { return p.vlessValue().UUID }

// VLESSFlow returns the flow control value (e.g. "xtls-rprx-vision"), or "".
func (p *ProxyMeta) VLESSFlow() string { return p.vlessValue().Flow }

// VLESSSNI returns the server name sent in the TLS handshake, or "".
func (p *ProxyMeta) VLESSSNI() string { return p.vlessValue().SNI }

// VLESSPbk returns the REALITY public key, or "".
func (p *ProxyMeta) VLESSPbk() string { return p.vlessValue().Pbk }

// VLESSSid returns the REALITY short ID, or "".
func (p *ProxyMeta) VLESSSid() string { return p.vlessValue().Sid }

// VLESSSpider returns the spider header value (vision transport), or "".
func (p *ProxyMeta) VLESSSpider() string { return p.vlessValue().Spider }

// VLESSNoTLS reports security=none: the link is plaintext with no TLS layer.
func (p *ProxyMeta) VLESSNoTLS() bool { return p.vlessValue().NoTLS }

// TrojanPassword returns the trojan password as it appeared in the URL (still
// percent-encoded), or "".
func (p *ProxyMeta) TrojanPassword() string { return p.trojanValue().Password }

// TrojanSNI returns the trojan TLS server name, or "".
func (p *ProxyMeta) TrojanSNI() string { return p.trojanValue().SNI }

// TrojanNoTLS reports security=none: the trojan payload is sent in plaintext.
func (p *ProxyMeta) TrojanNoTLS() bool { return p.trojanValue().NoTLS }

// SSMethod returns the Shadowsocks cipher method, or "".
func (p *ProxyMeta) SSMethod() string { return p.ssValue().Method }

// SSPassword returns the Shadowsocks password (legacy) or base64 PSK (2022).
func (p *ProxyMeta) SSPassword() string { return p.ssValue().Password }

// Hy2Auth returns Hysteria2 auth, or "".
func (p *ProxyMeta) Hy2Auth() string { return p.hy2Value().Auth }

// Hy2SNI returns Hysteria2 TLS server name, or "".
func (p *ProxyMeta) Hy2SNI() string { return p.hy2Value().SNI }

// Hy2Insecure reports disabled server certificate verification.
func (p *ProxyMeta) Hy2Insecure() bool { return p.hy2Value().Insecure }

func (p *ProxyMeta) set(country, asn string) {
	// Publish empty values too, so a reader never sees the pre-set state of a
	// field that was explicitly cleared.
	p.country.Store(ptrTo(country))
	p.asn.Store(ptrTo(asn))
}

func (p *ProxyMeta) setVLESS(uuid, flow, sni, pbk, sid, spider string, noTLS bool) {
	p.vless.Store(&vlessMeta{
		UUID: uuid, Flow: flow, SNI: sni, Pbk: pbk, Sid: sid, Spider: spider, NoTLS: noTLS,
	})
}

func (p *ProxyMeta) setTrojan(password, sni string, noTLS bool) {
	p.trojan.Store(&trojanMeta{Password: password, SNI: sni, NoTLS: noTLS})
}

func (p *ProxyMeta) setSS(method, password string) {
	p.ss.Store(&ssMeta{Method: method, Password: password})
}

func (p *ProxyMeta) setHy2(auth, sni string, insecure bool) {
	p.hy2.Store(&hy2Meta{Auth: auth, SNI: sni, Insecure: insecure})
}

func (p *ProxyMeta) setProxyAuth(raw string) {
	p.proxyAuth.Store(ptrTo(raw))
}

func ptrTo(s string) *string { return &s }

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
	return p.meta.vlessValue().FP
}

// SetVLESSFP sets VLESS uTLS fingerprint. It is copy-on-write: SetVLESS
// publishes the immutable value, then the checker may refine the fingerprint.
func (p *Proxy) SetVLESSFP(fp string) {
	p.ensureMeta()
	for {
		old := p.meta.vless.Load()
		next := vlessMeta{}
		if old != nil {
			next = *old
		}
		next.FP = fp
		if p.meta.vless.CompareAndSwap(old, &next) {
			return
		}
	}
}

// SetVLESS sets VLESS-specific fields (called by checker after validation).
func (p *Proxy) SetVLESS(uuid, flow, sni, pbk, sid, spider string, noTLS bool) {
	p.ensureMeta()
	p.meta.setVLESS(uuid, flow, sni, pbk, sid, spider, noTLS)
}

// SetTransport stores the VLESS/Trojan WebSocket transport ("ws") and its
// path/Host header. Empty transport means plain TCP. Copy-on-write on the
// protocol's atomic metadata pointer, like SetVLESSFP.
func (p *Proxy) SetTransport(transport, path, host string) {
	p.ensureMeta()
	transport = strings.ToLower(strings.TrimSpace(transport))
	if transport == "tcp" || transport == "raw" {
		transport = ""
	}
	switch p.Schema {
	case "vless":
		for {
			old := p.meta.vless.Load()
			next := vlessMeta{}
			if old != nil {
				next = *old
			}
			next.Transport, next.Path, next.Host = transport, path, host
			if p.meta.vless.CompareAndSwap(old, &next) {
				return
			}
		}
	case "trojan":
		for {
			old := p.meta.trojan.Load()
			next := trojanMeta{}
			if old != nil {
				next = *old
			}
			next.Transport, next.Path, next.Host = transport, path, host
			if p.meta.trojan.CompareAndSwap(old, &next) {
				return
			}
		}
	case "vmess":
		for {
			old := p.meta.vmess.Load()
			next := vmessMeta{}
			if old != nil {
				next = *old
			}
			next.Transport, next.Path, next.Host = transport, path, host
			if p.meta.vmess.CompareAndSwap(old, &next) {
				return
			}
		}
	}
}

// GetTransport returns the VLESS/Trojan transport ("ws" or ""), path and Host.
func (p *Proxy) GetTransport() (transport, path, host string) {
	if p.meta == nil {
		return "", "", ""
	}
	switch p.Schema {
	case "vless":
		m := p.meta.vlessValue()
		return m.Transport, m.Path, m.Host
	case "trojan":
		m := p.meta.trojanValue()
		return m.Transport, m.Path, m.Host
	case "vmess":
		m := p.meta.vmessValue()
		return m.Transport, m.Path, m.Host
	}
	return "", "", ""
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
	if t, path, host := p.GetTransport(); t == "ws" {
		add("type", "ws")
		add("path", path)
		add("host", host)
	}
	if len(params) > 0 {
		return "?" + strings.Join(params, "&")
	}
	return ""
}

// buildTrojanQuery renders the persisted trojan parameters: the SNI override
// (empty = dial falls back to host), the plaintext marker, and ws transport
// fields when present. The password rides in userinfo, not here.
func buildTrojanQuery(p *Proxy) string {
	var params []string
	add := func(key, value string) {
		if value != "" {
			params = append(params, key+"="+url.QueryEscape(value))
		}
	}
	add("sni", p.GetTrojanSNI())
	if p.GetTrojanNoTLS() {
		params = append(params, "security=none")
	}
	if t, path, host := p.GetTransport(); t == "ws" {
		add("type", "ws")
		add("path", path)
		add("host", host)
	}
	if len(params) > 0 {
		return "?" + strings.Join(params, "&")
	}
	return ""
}
