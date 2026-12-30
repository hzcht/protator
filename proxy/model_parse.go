package proxy

import (
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
)

// ParseProxyLine parses queue lines into a Proxy.
// Accepted forms: "host:port", "host:port:user:pass",
// "scheme://host:port", "scheme://user:pass@host:port",
// "user:pass@host:port", "vless://uuid@host:port?...",
// "trojan://password@host:port?...".
func ParseProxyLine(line string) (*Proxy, error) {
	s := strings.TrimSpace(line)
	if s == "" || strings.HasPrefix(s, "#") {
		return nil, fmt.Errorf("empty or comment")
	}

	schema := "http"
	explicitScheme := false
	rest := s
	if i := strings.Index(s, "://"); i >= 0 {
		explicitScheme = true
		schema = strings.ToLower(s[:i])
		// Umbrella spellings (socks5h://, socks4a://) normalize to dialer
		// names: the extractor already does this, but queue/pool files may
		// carry the raw spelling and validSchema would reject them. Mapped
		// explicitly (not via normScheme, whose default is "http" for the
		// extractor's unknown-schema case — routing trojan/vless through it
		// would silently re-tag them as http).
		switch schema {
		case "socks5h":
			schema = "socks5"
		case "socks4a", "socks":
			schema = "socks4"
		}
		if !validSchema(schema) {
			return nil, fmt.Errorf("unknown scheme %q", schema)
		}
		rest = s[i+3:]
	}
	if schema == "vmess" {
		c, ok := parseVMessURL(s)
		if !ok {
			return nil, fmt.Errorf("bad vmess URL")
		}
		p := &Proxy{Schema: "vmess", Host: c.Host, Port: c.Port, meta: &ProxyMeta{}}
		p.SetVMess(c.VMessUUID, c.VMessSecurity, c.VMessAlterID, c.VMessSNI, c.VMessFP, c.VMessNoTLS)
		p.SetTransport(c.Transport, c.TransportPath, c.TransportHost)
		p.keyCache = p.URL()
		return p, nil
	}
	if schema == "ss" {
		c, ok := parseSSURL(s)
		if !ok {
			return nil, fmt.Errorf("bad shadowsocks URL")
		}
		p := &Proxy{Schema: "ss", Host: c.Host, Port: c.Port, meta: &ProxyMeta{}}
		p.SetSS(c.SSMethod, c.SSPassword)
		p.keyCache = p.URL()
		return p, nil
	}
	if isHy2Schema(schema) {
		c, ok := parseHysteria2URL(s)
		if !ok {
			return nil, fmt.Errorf("bad hysteria2 URL")
		}
		p := &Proxy{Schema: hy2Schema, Host: c.Host, Port: c.Port, meta: &ProxyMeta{}}
		p.SetHy2(c.Hy2Auth, c.Hy2SNI, c.Hy2Insecure)
		p.keyCache = p.URL()
		return p, nil
	}
	if isTUICSchema(schema) {
		c, ok := parseTUICURL(s)
		if !ok {
			return nil, fmt.Errorf("bad tuic URL")
		}
		p := &Proxy{Schema: tuicSchema, Host: c.Host, Port: c.Port, meta: &ProxyMeta{}}
		p.SetTUIC(c.TUIC)
		p.keyCache = p.URL()
		return p, nil
	}
	// Handle VLESS URL parameters (uuid, flow, sni, pbk, sid, spider)
	vlessUUID, vlessFlow, vlessSNI, vlessPbk, vlessSid, vlessSpider, vlessFP, vlessSecurity := "", "", "", "", "", "", "", ""
	vlessTransport, vlessPath, vlessHost := "", "", ""
	vlessNoTLS := false
	if schema == "vless" {
		// Format: vless://uuid@host:port?flow=...&sni=...&pbk=...&sid=...&spider=...
		if at := strings.LastIndex(rest, "@"); at >= 0 {
			vlessUUID = rest[:at]
			rest = rest[at+1:]
		}
		// Drop the #remarks fragment before parsing the query: share links
		// carry it after the params, and without this the last param's value
		// became "tcp#name" and rejected the whole link.
		if h := strings.IndexByte(rest, '#'); h >= 0 {
			rest = rest[:h]
		}
		// Parse query parameters
		var qp []queryParam
		rest, qp = splitQueryParams(rest)
		for _, p := range qp {
			k, v := p.key, p.val
			switch k {
			case "flow":
				vlessFlow = v
			case "sni":
				vlessSNI = v
			case "pbk":
				vlessPbk = v
			case "sid":
				vlessSid = v
			case "spider", "spiderX":
				vlessSpider = v
			case "fp":
				vlessFP = v
			case "type":
				switch strings.ToLower(v) {
				case "", "tcp", "raw":
				case "ws":
					vlessTransport = "ws"
				default:
					return nil, fmt.Errorf("unsupported VLESS transport %q", v)
				}
			case "path":
				vlessPath = v
			case "host":
				vlessHost = v
			case "security":
				switch v {
				case "", "tls", "reality":
					vlessSecurity, vlessNoTLS = v, false
				case "none":
					vlessSecurity, vlessNoTLS = v, true
				default:
					return nil, fmt.Errorf("unsupported VLESS security %q", v)
				}
			}
		}
		if err := validateVLESSParams(vlessUUID, vlessFlow, vlessPbk, vlessSid, vlessFP, vlessSecurity, vlessNoTLS); err != nil {
			return nil, err
		}
		if vlessTransport == "ws" && vlessFlow != "" {
			return nil, fmt.Errorf("unsupported VLESS flow %q over ws", vlessFlow)
		}
	}

	// Handle trojan URL parameters (password in userinfo, sni, security).
	// Format: trojan://password@host:port?sni=...&security=none
	// The password stays in URL form (still percent-encoded): the handshake
	// decodes it once, and raw storage keeps URL()/ParseProxyLine a lossless
	// round trip for passwords containing #/@/? (LastIndex(@) still splits
	// userinfo correctly; # and ? would not survive a decode/re-encode).
	trojanPassword, trojanSNI, trojanNoTLS := "", "", false
	trojanTransport, trojanPath, trojanHost := "", "", ""
	if schema == "trojan" {
		if at := strings.LastIndex(rest, "@"); at >= 0 {
			trojanPassword = rest[:at]
			rest = rest[at+1:]
		}
		if h := strings.IndexByte(rest, '#'); h >= 0 {
			rest = rest[:h]
		}
		var qp []queryParam
		rest, qp = splitQueryParams(rest)
		for _, p := range qp {
			switch p.key {
			case "sni":
				trojanSNI = p.val
			case "security":
				trojanNoTLS = p.val == "none"
			case "type":
				switch strings.ToLower(p.val) {
				case "", "tcp", "raw":
				case "ws":
					trojanTransport = "ws"
				default:
					return nil, fmt.Errorf("unsupported trojan transport %q", p.val)
				}
			case "path":
				trojanPath = p.val
			case "host":
				trojanHost = p.val
			}
		}
	}

	// Plain-proxy credentials (user:pass@host:port). trojan/vless consumed
	// their userinfo above; here it means proxy authentication. Stored raw
	// (still percent-encoded) for a lossless URL()/ParseProxyLine round trip —
	// socks4 is excluded: the protocol has no password auth, so a userinfo
	// there is junk that would turn a working anonymous dial into a failing
	// authenticated one.
	var proxyAuth string
	if at := strings.LastIndex(rest, "@"); at >= 0 {
		if schema == "http" || schema == "https" || schema == "socks5" {
			proxyAuth = rest[:at]
		}
		rest = rest[at+1:]
	}
	// A raw #fragment on a plain line is a remarks label, not part of the
	// host:port; strip it after the userinfo split so a raw '#' in a password
	// stays untouched.
	if h := strings.IndexByte(rest, '#'); h >= 0 {
		rest = rest[:h]
	}

	// host:port:user:pass exports (spys-style columns) carry neither a
	// scheme nor an "@". Tried only when the line had no explicit scheme and
	// no userinfo: the shape is then unambiguous enough — one dotted host,
	// one numeric port, the rest is the raw userinfo (SplitN keeps any
	// further colons inside the password).
	if !explicitScheme && proxyAuth == "" {
		if host, port, auth, ok := splitCredentialColumns(rest); ok {
			p := &Proxy{Schema: schema, Host: host, Port: port, meta: &ProxyMeta{}}
			p.SetProxyAuth(auth)
			p.keyCache = p.URL()
			return p, nil
		}
	}

	host, portStr, err := splitHostPort(rest)
	if err != nil {
		return nil, err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return nil, fmt.Errorf("bad port %q", portStr)
	}
	if port < 1 || port > 65535 {
		return nil, fmt.Errorf("port out of range %d", port)
	}
	// meta is allocated eagerly: ParseProxyLine is one of the few remaining
	// construction sites, and a Proxy published with meta == nil lets
	// revalidation's SetGeoIP/SetVLESS race concurrent admin reads of the
	// same plain pointer field (ensureMeta's "before publication" contract
	// is broken by the revalidate path).
	p := &Proxy{Schema: schema, Host: host, Port: port, meta: &ProxyMeta{}}
	if schema == "vless" {
		p.SetVLESS(vlessUUID, vlessFlow, vlessSNI, vlessPbk, vlessSid, vlessSpider, vlessNoTLS)
		p.SetVLESSFP(vlessFP)
		p.SetTransport(vlessTransport, vlessPath, vlessHost)
	}
	if schema == "trojan" {
		p.SetTrojan(trojanPassword, trojanSNI, trojanNoTLS)
		p.SetTransport(trojanTransport, trojanPath, trojanHost)
	}
	if proxyAuth != "" {
		p.SetProxyAuth(proxyAuth)
	}
	p.keyCache = p.URL()
	return p, nil
}

// candidateFromProxy converts a parsed proxy back into a candidate, carrying
// every credential the pipeline can act on. RevalidateSeeded and the pool
// reader go through this: a Proxy re-emitted as a bare {host, port, schema}
// candidate loses its trojan password / vless UUID / http userinfo, and the
// checker can then never validate it — the entry was dropped as dead on every
// restart despite being alive.
// queryParam is one decoded query key/value pair, kept in source order so a
// repeated key overrides the earlier value exactly as the manual loops did.
type queryParam struct {
	key string
	val string
}

// splitQueryParams strips and returns the ?query of rest as decoded pairs.
func splitQueryParams(rest string) (string, []queryParam) {
	q := strings.Index(rest, "?")
	if q < 0 {
		return rest, nil
	}
	query := rest[q+1:]
	parts := strings.Split(query, "&")
	out := make([]queryParam, 0, len(parts))
	for _, kv := range parts {
		eq := strings.Index(kv, "=")
		if eq < 0 {
			continue
		}
		k, v := kv[:eq], kv[eq+1:]
		if decoded, err := url.QueryUnescape(v); err == nil {
			v = decoded
		}
		out = append(out, queryParam{key: k, val: v})
	}
	return rest[:q], out
}

func candidateFromProxy(p *Proxy, source string) Candidate {
	tr, trPath, trHost := p.GetTransport()
	return Candidate{
		Private:        p.IsPrivate() || strings.HasPrefix(source, "private://"),
		Host:           p.Host,
		Port:           p.Port,
		Schema:         p.Schema,
		Source:         source,
		VLESSUUID:      p.GetVLESSUUID(),
		VLESSFlow:      p.GetVLESSFlow(),
		VLESSSNI:       p.GetVLESSSNI(),
		VLESSPbk:       p.GetVLESSPbk(),
		VLESSSid:       p.GetVLESSSid(),
		VLESSSpider:    p.GetVLESSSpider(),
		VLESSFP:        p.GetVLESSFP(),
		VLESSNoTLS:     p.GetVLESSNoTLS(),
		TrojanPassword: p.GetTrojanPassword(),
		TrojanSNI:      p.GetTrojanSNI(),
		TrojanNoTLS:    p.GetTrojanNoTLS(),
		Transport:      tr,
		TransportPath:  trPath,
		TransportHost:  trHost,
		VMessUUID:      p.GetVMessUUID(),
		VMessSecurity:  p.GetVMessSecurity(),
		VMessAlterID:   p.GetVMessAlterID(),
		VMessSNI:       p.GetVMessSNI(),
		VMessFP:        p.GetVMessFP(),
		VMessNoTLS:     p.GetVMessNoTLS(),
		SSMethod:       p.GetSSMethod(),
		SSPassword:     p.GetSSPassword(),
		Hy2Auth:        p.GetHy2Auth(),
		Hy2SNI:         p.GetHy2SNI(),
		Hy2Insecure:    p.GetHy2Insecure(),
		TUIC:           p.GetTUIC(),
		ProxyAuth:      p.GetProxyAuth(),
	}
}

// splitHostPort splits host:port, handling [ipv6]:port and bare IPv6 without
// brackets followed by ":port" (which is ambiguous — treat as bracketed form
// requirement, i.e. require net.SplitHostPort for correctness).
func splitHostPort(s string) (string, string, error) {
	// Bracketed form or domain form: handled by net.SplitHostPort.
	if strings.HasPrefix(s, "[") {
		host, port, err := net.SplitHostPort(s)
		if err != nil {
			return "", "", err
		}
		return host, port, nil
	}
	// bare host:port with single colon (IPv4/domain) or [host]:port
	if strings.Count(s, ":") == 1 {
		host, port, err := net.SplitHostPort(s)
		if err != nil {
			return "", "", err
		}
		return host, port, nil
	}
	return "", "", fmt.Errorf("not a host:port string %q", s)
}

// splitCredentialColumns parses "host:port:user:pass" — the credential shape
// spys-style exports publish. Deliberately narrow: no brackets, no "@", no
// URL-significant bytes anywhere; a dotted host (IPv4 or domain), a numeric
// port, and both credential fields non-empty. Anything else falls through to
// the normal host:port path, so a bare IPv6 line with several colons is not
// misread as auth (its port field would not parse).
func splitCredentialColumns(s string) (host string, port int, auth string, ok bool) {
	if strings.ContainsAny(s, "[]@/?# \t\r\n\"'<>") {
		return "", 0, "", false
	}
	parts := strings.SplitN(s, ":", 4)
	if len(parts) != 4 || !strings.Contains(parts[0], ".") || parts[2] == "" || parts[3] == "" {
		return "", 0, "", false
	}
	p, err := strconv.Atoi(parts[1])
	if err != nil || p < 1 || p > 65535 {
		return "", 0, "", false
	}
	return parts[0], p, parts[2] + ":" + parts[3], true
}
