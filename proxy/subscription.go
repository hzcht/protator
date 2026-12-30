package proxy

import (
	"encoding/base64"
	"encoding/json"
	"net"
	"net/url"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"
)

// Subscription import: collectors and static files often carry whole client
// profiles (Xray/V2Ray config arrays like a vpn.json, sing-box outbounds or a
// Clash proxies list) instead of plain lists or share links. Those documents
// are parsed into the same Candidate shape the share-link parsers already
// validate, so no new dialer semantics are introduced; unsupported protocols
// and transports are skipped rather than guessed.
//
// ParseSubscription returns (cands, true) when the body is recognised as a
// profile document, even if it contains no supported outbound, so the caller
// does not fall back to text-regex extraction over JSON keys. Any other body
// returns ok=false and the normal extractor handles it.

// ParseSubscription detects and parses Xray JSON, sing-box JSON, Clash JSON/YAML
// profile documents.
func ParseSubscription(body []byte) ([]Candidate, bool) {
	s := strings.TrimSpace(strings.TrimPrefix(string(body), "\uFEFF"))
	if s == "" {
		return nil, false
	}
	switch s[0] {
	case '[', '{':
		if out, ok := parseSubscriptionJSON(s); ok {
			return out, true
		}
	}
	if strings.Contains(s, "proxies:") {
		var doc struct {
			Proxies []map[string]any `yaml:"proxies"`
		}
		if err := yaml.Unmarshal(body, &doc); err == nil && doc.Proxies != nil {
			out := make([]Candidate, 0, len(doc.Proxies))
			for _, m := range doc.Proxies {
				if c, ok := candidateFromClashProxy(m); ok {
					out = append(out, c)
				}
			}
			return out, true
		}
	}
	return nil, false
}

func parseSubscriptionJSON(s string) ([]Candidate, bool) {
	if strings.HasPrefix(s, "[") {
		var items []json.RawMessage
		if err := json.Unmarshal([]byte(s), &items); err != nil {
			return nil, false
		}
		var out []Candidate
		recognised := false
		for _, raw := range items {
			var obj map[string]json.RawMessage
			if err := json.Unmarshal(raw, &obj); err != nil {
				continue
			}
			if outs, ok := obj["outbounds"]; ok {
				recognised = true
				var list []json.RawMessage
				if json.Unmarshal(outs, &list) == nil {
					for _, o := range list {
						if c, ok := candidateFromOutboundJSON(o); ok {
							out = append(out, c)
						}
					}
				}
				continue
			}
			if proxies, ok := obj["proxies"]; ok {
				cands, ok := parseProxiesJSON(proxies)
				if ok {
					recognised = true
					out = append(out, cands...)
				}
				continue
			}
			if c, ok := candidateFromOutboundJSON(raw); ok {
				recognised = true
				out = append(out, c)
			}
		}
		if recognised {
			return out, true
		}
		return nil, false
	}

	var obj map[string]json.RawMessage
	if err := json.Unmarshal([]byte(s), &obj); err != nil {
		return nil, false
	}
	if outs, ok := obj["outbounds"]; ok {
		var list []json.RawMessage
		if err := json.Unmarshal(outs, &list); err != nil {
			return nil, false
		}
		out := make([]Candidate, 0, len(list))
		for _, o := range list {
			if c, ok := candidateFromOutboundJSON(o); ok {
				out = append(out, c)
			}
		}
		return out, true
	}
	if proxies, ok := obj["proxies"]; ok {
		cands, ok := parseProxiesJSON(proxies)
		if !ok {
			return nil, false
		}
		return cands, true
	}
	return nil, false
}

// parseProxiesJSON handles the "proxies" list of a Clash profile. A list of
// plain strings ({"proxies":["1.2.3.4:8080"]}) is not a profile: returning
// ok=false lets the ordinary extractor read those addresses instead of
// silently dropping the whole document.
func parseProxiesJSON(raw json.RawMessage) ([]Candidate, bool) {
	var list []json.RawMessage
	if err := json.Unmarshal(raw, &list); err != nil {
		return nil, false
	}
	out := make([]Candidate, 0, len(list))
	objects := 0
	for _, p := range list {
		var m map[string]any
		if json.Unmarshal(p, &m) != nil {
			continue
		}
		objects++
		if c, ok := candidateFromClashProxy(m); ok {
			out = append(out, c)
		}
	}
	if len(list) > 0 && objects == 0 {
		return nil, false
	}
	return out, true
}

type subTLS struct {
	Enabled    bool   `json:"enabled"`
	ServerName string `json:"server_name"`
	Insecure   bool   `json:"insecure"`
	UTLS       *struct {
		Enabled     bool   `json:"enabled"`
		Fingerprint string `json:"fingerprint"`
	} `json:"utls"`
	Reality *struct {
		Enabled   bool   `json:"enabled"`
		PublicKey string `json:"public_key"`
		ShortID   string `json:"short_id"`
	} `json:"reality"`
}

type subOutbound struct {
	// Xray / V2Ray shape.
	Protocol       string          `json:"protocol"`
	Settings       json.RawMessage `json:"settings"`
	StreamSettings *subStream      `json:"streamSettings"`
	// sing-box shape.
	Type       string  `json:"type"`
	Server     string  `json:"server"`
	ServerPort int     `json:"server_port"`
	UUID       string  `json:"uuid"`
	Password   string  `json:"password"`
	Method     string  `json:"method"`
	Flow       string  `json:"flow"`
	AlterID    int     `json:"alter_id"`
	Security   string  `json:"security"`
	TLS        *subTLS `json:"tls"`
	Transport  *struct {
		Type    string            `json:"type"`
		Path    string            `json:"path"`
		Headers map[string]string `json:"headers"`
	} `json:"transport"`
	CongestionControl string `json:"congestion_control"`
	UDPRelayMode      string `json:"udp_relay_mode"`
}

type subStream struct {
	Network     string `json:"network"`
	Security    string `json:"security"`
	TLSSettings *struct {
		ServerName  string `json:"serverName"`
		Fingerprint string `json:"fingerprint"`
	} `json:"tlsSettings"`
	RealitySettings *struct {
		ServerName  string `json:"serverName"`
		Fingerprint string `json:"fingerprint"`
		PublicKey   string `json:"publicKey"`
		ShortID     string `json:"shortId"`
		SpiderX     string `json:"spiderX"`
	} `json:"realitySettings"`
	WSSettings *struct {
		Path    string            `json:"path"`
		Headers map[string]string `json:"headers"`
	} `json:"wsSettings"`
}

func headerHost(headers map[string]string) string {
	for k, v := range headers {
		if strings.EqualFold(k, "host") {
			return v
		}
	}
	return ""
}

func clashHeaderHost(v any) string {
	m, ok := v.(map[string]any)
	if !ok {
		return ""
	}
	for k, val := range m {
		if strings.EqualFold(k, "host") {
			if s, ok := val.(string); ok {
				return s
			}
		}
	}
	return ""
}

func candidateFromOutboundJSON(raw json.RawMessage) (Candidate, bool) {
	var o subOutbound
	if err := json.Unmarshal(raw, &o); err != nil {
		return Candidate{}, false
	}
	if o.Protocol != "" {
		return candidateFromXrayOutbound(&o)
	}
	if o.Type != "" {
		return candidateFromSingBoxOutbound(&o)
	}
	return Candidate{}, false
}

func candidateFromXrayOutbound(o *subOutbound) (Candidate, bool) {
	stream := o.StreamSettings
	if stream == nil {
		stream = &subStream{}
	}
	network := strings.ToLower(strings.TrimSpace(stream.Network))
	if network == "" {
		network = "tcp"
	}
	wsPath, wsHost := "", ""
	switch network {
	case "tcp", "raw":
		network = "tcp"
	case "ws":
		if stream.WSSettings != nil {
			wsPath = stream.WSSettings.Path
			wsHost = headerHost(stream.WSSettings.Headers)
		}
	default:
		return Candidate{}, false
	}
	security := strings.ToLower(strings.TrimSpace(stream.Security))
	if security == "" {
		security = "none"
	}
	switch strings.ToLower(o.Protocol) {
	case "vless":
		var s struct {
			Vnext []struct {
				Address string `json:"address"`
				Port    int    `json:"port"`
				Users   []struct {
					ID   string `json:"id"`
					Flow string `json:"flow"`
				} `json:"users"`
			} `json:"vnext"`
		}
		if json.Unmarshal(o.Settings, &s) != nil || len(s.Vnext) == 0 || len(s.Vnext[0].Users) == 0 {
			return Candidate{}, false
		}
		v := s.Vnext[0]
		u := v.Users[0]
		if v.Address == "" || v.Port <= 0 || u.ID == "" {
			return Candidate{}, false
		}
		if network == "ws" && u.Flow != "" {
			return Candidate{}, false
		}
		q := url.Values{}
		q.Set("type", network)
		q.Set("security", security)
		if u.Flow != "" {
			q.Set("flow", u.Flow)
		}
		if network == "ws" {
			q.Set("path", wsPath)
			q.Set("host", wsHost)
		}
		if security == "reality" && stream.RealitySettings != nil {
			r := stream.RealitySettings
			q.Set("sni", r.ServerName)
			q.Set("pbk", r.PublicKey)
			q.Set("sid", r.ShortID)
			q.Set("spiderX", r.SpiderX)
			q.Set("fp", r.Fingerprint)
		} else if stream.TLSSettings != nil {
			q.Set("sni", stream.TLSSettings.ServerName)
			q.Set("fp", stream.TLSSettings.Fingerprint)
		}
		link := vlessShareLink(u.ID, v.Address, v.Port, q)
		return parseVLESSURL(link)
	case "trojan":
		if security == "reality" {
			return Candidate{}, false
		}
		var s struct {
			Servers []struct {
				Address  string `json:"address"`
				Port     int    `json:"port"`
				Password string `json:"password"`
			} `json:"servers"`
		}
		if json.Unmarshal(o.Settings, &s) != nil || len(s.Servers) == 0 {
			return Candidate{}, false
		}
		v := s.Servers[0]
		if v.Address == "" || v.Port <= 0 || v.Password == "" {
			return Candidate{}, false
		}
		q := url.Values{}
		q.Set("type", network)
		q.Set("security", security)
		if stream.TLSSettings != nil {
			q.Set("sni", stream.TLSSettings.ServerName)
		}
		if network == "ws" {
			q.Set("path", wsPath)
			q.Set("host", wsHost)
		}
		return parseTrojanURL(trojanShareLink(v.Password, v.Address, v.Port, q))
	case "vmess":
		if security == "reality" {
			return Candidate{}, false
		}
		var s struct {
			Vnext []struct {
				Address string `json:"address"`
				Port    int    `json:"port"`
				Users   []struct {
					ID       string `json:"id"`
					AlterID  int    `json:"alterId"`
					Security string `json:"security"`
				} `json:"users"`
			} `json:"vnext"`
		}
		if json.Unmarshal(o.Settings, &s) != nil || len(s.Vnext) == 0 || len(s.Vnext[0].Users) == 0 {
			return Candidate{}, false
		}
		v := s.Vnext[0]
		u := v.Users[0]
		if v.Address == "" || v.Port <= 0 || u.ID == "" {
			return Candidate{}, false
		}
		sni, fp := "", ""
		if stream.TLSSettings != nil {
			sni = stream.TLSSettings.ServerName
			fp = stream.TLSSettings.Fingerprint
		}
		link := vmessShareLink(u.ID, v.Address, v.Port, u.AlterID, u.Security, network, wsPath, wsHost, sni, fp, security != "tls")
		return parseVMessURL(link)
	case "shadowsocks":
		var s struct {
			Servers []struct {
				Address  string `json:"address"`
				Port     int    `json:"port"`
				Method   string `json:"method"`
				Password string `json:"password"`
			} `json:"servers"`
		}
		if json.Unmarshal(o.Settings, &s) != nil || len(s.Servers) == 0 {
			return Candidate{}, false
		}
		v := s.Servers[0]
		if v.Address == "" || v.Port <= 0 || v.Method == "" || v.Password == "" {
			return Candidate{}, false
		}
		return parseSSURL(shadowsocksShareLink(v.Method, v.Password, v.Address, v.Port))
	}
	return Candidate{}, false
}

func candidateFromSingBoxOutbound(o *subOutbound) (Candidate, bool) {
	if o.Server == "" || o.ServerPort <= 0 {
		return Candidate{}, false
	}
	network := ""
	wsPath, wsHost := "", ""
	if o.Transport != nil {
		network = strings.ToLower(strings.TrimSpace(o.Transport.Type))
	}
	switch network {
	case "", "tcp", "raw":
		network = "tcp"
	case "ws":
		wsPath = o.Transport.Path
		wsHost = headerHost(o.Transport.Headers)
	default:
		return Candidate{}, false
	}
	tlsEnabled := o.TLS != nil && o.TLS.Enabled
	security := "none"
	sni, fp, pbk, sid := "", "", "", ""
	if tlsEnabled {
		security = "tls"
		sni = o.TLS.ServerName
		if o.TLS.UTLS != nil {
			fp = o.TLS.UTLS.Fingerprint
		}
		if o.TLS.Reality != nil && o.TLS.Reality.Enabled {
			security = "reality"
			pbk = o.TLS.Reality.PublicKey
			sid = o.TLS.Reality.ShortID
		}
	}
	switch strings.ToLower(o.Type) {
	case "vless":
		if o.UUID == "" {
			return Candidate{}, false
		}
		if network == "ws" && o.Flow != "" {
			return Candidate{}, false
		}
		q := url.Values{}
		q.Set("type", network)
		q.Set("security", security)
		if o.Flow != "" {
			q.Set("flow", o.Flow)
		}
		if network == "ws" {
			q.Set("path", wsPath)
			q.Set("host", wsHost)
		}
		if sni != "" {
			q.Set("sni", sni)
		}
		if fp != "" {
			q.Set("fp", fp)
		}
		if security == "reality" {
			q.Set("pbk", pbk)
			q.Set("sid", sid)
			q.Set("spiderX", "/")
		}
		return parseVLESSURL(vlessShareLink(o.UUID, o.Server, o.ServerPort, q))
	case "trojan":
		if o.Password == "" || security == "reality" {
			return Candidate{}, false
		}
		q := url.Values{}
		q.Set("type", network)
		q.Set("security", security)
		if sni != "" {
			q.Set("sni", sni)
		}
		if network == "ws" {
			q.Set("path", wsPath)
			q.Set("host", wsHost)
		}
		return parseTrojanURL(trojanShareLink(o.Password, o.Server, o.ServerPort, q))
	case "vmess":
		if o.UUID == "" || security == "reality" {
			return Candidate{}, false
		}
		link := vmessShareLink(o.UUID, o.Server, o.ServerPort, o.AlterID, o.Security, network, wsPath, wsHost, sni, fp, !tlsEnabled)
		return parseVMessURL(link)
	case "shadowsocks":
		if o.Method == "" || o.Password == "" {
			return Candidate{}, false
		}
		return parseSSURL(shadowsocksShareLink(o.Method, o.Password, o.Server, o.ServerPort))
	case "hysteria2", "hy2":
		u := url.URL{
			Scheme: "hy2",
			User:   url.User(o.Password),
			Host:   net.JoinHostPort(o.Server, strconv.Itoa(o.ServerPort)),
		}
		q := url.Values{}
		if sni != "" {
			q.Set("sni", sni)
		}
		if o.TLS != nil && o.TLS.Insecure {
			q.Set("insecure", "1")
		}
		u.RawQuery = q.Encode()
		return parseHysteria2URL(u.String())
	case "tuic":
		if o.UUID == "" || o.Password == "" {
			return Candidate{}, false
		}
		return candidateFromTUICFields(o.UUID, o.Password, o.Server, o.ServerPort, sni, "h3",
			o.CongestionControl, o.UDPRelayMode, o.TLS != nil && o.TLS.Insecure)
	}
	return Candidate{}, false
}

func candidateFromClashProxy(m map[string]any) (Candidate, bool) {
	server := clashString(m, "server")
	port := clashInt(m, "port")
	if server == "" || port <= 0 {
		return Candidate{}, false
	}
	typ := strings.ToLower(clashString(m, "type"))
	network := strings.ToLower(clashString(m, "network"))
	wsPath, wsHost := "", ""
	switch network {
	case "", "tcp", "raw":
		network = "tcp"
	case "ws":
		if opts, ok := m["ws-opts"].(map[string]any); ok {
			wsPath = clashString(opts, "path")
			wsHost = clashHeaderHost(opts["headers"])
		}
	default:
		return Candidate{}, false
	}
	switch typ {
	case "vless":
		uuid := clashString(m, "uuid")
		if uuid == "" {
			return Candidate{}, false
		}
		flow := clashString(m, "flow")
		if network == "ws" && flow != "" {
			return Candidate{}, false
		}
		q := url.Values{}
		q.Set("type", network)
		if network == "ws" {
			q.Set("path", wsPath)
			q.Set("host", wsHost)
		}
		security := "none"
		if clashBool(m, "tls") {
			security = "tls"
		}
		if ro, ok := m["reality-opts"].(map[string]any); ok && len(ro) > 0 {
			security = "reality"
			q.Set("pbk", clashString(ro, "public-key"))
			q.Set("sid", clashString(ro, "short-id"))
			q.Set("spiderX", "/")
		}
		q.Set("security", security)
		if sni := firstNonEmpty(clashString(m, "servername"), clashString(m, "sni")); sni != "" {
			q.Set("sni", sni)
		}
		if flow != "" {
			q.Set("flow", flow)
		}
		if fp := firstNonEmpty(clashString(m, "client-fingerprint"), clashString(m, "fingerprint")); fp != "" {
			q.Set("fp", fp)
		}
		return parseVLESSURL(vlessShareLink(uuid, server, port, q))
	case "trojan":
		password := clashString(m, "password")
		if password == "" {
			return Candidate{}, false
		}
		if _, reality := m["reality-opts"]; reality {
			return Candidate{}, false
		}
		security := "tls"
		if v, ok := m["tls"]; ok {
			if b, ok := v.(bool); ok && !b {
				security = "none"
			}
		}
		q := url.Values{}
		q.Set("type", network)
		q.Set("security", security)
		if network == "ws" {
			q.Set("path", wsPath)
			q.Set("host", wsHost)
		}
		if sni := firstNonEmpty(clashString(m, "sni"), clashString(m, "servername")); sni != "" {
			q.Set("sni", sni)
		}
		return parseTrojanURL(trojanShareLink(password, server, port, q))
	case "vmess":
		uuid := clashString(m, "uuid")
		if uuid == "" {
			return Candidate{}, false
		}
		aid := clashInt(m, "alterId")
		if aid == 0 {
			aid = clashInt(m, "alter-id")
		}
		noTLS := !clashBool(m, "tls")
		sni := firstNonEmpty(clashString(m, "servername"), clashString(m, "sni"))
		fp := firstNonEmpty(clashString(m, "client-fingerprint"), clashString(m, "fingerprint"))
		link := vmessShareLink(uuid, server, port, aid, clashString(m, "cipher"), network, wsPath, wsHost, sni, fp, noTLS)
		return parseVMessURL(link)
	case "ss", "shadowsocks":
		method := firstNonEmpty(clashString(m, "cipher"), clashString(m, "method"))
		password := clashString(m, "password")
		if method == "" || password == "" {
			return Candidate{}, false
		}
		return parseSSURL(shadowsocksShareLink(method, password, server, port))
	case "hysteria2", "hy2":
		if _, obfs := m["obfs"]; obfs {
			return Candidate{}, false
		}
		password := firstNonEmpty(clashString(m, "password"), clashString(m, "auth"))
		u := url.URL{Scheme: "hy2", User: url.User(password), Host: net.JoinHostPort(server, strconv.Itoa(port))}
		q := url.Values{}
		if sni := firstNonEmpty(clashString(m, "sni"), clashString(m, "servername")); sni != "" {
			q.Set("sni", sni)
		}
		if clashBool(m, "skip-cert-verify") {
			q.Set("insecure", "1")
		}
		u.RawQuery = q.Encode()
		return parseHysteria2URL(u.String())
	case "tuic":
		uuid := clashString(m, "uuid")
		password := clashString(m, "password")
		if uuid == "" || password == "" {
			return Candidate{}, false
		}
		alpn := clashStringList(m, "alpn")
		if alpn == "" {
			alpn = "h3"
		}
		congestion := firstNonEmpty(clashString(m, "congestion-controller"), clashString(m, "congestion_control"))
		return candidateFromTUICFields(uuid, password, server, port,
			firstNonEmpty(clashString(m, "sni"), clashString(m, "servername")), alpn,
			congestion, clashString(m, "udp-relay-mode"), clashBool(m, "skip-cert-verify"))
	}
	return Candidate{}, false
}

func candidateFromTUICFields(uuid, password, server string, port int, sni, alpn, congestion, udpRelay string, insecure bool) (Candidate, bool) {
	u := url.URL{
		Scheme: "tuic",
		User:   url.UserPassword(uuid, password),
		Host:   net.JoinHostPort(server, strconv.Itoa(port)),
	}
	q := url.Values{}
	q.Set("version", "5")
	if strings.TrimSpace(sni) == "" {
		sni = server
	}
	q.Set("sni", sni)
	if strings.TrimSpace(alpn) == "" {
		alpn = "h3"
	}
	q.Set("alpn", alpn)
	if strings.TrimSpace(congestion) == "" {
		congestion = "cubic"
	}
	q.Set("congestion_control", congestion)
	if strings.TrimSpace(udpRelay) == "" {
		udpRelay = "native"
	}
	q.Set("udp_relay_mode", udpRelay)
	if insecure {
		q.Set("insecure", "1")
	}
	u.RawQuery = q.Encode()
	return parseTUICURL(u.String())
}

func vlessShareLink(uuid, host string, port int, q url.Values) string {
	u := url.URL{
		Scheme:   "vless",
		User:     url.User(uuid),
		Host:     net.JoinHostPort(host, strconv.Itoa(port)),
		RawQuery: q.Encode(),
	}
	return u.String()
}

func trojanShareLink(password, host string, port int, q url.Values) string {
	// trojan password is stored raw (percent-encoded) and decoded by the dialer
	// with QueryUnescape, so QueryEscape is the matching encoder.
	return "trojan://" + url.QueryEscape(password) + "@" + net.JoinHostPort(host, strconv.Itoa(port)) + "?" + q.Encode()
}

func shadowsocksShareLink(method, password, host string, port int) string {
	userinfo := base64.RawURLEncoding.EncodeToString([]byte(method + ":" + password))
	return "ss://" + userinfo + "@" + net.JoinHostPort(host, strconv.Itoa(port))
}

func clashString(m map[string]any, key string) string {
	v, ok := m[key]
	if !ok || v == nil {
		return ""
	}
	if s, ok := v.(string); ok {
		return strings.TrimSpace(s)
	}
	return ""
}

func clashStringList(m map[string]any, key string) string {
	v, ok := m[key]
	if !ok || v == nil {
		return ""
	}
	switch t := v.(type) {
	case []any:
		parts := make([]string, 0, len(t))
		for _, item := range t {
			if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
				parts = append(parts, strings.TrimSpace(s))
			}
		}
		return strings.Join(parts, ",")
	case string:
		return strings.TrimSpace(t)
	}
	return ""
}

func clashInt(m map[string]any, key string) int {
	v, ok := m[key]
	if !ok || v == nil {
		return 0
	}
	switch n := v.(type) {
	case int:
		return n
	case int64:
		return int(n)
	case float64:
		return int(n)
	case string:
		i, err := strconv.Atoi(strings.TrimSpace(n))
		// NOERR: a malformed integer in a profile degrades to 0 (field absent).
		_ = err
		return i
	}
	return 0
}

func clashBool(m map[string]any, key string) bool {
	v, ok := m[key]
	if !ok {
		return false
	}
	switch b := v.(type) {
	case bool:
		return b
	case string:
		parsed, err := strconv.ParseBool(strings.TrimSpace(b))
		// NOERR: an unrecognised boolean spelling is treated as false.
		_ = err
		return parsed
	}
	return false
}
