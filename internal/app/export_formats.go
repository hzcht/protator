package app

import (
	"encoding/base64"
	"encoding/json"
	"net/url"
	"strconv"
	"strings"

	"github.com/hzcht/protator/proxy"
)

// Export format converters: Clash/Mihomo YAML, Xray-core outbound JSON, and a
// V2RayN-style base64 subscription. They are pure renderers over the same
// export snapshot the txt/json/singbox formats read; unsupported schemas for a
// dialect are skipped rather than guessed.

// decodeProxyAuth splits the raw percent-encoded proxy userinfo into decoded
// user and password. The raw form is preserved in ProxyMeta by ParseProxyLine;
// share formats need the decoded bytes.
func decodeProxyAuth(p *proxy.Proxy) (user, pass string, ok bool) {
	raw := p.GetProxyAuth()
	if raw == "" {
		return "", "", false
	}
	u, pw := raw, ""
	if i := strings.IndexByte(raw, ':'); i >= 0 {
		u, pw = raw[:i], raw[i+1:]
	}
	if d, err := url.QueryUnescape(u); err == nil {
		u = d
	}
	if d, err := url.QueryUnescape(pw); err == nil {
		pw = d
	}
	return u, pw, true
}

func decodedTrojanPassword(p *proxy.Proxy) string {
	pw := p.GetTrojanPassword()
	if d, err := url.QueryUnescape(pw); err == nil {
		return d
	}
	return pw
}

// clashYAMLScalar renders a string as a YAML double-quoted scalar using
// JSON-style escaping, which is a valid YAML 1.2 double-quoted string.
func clashYAMLScalar(s string) string { return strconv.Quote(s) }

// clashProxy renders one proxy as a Clash/Mihomo `proxies:` mapping. The second
// return is false when the schema is unsupported by Clash (socks4) or lacks
// mandatory fields.
func clashProxy(p *proxy.Proxy) (string, bool) {
	name := outboundTag(p)
	var b strings.Builder
	write := func(k string, v int) {
		b.WriteString("    " + k + ": " + strconv.Itoa(v) + "\n")
	}
	wstr := func(k, v string) {
		b.WriteString("    " + k + ": " + clashYAMLScalar(v) + "\n")
	}
	wbool := func(k string, v bool) {
		b.WriteString("    " + k + ": " + strconv.FormatBool(v) + "\n")
	}
	base := func(kind string) {
		b.WriteString("  - name: " + clashYAMLScalar(name) + "\n")
		wstr("type", kind)
		wstr("server", p.Host)
		write("port", p.Port)
	}
	wws := func() {
		tr, path, host := p.GetTransport()
		if tr != "ws" {
			return
		}
		wstr("network", "ws")
		b.WriteString("    ws-opts:\n")
		if path != "" {
			b.WriteString("      path: " + clashYAMLScalar(path) + "\n")
		}
		if host != "" {
			b.WriteString("      headers:\n        Host: " + clashYAMLScalar(host) + "\n")
		}
	}
	switch p.Schema {
	case "http":
		base("http")
		if u, pw, ok := decodeProxyAuth(p); ok {
			wstr("username", u)
			wstr("password", pw)
		}
	case "https":
		base("http")
		wbool("tls", true)
		wbool("skip-cert-verify", true)
		if u, pw, ok := decodeProxyAuth(p); ok {
			wstr("username", u)
			wstr("password", pw)
		}
	case "socks5":
		base("socks5")
		if u, pw, ok := decodeProxyAuth(p); ok {
			wstr("username", u)
			wstr("password", pw)
		}
	case "vless":
		if p.GetVLESSUUID() == "" {
			return "", false
		}
		base("vless")
		wstr("uuid", p.GetVLESSUUID())
		if flow := p.GetVLESSFlow(); flow != "" {
			wstr("flow", flow)
		}
		wws()
		if !p.GetVLESSNoTLS() {
			wbool("tls", true)
			if sni := p.GetVLESSSNI(); sni != "" {
				wstr("servername", sni)
			}
			if pbk := p.GetVLESSPbk(); pbk != "" {
				fp := p.GetVLESSFP()
				if fp == "" {
					fp = "chrome"
				}
				wstr("client-fingerprint", fp)
				b.WriteString("    reality-opts:\n")
				b.WriteString("      public-key: " + clashYAMLScalar(pbk) + "\n")
				if sid := p.GetVLESSSid(); sid != "" {
					b.WriteString("      short-id: " + clashYAMLScalar(sid) + "\n")
				}
			} else {
				wbool("skip-cert-verify", true)
				if fp := p.GetVLESSFP(); fp != "" {
					wstr("client-fingerprint", fp)
				}
			}
		}
	case "trojan":
		if p.GetTrojanNoTLS() || p.GetTrojanPassword() == "" {
			return "", false
		}
		base("trojan")
		wws()
		wstr("password", decodedTrojanPassword(p))
		if sni := p.GetTrojanSNI(); sni != "" {
			wstr("sni", sni)
		}
		wbool("skip-cert-verify", true)
	case "vmess":
		if p.GetVMessUUID() == "" {
			return "", false
		}
		base("vmess")
		wws()
		wstr("uuid", p.GetVMessUUID())
		write("alterId", p.GetVMessAlterID())
		sec := p.GetVMessSecurity()
		if sec == "" {
			sec = "auto"
		}
		wstr("cipher", sec)
		if !p.GetVMessNoTLS() {
			wbool("tls", true)
			if sni := p.GetVMessSNI(); sni != "" {
				wstr("servername", sni)
			}
			wbool("skip-cert-verify", true)
		}
		if fp := p.GetVMessFP(); fp != "" {
			wstr("client-fingerprint", fp)
		}
	case "ss":
		if p.GetSSMethod() == "" || p.GetSSPassword() == "" {
			return "", false
		}
		base("ss")
		wstr("cipher", p.GetSSMethod())
		wstr("password", p.GetSSPassword())
		wbool("udp", true)
	case "hy2":
		if p.GetHy2Insecure() {
			return "", false
		}
		base("hysteria2")
		if auth := p.GetHy2Auth(); auth != "" {
			wstr("password", auth)
		}
		if sni := p.GetHy2SNI(); sni != "" {
			wstr("sni", sni)
		}
	case "tuic":
		m := p.GetTUIC()
		if m.UUID == "" || m.Password == "" {
			return "", false
		}
		base("tuic")
		wstr("uuid", m.UUID)
		wstr("password", m.Password)
		if m.SNI != "" {
			wstr("sni", m.SNI)
		}
		if m.Congestion != "" {
			wstr("congestion-controller", m.Congestion)
		}
		if m.UDPRelay != "" {
			wstr("udp-relay-mode", m.UDPRelay)
		}
	default:
		return "", false
	}
	return b.String(), true
}

// renderClash returns a Clash/Mihomo `proxies:` YAML fragment.
func renderClash(rows []*proxy.Proxy) []byte {
	var b strings.Builder
	b.WriteString("proxies:\n")
	for _, p := range rows {
		if entry, ok := clashProxy(p); ok {
			b.WriteString(entry)
		}
	}
	return []byte(b.String())
}

// xrayOutbound renders one proxy as an Xray-core outbound object. Xray-core
// does not support Hysteria2 or TUIC, so those return false.
func xrayOutbound(p *proxy.Proxy) (map[string]any, bool) {
	ob := map[string]any{"tag": outboundTag(p)}
	switch p.Schema {
	case "http":
		server := map[string]any{"address": p.Host, "port": p.Port}
		settings := map[string]any{"servers": []map[string]any{server}}
		if u, pw, ok := decodeProxyAuth(p); ok {
			server["users"] = []map[string]any{{"user": u, "pass": pw}}
		}
		ob["protocol"] = "http"
		ob["settings"] = settings
	case "socks5":
		server := map[string]any{"address": p.Host, "port": p.Port}
		settings := map[string]any{"servers": []map[string]any{server}}
		if u, pw, ok := decodeProxyAuth(p); ok {
			server["users"] = []map[string]any{{"user": u, "pass": pw}}
		}
		ob["protocol"] = "socks"
		ob["settings"] = settings
	case "vless":
		if p.GetVLESSUUID() == "" {
			return nil, false
		}
		user := map[string]any{"id": p.GetVLESSUUID(), "encryption": "none"}
		if flow := p.GetVLESSFlow(); flow != "" {
			user["flow"] = flow
		}
		ob["protocol"] = "vless"
		ob["settings"] = map[string]any{
			"vnext": []map[string]any{{
				"address": p.Host, "port": p.Port, "users": []map[string]any{user},
			}},
		}
		stream := map[string]any{"network": "tcp"}
		if tr, path, host := p.GetTransport(); tr == "ws" {
			stream["network"] = "ws"
			ws := map[string]any{}
			if path != "" {
				ws["path"] = path
			}
			if host != "" {
				ws["headers"] = map[string]any{"Host": host}
			}
			stream["wsSettings"] = ws
		}
		switch {
		case p.GetVLESSNoTLS():
			stream["security"] = "none"
		case p.GetVLESSPbk() != "":
			stream["security"] = "reality"
			reality := map[string]any{
				"serverName": p.GetVLESSSNI(),
				"publicKey":  p.GetVLESSPbk(),
				"fingerprint": func() string {
					if fp := p.GetVLESSFP(); fp != "" {
						return fp
					}
					return "chrome"
				}(),
			}
			if sid := p.GetVLESSSid(); sid != "" {
				reality["shortId"] = sid
			}
			stream["realitySettings"] = reality
		default:
			stream["security"] = "tls"
			tls := map[string]any{"allowInsecure": true}
			if sni := p.GetVLESSSNI(); sni != "" {
				tls["serverName"] = sni
			}
			if fp := p.GetVLESSFP(); fp != "" {
				tls["fingerprint"] = fp
			}
			stream["tlsSettings"] = tls
		}
		ob["streamSettings"] = stream
	case "trojan":
		if p.GetTrojanNoTLS() || p.GetTrojanPassword() == "" {
			return nil, false
		}
		ob["protocol"] = "trojan"
		ob["settings"] = map[string]any{
			"servers": []map[string]any{{
				"address": p.Host, "port": p.Port, "password": decodedTrojanPassword(p),
			}},
		}
		tls := map[string]any{"allowInsecure": true}
		if sni := p.GetTrojanSNI(); sni != "" {
			tls["serverName"] = sni
		}
		stream := map[string]any{"security": "tls", "tlsSettings": tls, "network": "tcp"}
		if tr, path, host := p.GetTransport(); tr == "ws" {
			stream["network"] = "ws"
			ws := map[string]any{}
			if path != "" {
				ws["path"] = path
			}
			if host != "" {
				ws["headers"] = map[string]any{"Host": host}
			}
			stream["wsSettings"] = ws
		}
		ob["streamSettings"] = stream
	case "vmess":
		if p.GetVMessUUID() == "" {
			return nil, false
		}
		sec := p.GetVMessSecurity()
		if sec == "" {
			sec = "auto"
		}
		user := map[string]any{"id": p.GetVMessUUID(), "alterId": p.GetVMessAlterID(), "security": sec}
		ob["protocol"] = "vmess"
		ob["settings"] = map[string]any{
			"vnext": []map[string]any{{
				"address": p.Host, "port": p.Port, "users": []map[string]any{user},
			}},
		}
		stream := map[string]any{}
		if p.GetVMessNoTLS() {
			stream["security"] = "none"
		} else {
			stream["security"] = "tls"
			tls := map[string]any{"allowInsecure": true}
			if sni := p.GetVMessSNI(); sni != "" {
				tls["serverName"] = sni
			}
			stream["tlsSettings"] = tls
		}
		if tr, path, host := p.GetTransport(); tr == "ws" {
			stream["network"] = "ws"
			ws := map[string]any{}
			if path != "" {
				ws["path"] = path
			}
			if host != "" {
				ws["headers"] = map[string]any{"Host": host}
			}
			stream["wsSettings"] = ws
		} else {
			stream["network"] = "tcp"
		}
		ob["streamSettings"] = stream
	case "ss":
		if p.GetSSMethod() == "" || p.GetSSPassword() == "" {
			return nil, false
		}
		ob["protocol"] = "shadowsocks"
		ob["settings"] = map[string]any{
			"servers": []map[string]any{{
				"address": p.Host, "port": p.Port,
				"method": p.GetSSMethod(), "password": p.GetSSPassword(),
			}},
		}
	default:
		return nil, false
	}
	return ob, true
}

// renderXray returns {"outbounds":[...]} JSON.
func renderXray(rows []*proxy.Proxy) ([]byte, error) {
	out := make([]map[string]any, 0, len(rows))
	for _, p := range rows {
		if ob, ok := xrayOutbound(p); ok {
			out = append(out, ob)
		}
	}
	return json.Marshal(map[string]any{"outbounds": out})
}

// renderV2RayN returns a base64-encoded newline list of share links (the
// standard subscription payload V2RayN/Happ consume).
func renderV2RayN(rows []*proxy.Proxy) []byte {
	var b strings.Builder
	for _, p := range rows {
		b.WriteString(p.URL())
		b.WriteByte('\n')
	}
	return []byte(base64.StdEncoding.EncodeToString([]byte(b.String())))
}
