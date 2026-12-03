package proxy

import (
	"fmt"
	"net/url"
	"strings"
)

// HasCredentials reports whether the candidate carries credential material
// (plain userinfo, trojan password, vless UUID). Telemetry only: it never
// renders, decodes or logs the value.
func (c Candidate) HasCredentials() bool {
	switch c.Schema {
	case "vless":
		return c.VLESSUUID != ""
	case "trojan":
		return c.TrojanPassword != ""
	case "ss":
		return c.SSMethod != "" && c.SSPassword != ""
	case "hy2", "hysteria2":
		return c.Hy2Auth != ""
	case "tuic":
		return c.TUIC.UUID != ""
	default:
		return c.ProxyAuth != ""
	}
}

func (c Candidate) key() string {
	base := fmt.Sprintf("%s:%d", c.Host, c.Port)
	// Credentialed protocols: the same host:port with a different password
	// is a different proxy (trojan lists reuse hosts across passwords), so
	// the credential joins the identity — otherwise extraction dedup keeps
	// only the first password per host:port and the rest are never tried.
	switch c.Schema {
	case "vless":
		if c.VLESSUUID != "" {
			key := "vless:" + c.VLESSUUID + "@" + base
			var params []string
			add := func(name, value string) {
				if value != "" {
					params = append(params, name+"="+url.QueryEscape(value))
				}
			}
			add("flow", c.VLESSFlow)
			add("sni", c.VLESSSNI)
			add("pbk", c.VLESSPbk)
			add("sid", c.VLESSSid)
			add("spider", c.VLESSSpider)
			add("fp", c.VLESSFP)
			if c.VLESSNoTLS {
				params = append(params, "security=none")
			}
			if len(params) > 0 {
				key += "?" + strings.Join(params, "&")
			}
			return key
		}
	case "trojan":
		if c.TrojanPassword != "" {
			return "trojan:" + c.TrojanPassword + "@" + base
		}
	case "ss":
		if c.SSMethod != "" && c.SSPassword != "" {
			return "ss:" + c.SSMethod + ":" + c.SSPassword + "@" + base
		}
	case "hy2", "hysteria2":
		auth := ""
		if c.Hy2Auth != "" {
			auth = c.Hy2Auth + "@"
		}
		return "hy2:" + auth + base + hy2IdentityQuery(c.Hy2SNI, c.Hy2Insecure)
	case "tuic":
		return tuicIdentity(c.TUIC, base)
	default:
		if c.ProxyAuth != "" {
			return c.Schema + ":" + c.ProxyAuth + "@" + base
		}
	}
	return base
}
