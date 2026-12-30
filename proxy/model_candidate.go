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
	case "vmess":
		return c.VMessUUID != ""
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

// ownStrings returns a copy whose body-derived strings do not alias the page
// text they were sliced from. Extract returns candidates with owned strings so
// a validated Proxy kept in the bucket (or a candidate waiting in the channel)
// cannot pin a whole up-to-8MB page body for the lifetime of the entry.
func (c Candidate) ownStrings() Candidate {
	c.Host = strings.Clone(c.Host)
	c.ProxyAuth = strings.Clone(c.ProxyAuth)
	c.VLESSUUID = strings.Clone(c.VLESSUUID)
	c.VLESSFlow = strings.Clone(c.VLESSFlow)
	c.VLESSSNI = strings.Clone(c.VLESSSNI)
	c.VLESSPbk = strings.Clone(c.VLESSPbk)
	c.VLESSSid = strings.Clone(c.VLESSSid)
	c.VLESSSpider = strings.Clone(c.VLESSSpider)
	c.VLESSFP = strings.Clone(c.VLESSFP)
	c.VMessUUID = strings.Clone(c.VMessUUID)
	c.VMessSecurity = strings.Clone(c.VMessSecurity)
	c.VMessSNI = strings.Clone(c.VMessSNI)
	c.VMessFP = strings.Clone(c.VMessFP)
	c.Transport = strings.Clone(c.Transport)
	c.TransportPath = strings.Clone(c.TransportPath)
	c.TransportHost = strings.Clone(c.TransportHost)
	c.TrojanPassword = strings.Clone(c.TrojanPassword)
	c.TrojanSNI = strings.Clone(c.TrojanSNI)
	c.SSMethod = strings.Clone(c.SSMethod)
	c.SSPassword = strings.Clone(c.SSPassword)
	c.Hy2Auth = strings.Clone(c.Hy2Auth)
	c.Hy2SNI = strings.Clone(c.Hy2SNI)
	c.TUIC.UUID = strings.Clone(c.TUIC.UUID)
	c.TUIC.Password = strings.Clone(c.TUIC.Password)
	c.TUIC.SNI = strings.Clone(c.TUIC.SNI)
	c.TUIC.ALPN = strings.Clone(c.TUIC.ALPN)
	c.TUIC.Congestion = strings.Clone(c.TUIC.Congestion)
	c.TUIC.UDPRelay = strings.Clone(c.TUIC.UDPRelay)
	return c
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
	case "vmess":
		if c.VMessUUID != "" {
			key := fmt.Sprintf("vmess:%s@%s?scy=%s&aid=%d&sni=%s&fp=%s&tls=%v&net=%s&path=%s&host=%s",
				c.VMessUUID, base, c.VMessSecurity, c.VMessAlterID, c.VMessSNI, c.VMessFP,
				!c.VMessNoTLS, c.Transport, c.TransportPath, c.TransportHost)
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
