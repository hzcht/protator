package proxy

import (
	"encoding/base64"
	"net"
	"strconv"
	"strings"
)

// Addr returns host:port (bracket-form aware).
func (p *Proxy) Addr() string {
	return net.JoinHostPort(p.Host, strconv.Itoa(p.Port))
}

// URL returns e.g. "socks5://host:port" or "vless://uuid@host:port?flow=...&sni=...&pbk=...&sid=...&spider=...".
// Plain proxies with credentials render "scheme://user:pass@host:port" (raw,
// still percent-encoded — same lossless round trip as the trojan password).
//
// It builds through AppendURL so URL() and the queue writer can never drift:
// they used to be two hand-maintained renderers, and AppendURL's plain-credential
// branch was missing, so every queue save silently dropped the password.
func (p *Proxy) URL() string {
	var buf [64]byte
	return string(p.AppendURL(buf[:0]))
}

// URLLen returns the length of URL() without building it.
//
// The queue save measures millions of entries to pick the tail that fits the
// byte budget, and rendering every URL just to throw most of them away was a
// ~70 MB allocation spike on every save. Length arithmetic is the same number
// for a fraction of the work.
func (p *Proxy) URLLen() int {
	addr := len(p.Host) + 1 + digits(p.Port)
	if strings.IndexByte(p.Host, ':') >= 0 {
		addr += 2 // net.JoinHostPort brackets an IPv6 literal
	}
	s := p.Schema
	if s == "" {
		s = "http"
	}
	if s == "vless" && p.GetVLESSUUID() != "" {
		return len("vless://") + len(p.GetVLESSUUID()) + 1 + addr + len(buildVLESSQuery(p))
	}
	if s == "trojan" && p.GetTrojanPassword() != "" {
		return len("trojan://") + len(p.GetTrojanPassword()) + 1 + addr + len(buildTrojanQuery(p))
	}
	if s == "ss" && p.GetSSMethod() != "" {
		n := len(p.GetSSMethod()) + 1 + len(p.GetSSPassword())
		return len("ss://") + base64.RawURLEncoding.EncodedLen(n) + 1 + addr
	}
	if isHy2Schema(s) {
		return len(hy2URL(p))
	}
	if isTUICSchema(s) {
		return len(tuicURL(p))
	}
	if a := p.GetProxyAuth(); a != "" {
		return len(s) + 3 + len(a) + 1 + addr // "://" + "user:pass@"
	}
	return len(s) + 3 + addr // "://"
}

// digits returns the decimal length of n (n <= 0 counts as one digit).
func digits(n int) int {
	if n <= 0 {
		return 1
	}
	c := 0
	for n > 0 {
		c++
		n /= 10
	}
	return c
}

// AppendURL appends URL() to buf without the intermediate string. The queue
// save writes millions of these, and URL() itself builds through this function
// into a stack buffer, so the two renderers cannot drift apart.
func (p *Proxy) AppendURL(buf []byte) []byte {
	s := p.Schema
	if s == "" {
		s = "http"
	}
	if s == "vless" && p.GetVLESSUUID() != "" {
		// Must include the addr, same as URL(): without host:port the queue
		// save rendered "vless://uuid@?flow=…", ParseProxyLine failed at
		// splitHostPort("") on reload and silently dropped the entry — the
		// save/reload cycle deleted every VLESS proxy while URLLen (which
		// counts the addr) and AppendGood(p.URL()) stayed correct.
		buf = append(buf, "vless://"...)
		buf = append(buf, p.GetVLESSUUID()...)
		buf = append(buf, '@')
		buf = p.appendAddr(buf)
		return append(buf, buildVLESSQuery(p)...)
	}
	if s == "trojan" && p.GetTrojanPassword() != "" {
		// Same addr rule as VLESS above: the password alone is not an
		// address, and a reload must recover host:port plus credentials.
		buf = append(buf, "trojan://"...)
		buf = append(buf, p.GetTrojanPassword()...)
		buf = append(buf, '@')
		buf = p.appendAddr(buf)
		return append(buf, buildTrojanQuery(p)...)
	}
	if s == "ss" && p.GetSSMethod() != "" {
		buf = append(buf, "ss://"...)
		buf = append(buf, ssUserinfo(p.GetSSMethod(), p.GetSSPassword())...)
		buf = append(buf, '@')
		return p.appendAddr(buf)
	}
	if isHy2Schema(s) {
		return append(buf, hy2URL(p)...)
	}
	if isTUICSchema(s) {
		return append(buf, tuicURL(p)...)
	}
	buf = append(buf, s...)
	buf = append(buf, "://"...)
	if a := p.GetProxyAuth(); a != "" {
		// Plain credentialed proxies: the auth is part of Key(), so omitting
		// it here dropped the password on every queue save and collapsed two
		// credentials on one host:port into the same anonymous line on load.
		buf = append(buf, a...)
		buf = append(buf, '@')
	}
	return p.appendAddr(buf)
}

// appendAddr appends host:port, bracketing an IPv6 literal.
func (p *Proxy) appendAddr(buf []byte) []byte {
	if strings.IndexByte(p.Host, ':') >= 0 {
		buf = append(buf, '[')
		buf = append(buf, p.Host...)
		buf = append(buf, ']')
	} else {
		buf = append(buf, p.Host...)
	}
	buf = append(buf, ':')
	return strconv.AppendInt(buf, int64(p.Port), 10)
}

// Key returns a stable identity for deduplication.
// Uses a cached string to avoid fmt.Sprintf on the hot path.
//
// The cache is filled before the proxy is published to other goroutines (the
// checker sets it, then hands the object to the bucket), so reads never race a
// write; a caller that somehow gets an un-cached Proxy recomputes the same
// string rather than writing the shared field.
func (p *Proxy) Key() string {
	if k := p.keyCache; k != "" {
		return k
	}
	return p.URL()
}
