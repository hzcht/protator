package proxy

import (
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

// LogURL is the log-safe renderer: scheme, an auth marker and host:port.
// URL() carries the lossless userinfo (plain password, VLESS UUID, trojan
// password, SS method/PSK, TUIC uuid:password) and the share-link query
// (pbk/sid/sni/flow); those belong in the queue file and the exports, never in
// a rotated log. Two entries that differ only by credentials render the same
// line, which is why the marker exists at all.
func (p *Proxy) LogURL() string {
	s := p.Schema
	if s == "" {
		s = "http"
	}
	var buf [96]byte
	b := append(buf[:0], s...)
	b = append(b, "://"...)
	if p.hasLogAuth() {
		b = append(b, "***@"...)
	}
	b = p.appendAddr(b)
	return string(b)
}

// hasLogAuth reports whether URL() would put a userinfo component in front of
// the address. TUIC always renders uuid:password; every other schema only when
// its credential field is set.
func (p *Proxy) hasLogAuth() bool {
	return p.GetProxyAuth() != "" ||
		p.GetVLESSUUID() != "" ||
		p.GetVMessUUID() != "" ||
		p.GetTrojanPassword() != "" ||
		p.GetSSMethod() != "" ||
		p.GetHy2Auth() != "" ||
		p.IsTUIC()
}

// URLLen returns the length of URL() without a heap allocation. It renders
// through the same AppendURL as URL() into a stack buffer: the queue save
// measures millions of entries to pick the tail that fits the byte budget, and
// a separate arithmetic implementation was the last renderer that could drift
// from URL()/AppendURL (an off-by-one silently drops entries from the saved
// queue). 512 bytes covers every normal schema/query; a longer URL pays the
// append growth, which is still cheaper than a second source of truth. The
// benchmark on 10k plain proxies is ~72 ns/op, 0 allocs against ~43 ns for the
// old arithmetic, i.e. ~1.5 ms on a 50k-entry save dominated by fsync.
func (p *Proxy) URLLen() int {
	var buf [512]byte
	return len(p.AppendURL(buf[:0]))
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
	if s == "vmess" && p.GetVMessUUID() != "" {
		return appendVMessURL(buf, p)
	}
	if s == "ss" && p.GetSSMethod() != "" {
		buf = append(buf, "ss://"...)
		buf = append(buf, ssUserinfo(p.GetSSMethod(), p.GetSSPassword())...)
		buf = append(buf, '@')
		return p.appendAddr(buf)
	}
	if isHy2Schema(s) {
		return appendHy2URL(buf, p)
	}
	if isTUICSchema(s) {
		return appendTUICURL(buf, p)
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
// Uses the cached URL string filled before publication, so hot-path callers
// do not rebuild the identity.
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
