package proxy

import (
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
)

// ErrDestinationDenied is returned by ForwardDialer.DialContext when the
// requested tunnel target is blocked by server.deny_destinations. Callers map
// it to their protocol's policy-denied response (SOCKS5 0x02, CONNECT 403).
var ErrDestinationDenied = errors.New("destination denied by policy")

// ProxyAuthMap parses server.proxy_auth entries ("user:pass") into the map
// checked by all three forward fronts. Empty input means no auth required.
func ProxyAuthMap(entries []string) (map[string]string, error) {
	if len(entries) == 0 {
		return nil, nil
	}
	users := make(map[string]string, len(entries))
	for _, entry := range entries {
		user, pass, ok := strings.Cut(entry, ":")
		if !ok || user == "" || pass == "" {
			return nil, errors.New("entry must be user:pass with non-empty user and password")
		}
		if _, dup := users[user]; dup {
			return nil, errors.New("duplicate user entry")
		}
		users[user] = pass
	}
	return users, nil
}

// ProxyAuthAllowed compares credentials in constant time against every entry
// (so both an unknown user and a wrong password take the same path) and
// refuses when no users are configured: an empty map must never mean "allow".
func ProxyAuthAllowed(users map[string]string, user, pass string) bool {
	if len(users) == 0 {
		return false
	}
	ub, pb := []byte(user), []byte(pass)
	ok := false
	for u, p := range users {
		uMatch := subtle.ConstantTimeCompare([]byte(u), ub) == 1
		pMatch := subtle.ConstantTimeCompare([]byte(p), pb) == 1
		ok = ok || (uMatch && pMatch)
	}
	return ok
}

// ParseProxyBasicAuth decodes an HTTP Proxy-Authorization header value
// ("Basic base64(user:pass)"). The scheme is matched ASCII-case-insensitively.
func ParseProxyBasicAuth(header string) (user, pass string, ok bool) {
	const prefix = "basic "
	if len(header) < len(prefix) || !strings.EqualFold(header[:len(prefix)], prefix) {
		return "", "", false
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(header[len(prefix):]))
	if err != nil {
		return "", "", false
	}
	user, pass, ok = strings.Cut(string(raw), ":")
	if !ok {
		return "", "", false
	}
	return user, pass, true
}

// ParseDestinationDenylist parses server.deny_destinations entries: either a
// CIDR ("10.0.0.0/8") or a single IP ("127.0.0.1"). IPv4-mapped addresses are
// queried after unmapping, so a mapped loopback target cannot bypass a v4 rule.
func ParseDestinationDenylist(entries []string) ([]netip.Prefix, error) {
	out := make([]netip.Prefix, 0, len(entries))
	for _, raw := range entries {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		if strings.Contains(s, "/") {
			p, err := netip.ParsePrefix(s)
			if err != nil {
				return nil, fmt.Errorf("bad CIDR %q: %w", s, err)
			}
			out = append(out, p.Masked())
			continue
		}
		addr, err := netip.ParseAddr(s)
		if err != nil {
			return nil, fmt.Errorf("bad IP %q: %w", s, err)
		}
		addr = addr.Unmap()
		bits := 32
		if addr.Is6() {
			bits = 128
		}
		out = append(out, netip.PrefixFrom(addr, bits))
	}
	return out, nil
}

// DestinationDenied reports whether a tunnel target host is blocked. Only
// literal IPs are checked against the CIDRs (hostnames are resolved by the exit
// proxy, not here); "localhost" names are refused whenever a denylist is set.
func DestinationDenied(deny []netip.Prefix, host string) bool {
	if len(deny) == 0 {
		return false
	}
	host = strings.TrimSpace(host)
	host = strings.TrimPrefix(strings.TrimSuffix(host, "]"), "[")
	lower := strings.ToLower(host)
	if lower == "localhost" || strings.HasSuffix(lower, ".localhost") {
		return true
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	addr = addr.Unmap().WithZone("")
	for _, p := range deny {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// ListenAddrLoopback reports whether a listen address binds only loopback.
func ListenAddrLoopback(addr string) bool {
	host := addr
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
