package proxy

import (
	"encoding/hex"
	"net"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	tuicSchema = "tuic"
	tuicALPN   = "h3"
)

// TUICMeta contains TUIC v5 share-link and transport metadata. It is copied
// atomically in Candidate/Proxy; secrets are never rendered in errors.
type TUICMeta struct {
	UUID       string
	Password   string
	SNI        string
	ALPN       string
	Congestion string
	Insecure   bool
	UDPRelay   string
	ZeroRTT    bool
	Heartbeat  time.Duration
}

func isTUICSchema(schema string) bool {
	return strings.EqualFold(strings.TrimSpace(schema), tuicSchema)
}

func parseTUICURL(token string) (Candidate, bool) {
	token = strings.TrimSpace(token)
	if token == "" {
		return Candidate{}, false
	}
	if i := strings.IndexByte(token, '#'); i >= 0 {
		token = token[:i]
	}
	if len(token) > 1000 {
		return Candidate{}, false
	}
	u, err := url.Parse(token)
	if err != nil || !isTUICSchema(u.Scheme) || u.Host == "" {
		return Candidate{}, false
	}
	if u.User == nil {
		return Candidate{}, false
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return Candidate{}, false
	}
	if version := strings.TrimSpace(q.Get("version")); version != "" && version != "5" {
		return Candidate{}, false
	}
	uuidText := strings.TrimSpace(u.User.Username())
	if password, ok := q["password"]; ok {
		if _, hasUserPassword := u.User.Password(); !hasUserPassword {
			if len(password) == 1 {
				u.User = url.UserPassword(uuidText, password[0])
			}
		}
	}
	password, hasPassword := u.User.Password()
	if !hasPassword {
		if passwordQuery := q.Get("password"); passwordQuery != "" || hasQueryKey(q, "password") {
			password, hasPassword = passwordQuery, true
		}
	}
	if !hasPassword {
		return Candidate{}, false
	}
	uuid, ok := parseTUICUUID(uuidText)
	if !ok {
		return Candidate{}, false
	}
	host, portText, err := net.SplitHostPort(u.Host)
	if err != nil || host == "" {
		return Candidate{}, false
	}
	port, err := strconv.ParseUint(portText, 10, 16)
	if err != nil || port == 0 {
		return Candidate{}, false
	}
	host = strings.TrimPrefix(strings.TrimSuffix(host, "]"), "[")
	if !validShareHost(host) {
		return Candidate{}, false
	}

	sni := firstNonEmpty(q.Get("sni"), q.Get("server_name"), q.Get("servername"), q.Get("peer"))
	if sni == "" {
		sni = host
	}
	alpn := firstNonEmpty(q.Get("alpn"), q.Get("next_protos"), tuicALPN)
	alpn, ok = normalizeTUICALPN(alpn)
	if !ok {
		return Candidate{}, false
	}
	congestion := strings.ToLower(strings.TrimSpace(firstNonEmpty(q.Get("congestion_control"), q.Get("congestion"), "cubic")))
	if !validTUICCongestion(congestion) {
		return Candidate{}, false
	}
	udpRelay := strings.ToLower(strings.TrimSpace(firstNonEmpty(q.Get("udp_relay_mode"), "native")))
	if !validTUICUDPRelay(udpRelay) {
		return Candidate{}, false
	}
	insecure, ok := parseTUICBoolAny(q, false, "insecure", "allowInsecure", "allow_insecure", "skip-cert-verify", "skip_cert_verify")
	if !ok {
		return Candidate{}, false
	}
	zeroRTT, ok := parseTUICBoolAny(q, false, "zero_rtt", "zero_rtt_handshake", "zero-rtt", "zero-rtt-handshake", "0rtt")
	if !ok {
		return Candidate{}, false
	}
	heartbeat := 10 * time.Second
	if values, exists := q["heartbeat"]; exists {
		if len(values) != 1 {
			return Candidate{}, false
		}
		heartbeat, ok = parseTUICDuration(values[0])
		if !ok {
			return Candidate{}, false
		}
	}

	return Candidate{
		Schema: tuicSchema,
		Host:   host,
		Port:   int(port),
		TUIC: TUICMeta{
			UUID:       uuid,
			Password:   password,
			SNI:        strings.TrimSpace(sni),
			ALPN:       alpn,
			Congestion: congestion,
			Insecure:   insecure,
			UDPRelay:   udpRelay,
			ZeroRTT:    zeroRTT,
			Heartbeat:  heartbeat,
		},
	}, true
}

func hasQueryKey(q url.Values, key string) bool {
	_, ok := q[key]
	return ok
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return value
		}
	}
	return ""
}

func parseTUICUUID(value string) (string, bool) {
	value = strings.TrimSpace(value)
	value = strings.TrimPrefix(strings.TrimSuffix(value, "}"), "{")
	if len(value) == 36 {
		for i := 0; i < len(value); i++ {
			c := value[i]
			if i == 8 || i == 13 || i == 18 || i == 23 {
				if c != '-' {
					return "", false
				}
				continue
			}
			if !isTUICHex(c) {
				return "", false
			}
		}
	}
	compact := strings.ReplaceAll(value, "-", "")
	if len(compact) != 32 {
		return "", false
	}
	raw, err := hex.DecodeString(compact)
	if err != nil || len(raw) != 16 {
		return "", false
	}
	lower := strings.ToLower(compact)
	return lower[:8] + "-" + lower[8:12] + "-" + lower[12:16] + "-" + lower[16:20] + "-" + lower[20:], true
}

func isTUICHex(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

func normalizeTUICALPN(value string) (string, bool) {
	if strings.ContainsAny(value, "\x00\r\n") {
		return "", false
	}
	value = strings.TrimSpace(value)
	if value == "" {
		value = tuicALPN
	}
	parts := strings.FieldsFunc(value, func(r rune) bool { return r == ',' || r == ';' || r == ' ' })
	if len(parts) == 0 {
		return "", false
	}
	out := make([]string, 0, len(parts))
	seen := make(map[string]bool, len(parts))
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" || strings.ContainsAny(part, "\x00\r\n") {
			return "", false
		}
		if !seen[part] {
			out = append(out, part)
			seen[part] = true
		}
	}
	sort.Strings(out)
	return strings.Join(out, ","), true
}

func validTUICCongestion(value string) bool {
	switch value {
	case "cubic", "new_reno", "bbr":
		return true
	default:
		return false
	}
}

func validTUICUDPRelay(value string) bool {
	switch value {
	case "native", "quic", "disable":
		return true
	default:
		return false
	}
}

func parseTUICBoolAny(q url.Values, fallback bool, keys ...string) (bool, bool) {
	value := ""
	found := false
	for _, key := range keys {
		if values, ok := q[key]; ok {
			if len(values) != 1 {
				return false, false
			}
			value, found = values[0], true
			break
		}
	}
	if !found {
		return fallback, true
	}
	return parseTUICBool(value)
}

func parseTUICBool(value string) (bool, bool) {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "1", "true", "yes", "on":
		return true, true
	case "0", "false", "no", "off", "":
		return false, true
	default:
		return false, false
	}
}

func parseTUICDuration(value string) (time.Duration, bool) {
	value = strings.TrimSpace(value)
	if value == "" {
		return 0, false
	}
	if number, err := strconv.ParseInt(value, 10, 64); err == nil {
		if number <= 0 {
			return 0, false
		}
		return time.Duration(number) * time.Millisecond, true
	}
	d, err := time.ParseDuration(value)
	if err != nil || d <= 0 {
		return 0, false
	}
	return d, true
}

func appendTUICURL(buf []byte, p *Proxy) []byte {
	m := tuicNormalizeMeta(p.GetTUIC())
	host := strings.Trim(strings.TrimSpace(p.Host), "[]")
	buf = append(buf, tuicSchema...)
	buf = append(buf, "://"...)
	buf = append(buf, url.UserPassword(m.UUID, m.Password).String()...)
	buf = append(buf, '@')
	buf = append(buf, net.JoinHostPort(host, strconv.Itoa(p.Port))...)
	// Keys in url.Values.Encode order (sorted) so output matches the old URL form.
	add := func(k, v string, first bool) bool {
		if first {
			buf = append(buf, '?')
		} else {
			buf = append(buf, '&')
		}
		buf = append(buf, k...)
		buf = append(buf, '=')
		buf = append(buf, url.QueryEscape(v)...)
		return false
	}
	first := true
	first = add("alpn", m.ALPN, first)
	first = add("congestion_control", m.Congestion, first)
	first = add("heartbeat", m.Heartbeat.String(), first)
	if m.Insecure {
		first = add("insecure", "1", first)
	}
	if m.SNI != "" && !strings.EqualFold(m.SNI, host) {
		first = add("sni", m.SNI, first)
	}
	first = add("udp_relay_mode", m.UDPRelay, first)
	first = add("version", "5", first)
	if m.ZeroRTT {
		add("zero_rtt", "1", first)
	}
	return buf
}

func tuicIdentity(m TUICMeta, base string) string {
	m = tuicNormalizeMeta(m)
	q := url.Values{}
	q.Set("alpn", m.ALPN)
	q.Set("congestion", m.Congestion)
	q.Set("sni", m.SNI)
	q.Set("udp", m.UDPRelay)
	q.Set("heartbeat", m.Heartbeat.String())
	if m.Insecure {
		q.Set("insecure", "1")
	}
	if m.ZeroRTT {
		q.Set("zero_rtt", "1")
	}
	return "tuic:" + m.UUID + ":" + m.Password + "@" + base + "?" + q.Encode()
}
