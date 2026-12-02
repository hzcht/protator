package proxy

import (
	"encoding/base64"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// Proxy describes a single validated upstream proxy.
//
// The stats fields are updated lock-free from the serving path (every dial)
// and from the checker (every validation), so weighted selection stays cheap
// on the hot path.
type Proxy struct {
	Schema string `json:"schema"` // http, https, socks4, socks5, vless, trojan, ss, hy2, tuic
	Host   string `json:"host"`
	Port   int    `json:"port"`

	consecFails int64       // consecutive serving-path dial failures
	checkFails  int64       // consecutive failed revalidations (strikes, see demote_after_fails)
	okTotal     int64       // lifetime successful dials/checks
	failTotal   int64       // lifetime failed dials/checks
	latencyEMA  int64       // exponential moving average of dial latency, ns
	inFlight    int64       // currently open upstream connections through this proxy
	lastCheck   int64       // unix nanos of last successful validation
	lastOK      int64       // unix nanos of last successful serving dial
	slowCheck   atomic.Bool // last validation passed, but slower than the serving budget (proven_latency_max)

	// tlsHonesty is the exit-honesty evidence (see MarkTLSHonesty): +1 an
	// honest chain, 0 never probed, -1 the exit forges TLS. Ordered so a
	// larger value is the better serving target.
	tlsHonesty atomic.Int32

	// source is the sites.txt entry this proxy was discovered on ("" for
	// hand-added entries and for anything loaded from disk). Written once,
	// before the proxy is handed to the bucket; read-only afterwards.
	source string

	// keyCache is the pre-computed URL string for Key(). Set once, on the
	// constructing goroutine before the proxy is published (ParseProxyLine,
	// Checker.Check), so every later Key() is a field read. Key() deliberately
	// does not fill it in lazily: that write would race the readers `Proxy`
	// must serve lock-free on every dial.
	keyCache string

	// Cold fields (admin/debug only) — allocated separately to keep Proxy small.
	meta *ProxyMeta
}

// SetSource records the proxy-list URL a proxy was discovered on. It must be
// called before the proxy is added to a bucket; after that the attribution is
// frozen so the bucket's per-source counters stay consistent.
func (p *Proxy) SetSource(s string) { p.source = s }

// Source returns the source URL the proxy was discovered on ("" if unknown).
func (p *Proxy) Source() string { return p.source }

// MarkInFlight increments the count of live tunnels through this proxy.
// Decremented when the wrapped connection closes. Used by the load-aware
// picker to spread concurrent requests over healthy proxies.
func (p *Proxy) MarkInFlight() { atomic.AddInt64(&p.inFlight, 1) }

// MarkInFlightDone decrements the live-tunnel count; call it exactly once per
// MarkInFlight, when the wrapped connection closes.
func (p *Proxy) MarkInFlightDone() { atomic.AddInt64(&p.inFlight, -1) }

// InFlight returns the number of currently open connections through this proxy.
func (p *Proxy) InFlight() int64 { return atomic.LoadInt64(&p.inFlight) }

// MarkDialOK records a successful upstream dial: a latency sample only. Health
// is settled later by MarkServeOK / MarkServeFail once the outcome is known —
// a dial that merely connected must never clear a failure streak, or every
// response-level charge (blackhole, device answer) would be wiped by the next
// request's dial to the same proxy.
func (p *Proxy) MarkDialOK(latency time.Duration) {
	p.sampleLatency(latency)
}

// MarkServeOK records a successful serving-path outcome (a real response was
// delivered): resets the failure streak, stamps lastOK, and folds the dial
// latency in.
func (p *Proxy) MarkServeOK(latency time.Duration) {
	atomic.StoreInt64(&p.consecFails, 0)
	atomic.AddInt64(&p.okTotal, 1)
	atomic.StoreInt64(&p.lastOK, time.Now().UnixNano())
	p.sampleLatency(latency)
}

// RestoreProof re-applies a persisted proof of life and its measurements
// after a restart (see provenidx.go). It is called on the loading goroutine
// before the proxy is published in the bucket, so the "write before publish"
// rule that keeps Key() lock-free still holds; the stores are atomic anyway.
func (p *Proxy) RestoreProof(lastCheck, lastOK, latencyEMA int64) {
	if lastCheck > 0 {
		atomic.StoreInt64(&p.lastCheck, lastCheck)
	}
	if lastOK > 0 {
		atomic.StoreInt64(&p.lastOK, lastOK)
	}
	if latencyEMA > 0 {
		atomic.StoreInt64(&p.latencyEMA, latencyEMA)
	}
}

// MarkServeFail records a failed serving-path dial and returns the new
// consecutive-failure count.
func (p *Proxy) MarkServeFail() int64 {
	atomic.AddInt64(&p.failTotal, 1)
	return atomic.AddInt64(&p.consecFails, 1)
}

// MarkAlive records a successful checker validation (proof of life): resets
// the failure streak, stamps lastCheck and folds the check latency in.
func (p *Proxy) MarkAlive(latency time.Duration) {
	atomic.StoreInt64(&p.consecFails, 0)
	atomic.AddInt64(&p.okTotal, 1)
	atomic.StoreInt64(&p.lastCheck, time.Now().UnixNano())
	p.sampleLatency(latency)
}

// MarkCheckSlow records whether the latest validation answered, but slower
// than the serving path tolerates (checker.proven_latency_max). Atomic, like
// every health field: the picker reads it on the serving path while the
// checker writes it. A later fast check clears the flag — it describes the
// most recent check, not the proxy's whole history.
func (p *Proxy) MarkCheckSlow(slow bool) { p.slowCheck.Store(slow) }

// CheckIsSlow reports whether the latest validation was slower than the
// serving budget. The picker downgrades such entries to stale so the warm
// tier stays servable by construction.
func (p *Proxy) CheckIsSlow() bool { return p.slowCheck.Load() }

// Exit-honesty evidence. The values are ranks, not booleans, because "never
// probed" is a real state and sits between the two: an exit we have not tested
// is a coin flip, one we caught forging is a known-bad HTTPS exit.
const (
	tlsForged  = int32(-1) // the chain did not verify: the exit terminates TLS itself
	tlsUnknown = int32(0)  // never probed, or the probe was inconclusive
	tlsHonest  = int32(1)  // the chain verified against real roots
)

// MarkTLSHonesty records what the exit-honesty probe saw. Evidence, never a
// verdict: a forging exit still carries plain HTTP perfectly well, so it keeps
// serving — it only loses to a probed-honest one when the picker compares two
// entries of the same proof tier. Atomic for the same reason as every other
// health field: written by a checker worker, read on the serving path.
func (p *Proxy) MarkTLSHonesty(honest bool) {
	if honest {
		p.tlsHonesty.Store(tlsHonest)
		return
	}
	p.tlsHonesty.Store(tlsForged)
}

// TLSHonestyRank returns the honesty evidence as one comparable integer.
func (p *Proxy) TLSHonestyRank() int32 { return p.tlsHonesty.Load() }

// sampleLatency folds a sample into the EMA (alpha = 1/8, CAS loop).
func (p *Proxy) sampleLatency(d time.Duration) {
	if d <= 0 {
		return
	}
	s := int64(d)
	for {
		old := atomic.LoadInt64(&p.latencyEMA)
		var next int64
		if old == 0 {
			next = s
		} else {
			next = old + (s-old)/8
		}
		if atomic.CompareAndSwapInt64(&p.latencyEMA, old, next) {
			return
		}
	}
}

// ConsecFails returns the current consecutive-failure streak.
func (p *Proxy) ConsecFails() int64 { return atomic.LoadInt64(&p.consecFails) }

// OKTotal returns the lifetime count of successful dials/checks. The admin page
// shows it next to FailTotal so an operator can tell a proxy that has never
// been exercised from one that keeps failing.
func (p *Proxy) OKTotal() int64 { return atomic.LoadInt64(&p.okTotal) }

// FailTotal returns the lifetime count of failed dials/checks (see OKTotal).
func (p *Proxy) FailTotal() int64 { return atomic.LoadInt64(&p.failTotal) }

// Latency returns the EMA dial latency (0 = not measured yet).
func (p *Proxy) Latency() time.Duration { return time.Duration(atomic.LoadInt64(&p.latencyEMA)) }

// latencyEMAValue is the raw EMA for in-package penalty comparison.
func (p *Proxy) latencyEMAValue() int64 { return atomic.LoadInt64(&p.latencyEMA) }

// LastCheck returns the time of the last successful validation (zero if never).
func (p *Proxy) LastCheck() time.Time {
	if ns := atomic.LoadInt64(&p.lastCheck); ns != 0 {
		return time.Unix(0, ns)
	}
	return time.Time{}
}

// LastServed returns the time of the last successful serving-path dial (zero
// if never). Real traffic is fresher proof of liveness than a validation
// stamp, so the revalidation loop skips recently-served proxies.
func (p *Proxy) LastServed() time.Time {
	if ns := atomic.LoadInt64(&p.lastOK); ns != 0 {
		return time.Unix(0, ns)
	}
	return time.Time{}
}

// lastOKNanos is the raw serving-success stamp for picker tiers: real traffic
// (MarkServeOK on a genuine response) is the strongest proof of liveness.
func (p *Proxy) lastOKNanos() int64 { return atomic.LoadInt64(&p.lastOK) }

// lastCheckNanos is the raw validation-success stamp.
func (p *Proxy) lastCheckNanos() int64 { return atomic.LoadInt64(&p.lastCheck) }

// stampCheck copies a validation-proof timestamp onto an existing resident
// entry (dedup hit in Bucket.addLocked): resets the failure streak and stamps
// lastCheck without touching latency/OK counters, which belong to the resident's
// own serving history rather than the throwaway re-validated object.
func (p *Proxy) stampCheck(ns int64) {
	atomic.StoreInt64(&p.consecFails, 0)
	atomic.StoreInt64(&p.checkFails, 0)
	atomic.StoreInt64(&p.lastCheck, ns)
}

// MarkCheckFail records one failed revalidation and returns the streak. The
// revalidation loop demotes the entry only after demote_after_fails strikes:
// a single failed pass is usually our side of the wire (a throttled test
// server, a blip on the path to the proxy), and dropping on it churned the
// queue. Serving-path failures keep their own streak (consecFails) and their
// own, much shorter fuse (serve_max_fails) — a real request failing is much
// stronger evidence than a check that never reached the target.
func (p *Proxy) MarkCheckFail() int64 { return atomic.AddInt64(&p.checkFails, 1) }

// MarkCheckOK clears the revalidation strike streak after a passing check.
func (p *Proxy) MarkCheckOK() { atomic.StoreInt64(&p.checkFails, 0) }

// CheckFails returns the current strike count (0 for a freshly validated entry).
func (p *Proxy) CheckFails() int64 { return atomic.LoadInt64(&p.checkFails) }

// Candidate is an unvalidated host:port discovered from a proxy-list page.
// Schema may be empty, meaning the protocol is unknown and must be probed.
type Candidate struct {
	Host   string
	Port   int
	Schema string // http/https/socks4/socks5/vless/trojan or ""
	Prefer string // probe-protocol hint (from the source URL); non-binding
	Source string // site the candidate was found on: persisted by the pool
	// and, on validation, stamped onto the proxy for per-source accounting

	// VLESS-specific fields (when schema == "vless")
	VLESSUUID   string
	VLESSFlow   string
	VLESSSNI    string
	VLESSPbk    string
	VLESSSid    string
	VLESSSpider string
	VLESSFP     string
	VLESSNoTLS  bool // security=none: plaintext, no TLS

	// Trojan-specific fields (when schema == "trojan"): password in URL
	// form, SNI override (empty = host), plaintext flag (security=none).
	TrojanPassword string
	TrojanSNI      string
	TrojanNoTLS    bool

	// Shadowsocks-specific fields (when schema == "ss"): the method and the
	// password (legacy) or base64 PSK (2022), both in decoded URL form.
	SSMethod   string
	SSPassword string

	// Hysteria2-specific fields (when schema == "hy2"): auth, TLS server
	// name, and insecure certificate verification.
	Hy2Auth     string
	Hy2SNI      string
	Hy2Insecure bool

	// TUIC v5 share-link and transport metadata.
	TUIC TUICMeta

	// Plain-proxy credentials (http/https/socks5), raw as they appeared in
	// the URL ("user:pass", still percent-encoded). Empty = none.
	ProxyAuth string
}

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

// Addr returns host:port (bracket-form aware).
func (p *Proxy) Addr() string {
	return net.JoinHostPort(p.Host, strconv.Itoa(p.Port))
}

// URL returns e.g. "socks5://host:port" or "vless://uuid@host:port?flow=...&sni=...&pbk=...&sid=...&spider=...".
// Plain proxies with credentials render "scheme://user:pass@host:port" (raw,
// still percent-encoded — same lossless round trip as the trojan password).
func (p *Proxy) URL() string {
	s := p.Schema
	if s == "" {
		s = "http"
	}
	if s == "vless" && p.GetVLESSUUID() != "" {
		return fmt.Sprintf("vless://%s@%s", p.GetVLESSUUID(), p.Addr()) + buildVLESSQuery(p)
	}
	if s == "trojan" && p.GetTrojanPassword() != "" {
		return fmt.Sprintf("trojan://%s@%s", p.GetTrojanPassword(), p.Addr()) + buildTrojanQuery(p)
	}
	if s == "ss" && p.GetSSMethod() != "" {
		return "ss://" + ssUserinfo(p.GetSSMethod(), p.GetSSPassword()) + "@" + p.Addr()
	}
	if isHy2Schema(s) {
		return hy2URL(p)
	}
	if isTUICSchema(s) {
		return tuicURL(p)
	}
	if a := p.GetProxyAuth(); a != "" {
		return fmt.Sprintf("%s://%s@%s", s, a, p.Addr())
	}
	return fmt.Sprintf("%s://%s", s, p.Addr())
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
// save writes millions of these; URL() allocates through fmt.Sprintf for every
// entry (5 allocations each), which is the difference between a cheap save and
// a 5 MB garbage spike per cycle.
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
	vlessNoTLS := false
	if schema == "vless" {
		// Format: vless://uuid@host:port?flow=...&sni=...&pbk=...&sid=...&spider=...
		if at := strings.LastIndex(rest, "@"); at >= 0 {
			vlessUUID = rest[:at]
			rest = rest[at+1:]
		}
		// Parse query parameters
		if q := strings.Index(rest, "?"); q >= 0 {
			query := rest[q+1:]
			rest = rest[:q]
			for _, kv := range strings.Split(query, "&") {
				if eq := strings.Index(kv, "="); eq >= 0 {
					k, v := kv[:eq], kv[eq+1:]
					if decoded, err := url.QueryUnescape(v); err == nil {
						v = decoded
					}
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
						if v != "" && v != "tcp" && v != "raw" {
							return nil, fmt.Errorf("unsupported VLESS transport %q", v)
						}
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
			}
		}
		if err := validateVLESSParams(vlessUUID, vlessFlow, vlessPbk, vlessSid, vlessFP, vlessSecurity, vlessNoTLS); err != nil {
			return nil, err
		}
	}

	// Handle trojan URL parameters (password in userinfo, sni, security).
	// Format: trojan://password@host:port?sni=...&security=none
	// The password stays in URL form (still percent-encoded): the handshake
	// decodes it once, and raw storage keeps URL()/ParseProxyLine a lossless
	// round trip for passwords containing #/@/? (LastIndex(@) still splits
	// userinfo correctly; # and ? would not survive a decode/re-encode).
	trojanPassword, trojanSNI, trojanNoTLS := "", "", false
	if schema == "trojan" {
		if at := strings.LastIndex(rest, "@"); at >= 0 {
			trojanPassword = rest[:at]
			rest = rest[at+1:]
		}
		if q := strings.Index(rest, "?"); q >= 0 {
			query := rest[q+1:]
			rest = rest[:q]
			for _, kv := range strings.Split(query, "&") {
				if eq := strings.Index(kv, "="); eq >= 0 {
					k, v := kv[:eq], kv[eq+1:]
					if decoded, err := url.QueryUnescape(v); err == nil {
						v = decoded
					}
					switch k {
					case "sni":
						trojanSNI = v
					case "security":
						trojanNoTLS = v == "none"
					}
				}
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
	}
	if schema == "trojan" {
		p.SetTrojan(trojanPassword, trojanSNI, trojanNoTLS)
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
func candidateFromProxy(p *Proxy, source string) Candidate {
	return Candidate{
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
