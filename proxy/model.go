package proxy

import (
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
	// private marks operator-owned/paid proxies. Sticky: once a key is marked
	// private it stays private even if the same URL appears in a public list,
	// and export/publish filter it out by this flag.
	private atomic.Bool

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

// SetPrivate marks a proxy as operator-owned/paid. Sticky; safe before or
// after publication (atomic).
func (p *Proxy) SetPrivate(on bool) { p.private.Store(on) }

// IsPrivate reports whether the proxy is private/paid (never exported).
func (p *Proxy) IsPrivate() bool { return p.private.Load() }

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
// A persisted stamp is one successful proof: counting it lets a restored
// entry reach the stable export's two-proof threshold after one fresh
// validation instead of waiting for two whole revalidation intervals.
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
	if lastCheck > 0 || lastOK > 0 {
		for {
			old := atomic.LoadInt64(&p.okTotal)
			if old >= 1 || atomic.CompareAndSwapInt64(&p.okTotal, old, 1) {
				break
			}
		}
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

// applyCheckProof folds a freshly validated duplicate onto the resident proxy.
// A successful validation is another proof of life: okTotal must grow so a
// restored proxy (one persisted proof) can reach the stable export's two-proof
// threshold after its first revalidation. The old path only copied lastCheck,
// which is why a restart left stable empty until the periodic revalidator ran
// (or an operator forced it). Slow-check and TLS-honesty evidence follow the
// fresh result; inconclusive honesty (rank 0) leaves prior evidence alone.
func (p *Proxy) applyCheckProof(fresh *Proxy) {
	if fresh == nil {
		return
	}
	lc := fresh.lastCheckNanos()
	if lc == 0 {
		return
	}
	p.stampCheck(lc)
	if fresh.OKTotal() > 0 {
		atomic.AddInt64(&p.okTotal, 1)
	}
	if l := fresh.Latency(); l > 0 {
		p.sampleLatency(l)
	}
	p.MarkCheckSlow(fresh.CheckIsSlow())
	if rank := fresh.TLSHonestyRank(); rank != 0 {
		p.MarkTLSHonesty(rank > 0)
	}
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

	// WebSocket transport for VLESS/Trojan/VMess: Transport is "ws" or "" (raw TCP).
	Transport     string
	TransportPath string
	TransportHost string
	// Private marks candidates from the operator-owned private file.
	Private bool

	// VMess-specific fields (when schema == "vmess").
	VMessUUID     string
	VMessSecurity string // auto/aes-128-gcm/chacha20-poly1305/none
	VMessAlterID  int
	VMessSNI      string
	VMessFP       string
	VMessNoTLS    bool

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

	// reprobe marks a candidate re-emitted from the persisted candidate pool
	// (PoolReprobeLoop). Transient: never persisted or rendered, only used by
	// Check to split fresh vs re-probe telemetry.
	reprobe bool
}
