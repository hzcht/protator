package proxy

import (
	"context"
	"crypto/tls"
	"errors"
	"log"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"
)

// ForwardDialer opens outbound connections through a random live proxy from
// the bucket. Destinations that are themselves known upstream proxies are
// dialed directly to avoid self-loops.
type ForwardDialer struct {
	bucket      *Bucket
	dialTimeout time.Duration
	tlsTimeout  time.Duration
	responseT   time.Duration
	maxIdle     int
	idleTimeout time.Duration

	serveRetries  int // dial attempts with distinct proxies per request
	serveMaxFails int // consecutive serving failures before eviction
	pickProbes    int // rejection-sampling probes per pick
	serveTotal    time.Duration
	connectProbe  time.Duration // CONNECT-tunnel blackhole supervision window
	responseProbe time.Duration // plain-HTTP first-response-byte supervision window

	// pins bind connection/session stickiness keys to a stable upstream so
	// a client session keeps one source IP across requests/connections.
	pins *PinPool

	loop networkSet

	// deny is server.deny_destinations; denyBroken fails closed when the list
	// could not be parsed (config validation normally rejects it earlier).
	deny       []netip.Prefix
	denyBroken bool

	// chain is the optional fixed upstream proxy (server.chain_proxy) that all
	// serving-path connections to pool proxies tunnel through. nil = direct.
	chain *ChainDialer

	// loopMu serializes loop-set mutations (change callbacks and the startup
	// seed) so a removal racing the initial snapshot cannot be resurrected.
	loopMu sync.Mutex
}

// networkSet tracks which host:port addresses are currently served by a proxy
// in the queue, so the dialer can bypass them instead of looping back into one
// of its own upstreams.
//
// Membership is keyed by the proxy's Key (the bucket's identity is the full
// URL: the same host:port is a distinct entry under http and socks5) with the
// addr counted alongside, so removing one entry must not unblock the other.
// This used to be a bare addr refcount fed from two sources — the change
// subscription and the startup seed snapshot — and a proxy added in the window
// between the two was counted twice while the bucket held it once; no later
// Remove could unwind the phantom count, so the dialer bypassed that addr
// forever. Keyed membership makes the seed+event double-add idempotent.
// Unblocking early here is the unsafe direction — it hands the dialer a proxy
// that may dial itself.
type networkSet struct {
	mu     sync.RWMutex
	byKey  map[string]string // proxy Key -> addr
	byAddr map[string]int    // addr -> live entries behind it
}

func newNetworkSet() networkSet {
	return networkSet{
		byKey:  make(map[string]string, 1024),
		byAddr: make(map[string]int, 1024),
	}
}

// add registers a proxy under its Key. Re-adding the same Key (a change event
// racing the startup seed pass) is a no-op, not a second count.
func (s *networkSet) add(key, addr string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if old, ok := s.byKey[key]; ok {
		if old == addr {
			return
		}
		// A Key keeps one addr for its whole life in practice; handle a
		// change anyway instead of leaking the old addr's count.
		if n := s.byAddr[old]; n <= 1 {
			delete(s.byAddr, old)
		} else {
			s.byAddr[old] = n - 1
		}
	}
	s.byKey[key] = addr
	s.byAddr[addr]++
}

func (s *networkSet) remove(key string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	addr, ok := s.byKey[key]
	if !ok {
		return
	}
	delete(s.byKey, key)
	if n := s.byAddr[addr]; n <= 1 {
		delete(s.byAddr, addr)
	} else {
		s.byAddr[addr] = n - 1
	}
}

func (s *networkSet) contains(addr string) bool {
	s.mu.RLock()
	n := s.byAddr[addr]
	s.mu.RUnlock()
	return n > 0
}

// NewForwardDialer wires a dialer to the bucket and registers it for loop-set
// updates.
func NewForwardDialer(bucket *Bucket, cfg *Config) *ForwardDialer {
	deny, denyErr := ParseDestinationDenylist(cfg.Server.DenyDestinations)
	d := &ForwardDialer{
		deny:          deny,
		denyBroken:    denyErr != nil,
		bucket:        bucket,
		dialTimeout:   cfg.Server.DialTimeout.Duration,
		tlsTimeout:    cfg.Server.TLSHandshake.Duration,
		responseT:     cfg.Server.ResponseHeader.Duration,
		maxIdle:       cfg.Server.MaxIdleConns,
		idleTimeout:   cfg.Server.IdleConnTimeout.Duration,
		serveRetries:  cfg.Server.ServeRetries,
		serveMaxFails: cfg.Server.ServeMaxFails,
		pickProbes:    cfg.Server.PickProbes,
		serveTotal:    cfg.Server.ServeTotalTimeout.Duration,
		connectProbe:  cfg.Server.ServeConnectProbe.Duration,
		responseProbe: cfg.Server.ServeResponseProbe.Duration,
		pins:          NewPinPool(cfg.Server.ServePinTTL.Duration, cfg.Server.ServePinMax),
		loop:          newNetworkSet(),
	}
	if cfg.Server.ChainProxy != "" {
		if c, err := NewChainDialer(cfg.Server.ChainProxy); err == nil {
			d.chain = c
		} else {
			log.Printf("upstream: invalid chain_proxy (%v); dialing directly", err)
		}
	}
	// Subscribe rather than assign: the admin page subscribes too, and a
	// single-slot callback field lets the later registration silently replace
	// this one (that is exactly how the loop set and pin release stopped
	// being notified in production).
	bucket.Subscribe(d.onChange)
	for _, p := range bucket.Snapshot() {
		// Under loopMu with a membership re-check: a proxy removed after
		// Subscribe but before this loop must not be resurrected in the loop
		// set. Keyed add keeps the snapshot/event double-add a no-op.
		d.loopMu.Lock()
		if bucket.Get(p.Key()) != nil {
			d.loop.add(p.Key(), p.Addr())
		}
		d.loopMu.Unlock()
	}
	return d
}

func (d *ForwardDialer) onChange(p *Proxy, added bool) {
	d.loopMu.Lock()
	defer d.loopMu.Unlock()
	if added {
		d.loop.add(p.Key(), p.Addr())
	} else {
		d.loop.remove(p.Key())
		d.pins.DropProxy(p.Key())
	}
}

// DialContext implements the net DialContext contract used by http.Transport.
//
// Every call builds a fresh upstream selection ("new chain per request"): it
// picks a healthy proxy (preferring a sticky pin when the request belongs to a
// pinned connection/session), and on dial failure retries with a distinct one.
// Failures feed back into proxy health; a proxy that fails serveMaxFails
// times in a row is evicted immediately instead of waiting for the next
// revalidation cycle. Retrying the dial is safe: no request bytes have been
// sent yet at this point.
func (d *ForwardDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	if network != "tcp" && network != "tcp4" && network != "tcp6" {
		return nil, errors.New("unsupported network " + network)
	}
	if d.destinationDenied(addr) {
		Stats.DestinationDenied.Add(1)
		return nil, ErrDestinationDenied
	}
	if d.loop.contains(addr) {
		if d.chain != nil {
			return d.chain.dial(ctx, d.dialTimeout, network, addr)
		}
		var nd net.Dialer
		return nd.DialContext(ctx, network, addr)
	}
	ctx = withChain(ctx, d.chain)
	st := attemptStateFrom(ctx)
	skip := d.triedFrom(st)
	pinKey := pinKeyFrom(ctx)

	// No request counter here (P47): this function serves two fronts with
	// different units — plain HTTP (one dial call per client request via
	// dialHTTP) and SOCKS5 (one dial call per session via handle). Each front
	// now counts its own unit at its own entry point (HTTPRequests in
	// RoundTrip, SOCKS5Sessions in handle); counting here again would double.
	var lastErr error
	// The call's own clock: on the CONNECT and SOCKS5 fronts this is the
	// client-visible time to first byte, and on plain HTTP it is the part of
	// the request that happens before the upstream is even asked anything.
	dialStart := time.Now()
	for attempt := 0; attempt < d.serveRetries; attempt++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		p, err := d.pickProxy(ctx, skip, pinKey)
		if err != nil {
			return nil, err
		}
		if p.IsPrivate() {
			if q := d.bucket.PrivateQuota(); q != nil && !q.ChargeServe() {
				Stats.PrivateQuotaBlocked.Add(1)
				skip[p.Key()] = struct{}{}
				continue
			}
			Stats.PrivateServed.Add(1)
		} else {
			Stats.PublicServed.Add(1)
		}
		skip[p.Key()] = struct{}{}
		st.dial(p)
		start := time.Now()
		Stats.DialAttempts.Add(1)
		conn, err := dialProxy(p, d.dialTimeout, ctx, network, addr)
		if err != nil {
			lastErr = err
			countDialFailure(err)
			st.mark(p)
			if fails := p.MarkServeFail(); fails >= int64(d.serveMaxFails) {
				evictProxy(d.bucket, p, true)
			}
			if pinKey != "" {
				d.pins.Del(pinKey) // remap next request to a fresh pick
			}
			continue
		}
		Stats.DialOK.Add(1)
		Stats.ServeDial.Observe(time.Since(dialStart))
		Stats.observeServeAttempts(attempt + 1)
		st.setConnOK()
		if pinKey != "" {
			d.pins.Set(pinKey, p)
		}
		p.MarkDialOK(time.Since(start))
		p.MarkInFlight()
		if d.responseProbe > 0 {
			if _, probe := ctx.Value(keyProbe).(bool); probe {
				conn = &firstByteConn{Conn: conn, window: d.responseProbe}
			}
		}
		return &proxyConn{Conn: conn, p: p}, nil
	}
	if lastErr == nil {
		lastErr = errors.New("no live proxy available")
	}
	return nil, lastErr
}

// TargetDenied reports whether the destination ACL would refuse addr. The
// HTTP front uses it to answer plain requests with 403 before the transport
// turns the same refusal into a generic 500.
func (d *ForwardDialer) TargetDenied(addr string) bool {
	return d.destinationDenied(addr)
}

// destinationDenied applies server.deny_destinations to a target "host:port".
// An unparseable denylist fails closed: config validation rejects it, but a
// hand-built Config must not silently become an open proxy.
func (d *ForwardDialer) destinationDenied(addr string) bool {
	if d.denyBroken {
		return true
	}
	if len(d.deny) == 0 {
		return false
	}
	host := addr
	if h, _, err := net.SplitHostPort(addr); err == nil {
		host = h
	}
	return DestinationDenied(d.deny, host)
}

// pickProxy honours the stickiness pin for the request when set and still
// usable, otherwise falls back to the health- and load-aware bucket pick.
func (d *ForwardDialer) pickProxy(ctx context.Context, skip map[string]struct{}, pinKey string) (*Proxy, error) {
	if pinKey != "" {
		if p := d.pins.Get(pinKey); p != nil {
			if _, used := skip[p.Key()]; !used {
				// Fail-closed mode validates the pin too: a pin outlives the
				// proof that created it, and serving through it would be the
				// unvalidated-proxy outcome the flag forbids. A stale pin is
				// dropped so the pick below remaps to fresh proof.
				if (d.bucket.requireProven && !d.bucket.IsProven(p)) || !d.bucket.CountryAllowed(p) ||
					(p.IsPrivate() && d.bucket.PrivateQuotaExhausted()) {
					d.pins.Del(pinKey)
				} else {
					return p, nil
				}
			}
		}
	}
	return d.bucket.PickHealthy(ctx, d.pickProbes, skip)
}

func attemptStateFrom(ctx context.Context) *attemptState {
	st, _ := ctx.Value(keyAttempt).(*attemptState)
	return st
}

// triedFrom builds the already-tried set for a dial. The result is freshly
// allocated and writable: DialContext records each proxy it burns for the
// current attempt into it.
func (d *ForwardDialer) triedFrom(st *attemptState) map[string]struct{} {
	return st.snapshot()
}

// probeKeyT marks a dial as a plain-HTTP upstream selection, so the
// first-byte supervision applies to it. The SOCKS5 front-end dials through
// DialContext directly and must not get a read deadline: its tunnels are
// long-lived and a deadline would cut them off mid-session.
type probeKeyT struct{}

var keyProbe = probeKeyT{}

// Dial implements net.Dialer's Dial method with the configured upstream dial
// timeout; it is kept for callers that need a net.Dialer-compatible function.
func (d *ForwardDialer) Dial(network, addr string) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), d.dialTimeout)
	defer cancel()
	return d.DialContext(ctx, network, addr)
}

const (
	connectOKLine      = "HTTP/1.1 200 Connection established\r\n\r\n"
	connectFailureLine = "HTTP/1.1 502 Bad Gateway\r\n\r\n"
	connectReplayMax   = 64 << 10 // bytes of early client traffic to buffer for replay
	connectForwardBuf  = 32 << 10
	connectFirstBuf    = 4 << 10  // first-byte read buffer (was 128KB, only needs ~100 bytes)
	connectBufSize     = 32 << 10 // reverse relay buffer (was 128KB, 32KB is plenty)

	// A CONNECT tunnel that the far side completes with less than this volume
	// (and within this window) carried no real content: the "proxy" is really
	// a misrouted/device endpoint that answered and hung up. Charged as a
	// serving failure so the pool stops picking it.
	connectMinOKBytes = 8 << 10
	connectMinOKTime  = 5 * time.Second
)

func isSelfClosedErr(err error) bool {
	if errors.Is(err, net.ErrClosed) {
		return true
	}
	return strings.Contains(err.Error(), "use of closed network connection")
}

func isTimeoutErr(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// dialHTTP marks the dial as a plain-HTTP upstream selection so the first-byte
// supervision applies. Only the HTTP front-end goes through here; the SOCKS5
// front-end dials DialContext directly and must not get a read deadline.
func (d *ForwardDialer) dialHTTP(ctx context.Context, network, addr string) (net.Conn, error) {
	return d.DialContext(context.WithValue(ctx, keyProbe, true), network, addr)
}

// NewTransport builds the upstream transport used to forward HTTP traffic.
//
// DisableKeepAlives is deliberate, not a leftover: every request must open its
// own upstream connection so DialContext runs again and picks a fresh proxy.
// With keep-alives on, a retry reuses the pooled connection to the *same*
// upstream and a block page / dead tunnel is served again through the very
// proxy the failover was supposed to move away from.
//
// The consequence, which the config comments must make plain, is that
// server.max_idle_conns and server.idle_conn_timeout have no effect here: with
// keep-alives disabled the idle pool is never populated, and the checker and
// collector build their own transports with independent pools.
func (d *ForwardDialer) NewTransport() *http.Transport {
	return &http.Transport{
		DialContext:           d.dialHTTP,
		DisableKeepAlives:     true,
		MaxIdleConns:          d.maxIdle,
		MaxIdleConnsPerHost:   4,
		IdleConnTimeout:       d.idleTimeout,
		TLSHandshakeTimeout:   d.tlsTimeout,
		ResponseHeaderTimeout: d.responseT,
		ExpectContinueTimeout: time.Second,
		TLSClientConfig:       &tls.Config{InsecureSkipVerify: true}, // #nosec G402 -- proxy nodes are self-signed; REALITY authenticates separately
	}
}
