package proxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Evidence probes: everything the checker asks the *outside world* through a
// candidate — exit IP, content/leak verdicts, the end-to-end serving probe,
// GeoIP lookup. Keep it separate from checker.go, which owns the decision
// pipeline and the candidate lifecycle; a probe here only answers "what did
// this proxy do", never "is it good".

// ipThrough races the self-IP services via p and returns the seen IP and the
// URL that produced it (used by the stability re-probe). The first non-self
// answer wins, because services disagree on X-Forwarded-For handling; the
// transparent verdict is reported only when every service that answered
// returned our own IP and none returned a different one.
func (c *Checker) ipThrough(client *http.Client, p *Proxy) (net.IP, bool, string, error) {
	urls := c.config().Checker.SelfIPURLs
	if c.selfIPHealth != nil {
		urls = c.selfIPHealth.active(urls, time.Now())
	}
	type res struct {
		ip          net.IP
		viaConnect  bool
		transparent bool
		err         error
		url         string
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ch := make(chan res, len(urls))
	for _, u := range urls {
		go func(u string) {
			// Guarded like every other sub-probe: the reader below takes a
			// fixed number of results with no ctx escape, so a panic here
			// would hang its peers forever — and an unrecovered one exits the
			// process with the queue unsaved.
			defer RecoverPanic("checker: self-ip " + u)
			body, err := getBodyCtx(ctx, client, u)
			if err != nil {
				GuardedSend(ch, res{err: err, url: u})
				return
			}
			ip := c.firstIP(body)
			if ip == nil {
				GuardedSend(ch, res{err: errors.New("no IP in service response"), url: u})
				return
			}
			if ip.Equal(c.selfIP) {
				GuardedSend(ch, res{transparent: true, url: u})
				return
			}
			vc := needsConnect(p.Schema) && viaConnectURL(u)
			GuardedSend(ch, res{ip: ip, viaConnect: vc, url: u})
		}(u)
	}
	var lastErr error
	transparent := 0
	for range urls {
		r := <-ch
		switch {
		case r.transparent:
			if c.selfIPHealth != nil {
				c.selfIPHealth.record(r.url, true, time.Now())
			}
			transparent++
		case r.err == nil:
			if c.selfIPHealth != nil {
				c.selfIPHealth.record(r.url, true, time.Now())
			}
			return r.ip, r.viaConnect, r.url, nil
		default:
			if c.selfIPHealth != nil {
				c.selfIPHealth.record(r.url, false, time.Now())
			}
			lastErr = r.err
		}
	}
	if transparent > 0 {
		return nil, false, "", errors.New("proxy is transparent (returned our IP)")
	}
	if lastErr == nil {
		lastErr = errors.New("all self-ip services failed")
	}
	return nil, false, "", lastErr
}

// selfIPHealth cools down a self-IP service that keeps failing: a free
// endpoint under a rate limit answers 429/502 long before it stops answering
// at all, and the race would pay its round trip on every candidate forever.
// Three consecutive failures take a URL out of the race for two minutes; when
// every URL is cooling the full list is tried again so a transient outage
// cannot leave the checker with no probe at all.
type selfIPHealth struct {
	mu     sync.Mutex
	states map[string]*selfIPState
}

type selfIPState struct {
	fails int
	until time.Time
}

const (
	selfIPFailThreshold = 3
	selfIPCooldown      = 2 * time.Minute
)

func newSelfIPHealth() *selfIPHealth {
	return &selfIPHealth{states: make(map[string]*selfIPState)}
}

func (h *selfIPHealth) active(urls []string, now time.Time) []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]string, 0, len(urls))
	for _, u := range urls {
		if st := h.states[u]; st != nil && now.Before(st.until) {
			continue
		}
		out = append(out, u)
	}
	if len(out) == 0 {
		return urls
	}
	return out
}

func (h *selfIPHealth) record(u string, ok bool, now time.Time) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if ok {
		delete(h.states, u)
		return
	}
	st := h.states[u]
	if st == nil {
		st = &selfIPState{}
		h.states[u] = st
	}
	st.fails++
	if st.fails >= selfIPFailThreshold {
		st.until = now.Add(selfIPCooldown)
		st.fails = 0
	}
}

// contentPass races the content tests; the first fully-matching test wins.
func (c *Checker) contentPass(client *http.Client, p *Proxy, budget time.Duration) (bool, bool) {
	if len(c.tests) == 0 {
		return true, false
	}
	type res struct {
		viaConnect bool
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ch := make(chan res, len(c.tests))
	done := make(chan struct{}, len(c.tests))
	for i, t := range c.tests {
		compiled := []*regexp.Regexp{}
		if i < len(c.testsRe) {
			compiled = c.testsRe[i]
		}
		patterns := t.MustContain
		go func(t ContentTest, compiled []*regexp.Regexp, patterns []string) {
			// done fires on every exit path: when every test fails fast the
			// wait below returns immediately instead of burning the budget.
			defer func() { done <- struct{}{} }()
			defer RecoverPanic("checker: content test " + t.URL)
			body, err := getBodyCtx(ctx, client, t.URL)
			if err != nil {
				return
			}
			for j, pat := range patterns {
				var re *regexp.Regexp
				if j < len(compiled) {
					re = compiled[j]
				}
				if re != nil {
					if !re.MatchString(body) {
						return
					}
					continue
				}
				if !strings.Contains(body, pat) {
					return
				}
			}
			select {
			case ch <- res{viaConnect: needsConnect(p.Schema) && viaConnectURL(t.URL)}:
			case <-ctx.Done():
			}
		}(t, compiled, patterns)
	}
	remaining := len(c.tests)
	timer := time.NewTimer(budget)
	defer timer.Stop()
	for remaining > 0 {
		select {
		case r := <-ch:
			return true, r.viaConnect
		case <-done:
			remaining--
		case <-timer.C:
			return false, false
		}
	}
	select {
	case r := <-ch:
		return true, r.viaConnect
	default:
		return false, false
	}
}

// leakCheck rejects proxies that forward the client IP in hop-by-hop headers
// (X-Forwarded-For, Via, X-Real-IP, ...). A leak verdict is only trusted when
// the echo endpoint actually responded; service errors never fail a proxy.
//
// Every request here goes through `client`, which is already bound to the proxy
// under test, so no proxy identity is needed on the parameters.
func (c *Checker) leakCheck(client *http.Client, budget time.Duration) error {
	urls := c.config().Checker.LeakProbeURLs
	if len(urls) == 0 {
		return nil
	}
	self := c.selfIP.String()
	type res struct{ leaked bool }
	ctx, cancel := context.WithTimeout(context.Background(), budget)
	defer cancel()
	ch := make(chan res, len(urls))
	for _, u := range urls {
		go func(u string) {
			// Recovered per probe: the loop below reads one result per url, so
			// a panic without this leaves it blocked forever.
			defer RecoverPanic("checker: leak probe " + u)
			req, err := http.NewRequestWithContext(ctx, "GET", u, nil)
			if err != nil {
				GuardedSend(ch, res{})
				return
			}
			resp, err := client.Do(req)
			if err != nil {
				GuardedSend(ch, res{})
				return
			}
			defer func() { _ = resp.Body.Close() }()
			leaked := false
			for _, values := range resp.Header {
				for _, v := range values {
					if strings.Contains(v, self) {
						leaked = true
					}
				}
			}
			if !leaked {
				if body, err := io.ReadAll(io.LimitReader(resp.Body, 16<<10)); err == nil &&
					strings.Contains(string(body), self) {
					leaked = true
				}
			}
			GuardedSend(ch, res{leaked})
		}(u)
	}
	for range urls {
		if r := <-ch; r.leaked {
			return errors.New("proxy forwards client IP in headers")
		}
	}
	return nil
}

// confirmExitIP re-fetches the self-IP URL that won the anonymity race and
// requires the exit IP to be identical, rejecting unstable rotating proxies.
// `first` is the IP that race saw; `p` is not needed because client is already
// bound to it.
func (c *Checker) confirmExitIP(client *http.Client, first net.IP, u string) error {
	if !c.config().Checker.RequireStableExit {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), c.config().Checker.ResponseT.Duration)
	defer cancel()
	body, err := getBodyCtx(ctx, client, u)
	if err != nil {
		return nil // could not confirm; never fail on a service hiccup
	}
	second := c.firstIP(body)
	if second == nil {
		return nil
	}
	if !second.Equal(first) {
		return errors.New("proxy exit IP unstable across probes")
	}
	return nil
}

// e2eProbe opens a tunnel through the exact serving dial path (dialProxy,
// the same code the forward servers use) and carries a real GET over it,
// verifying the proxy can move actual client bytes end to end.
func (c *Checker) e2eProbe(p *Proxy, budget time.Duration) error {
	if !c.config().Checker.E2EProbe || len(c.config().Checker.SelfIPURLs) == 0 {
		return nil
	}
	u, err := url.Parse(c.config().Checker.SelfIPURLs[0])
	if err != nil {
		return err
	}
	host := u.Hostname()
	port := u.Port()
	if port == "" {
		if u.Scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	addr := net.JoinHostPort(host, port)
	// Same rule as every other stage: this probe may not outlive the attempt
	// it belongs to. connect_timeout + response_timeout is the stage's own
	// ceiling (90s in production), which alone is longer than a whole check.
	total := c.config().Checker.ConnectT.Duration + c.config().Checker.ResponseT.Duration
	if budget > 0 && budget < total {
		total = budget
	}
	connect := c.config().Checker.ConnectT.Duration
	if total < connect {
		connect = total
	}
	ctx, cancel := context.WithTimeout(context.Background(), total)
	defer cancel()
	conn, err := dialProxy(p, connect, ctx, "tcp", addr)
	if err != nil {
		return fmt.Errorf("e2e tunnel: %w", err)
	}
	defer func() { _ = conn.Close() }()
	if u.Scheme == "https" {
		tconn := tls.Client(conn, &tls.Config{ServerName: host, InsecureSkipVerify: true}) // #nosec G402 -- proxy nodes are self-signed; REALITY authenticates separately
		_ = tconn.SetDeadline(time.Now().Add(total))
		if err := tconn.HandshakeContext(ctx); err != nil {
			return fmt.Errorf("e2e tls: %w", err)
		}
		conn = tconn
	}
	// ReadResponse ignores ctx, so the socket deadline itself must respect the
	// attempt clock: keep the stage ceiling, clipped to the ctx deadline.
	dl := time.Now().Add(c.config().Checker.ResponseT.Duration)
	if d, ok := ctx.Deadline(); ok && d.Before(dl) {
		dl = d
	}
	_ = conn.SetDeadline(dl)
	if _, err := fmt.Fprintf(conn, "GET / HTTP/1.1\r\nHost: %s\r\nUser-Agent: protator-check\r\nConnection: close\r\n\r\n", addr); err != nil {
		return fmt.Errorf("e2e write: %w", err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		return fmt.Errorf("e2e read: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("e2e status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 16<<10))
	if err != nil {
		return fmt.Errorf("e2e body: %w", err)
	}
	ip := c.firstIP(string(body))
	if ip == nil || ip.Equal(c.selfIP) {
		return errors.New("e2e tunnel returned no foreign IP")
	}
	return nil
}

// tlsProbeBudget bounds the exit-honesty probe. The exit has just answered a
// full HTTP request (the IP stage), so its TCP path is warm and one TLS
// handshake is all that is left; a probe that cannot finish in this window is
// inconclusive, not a verdict.
const tlsProbeBudget = 15 * time.Second

// tlsHonestyProbe asks the exit to present the certificate of a known TLS host
// and verifies the chain against real roots.
//
// ~90% of free exits terminate TLS themselves and answer with a leaf carrying
// the right CN over a chain no verifier accepts (measured 2026-11: 9 of 10
// exits, issuer `O="None, LLC"`). Every client that verifies certificates then
// fails on that exit — while we keep serving it, because the checker's own TLS
// probes run with InsecureSkipVerify: validation asks "does this socket carry
// traffic", not "is the exit honest".
//
// This probe answers the second question and records it as evidence. It never
// fails the check: a forging exit still carries plain HTTP perfectly well and
// remains a usable rotation member, so the picker merely prefers an honest one
// (see betterPick). Only a chain the verifier rejects counts as a verdict —
// a timeout, a reset or a missing target is inconclusive and leaves whatever
// evidence was there before.
func (c *Checker) tlsHonestyProbe(p *Proxy, budget time.Duration) {
	if c.tlsProbeAddr == "" {
		return
	}
	total := tlsProbeBudget
	if budget > 0 && budget < total {
		total = budget
	}
	if total <= 0 {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), total)
	defer cancel()
	conn, err := dialProxy(p, total, ctx, "tcp", c.tlsProbeAddr)
	if err != nil {
		Stats.CheckTLSInconclusive.Add(1)
		Stats.CheckTLSDialFail.Add(1)
		return
	}
	defer func() { _ = conn.Close() }()
	tc := tls.Client(conn, &tls.Config{ServerName: c.tlsProbeName, RootCAs: c.probeRoots})
	_ = tc.SetDeadline(time.Now().Add(total))
	if err := tc.HandshakeContext(ctx); err != nil {
		if isCertChainRejection(err) {
			p.MarkTLSHonesty(false)
			Stats.CheckTLSForged.Add(1)
			return
		}
		Stats.CheckTLSInconclusive.Add(1)
		if isProbeTimeout(err) {
			Stats.CheckTLSTimeout.Add(1)
		} else {
			Stats.CheckTLSHandshakeFail.Add(1)
		}
		return
	}
	p.MarkTLSHonesty(true)
	Stats.CheckTLSHonest.Add(1)
}

// isCertChainRejection reports whether err is the chain itself being
// unacceptable — an unknown issuer or a wrong hostname, which is the forgery
// signature — as opposed to a timeout, a broken handshake, or our own missing
// system roots. Only these count as evidence: marking proxies forged because
// our root store failed to load would silently sentence the whole pool.
func isCertChainRejection(err error) bool {
	var unknown x509.UnknownAuthorityError
	if errors.As(err, &unknown) {
		return true
	}
	var hostname x509.HostnameError
	return errors.As(err, &hostname)
}

// isProbeTimeout separates "the exit never finished the handshake" from "the
// socket reset or spoke something else" in the inconclusive breakdown.
func isProbeTimeout(err error) bool {
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// transportFor returns a per-check transport routing through p with
// connection reuse across the check's sub-requests.
// Transports are cached per proxy address (schema://host:port) to reuse
// connection pools across checks for the same proxy. The cache is bounded;
// when full, one entry is evicted.
func (c *Checker) transportFor(p *Proxy) *http.Transport {
	// Probe by the precomputed key rather than URL(): URL() re-formats the
	// string on every call, which is what the cache exists to avoid.
	key := p.Key()

	if tr, ok := c.transportCache.Load(key); ok {
		return tr.(*http.Transport)
	}

	tr := &http.Transport{
		Proxy: http.ProxyURL(proxyURLOf(p)),
		DialContext: (&net.Dialer{
			Timeout:   c.config().Checker.ConnectT.Duration,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		TLSHandshakeTimeout:   c.config().Checker.TLSHandshake.Duration,
		ResponseHeaderTimeout: c.config().Checker.ResponseT.Duration,
		MaxIdleConnsPerHost:   8,
		IdleConnTimeout:       30 * time.Second,
		TLSClientConfig:       &tls.Config{InsecureSkipVerify: true}, // #nosec G402 -- proxy nodes are self-signed; REALITY authenticates separately
	}
	if dial, ok := proxyDialerFor(p.Schema); ok {
		tr.Proxy = nil
		to := c.config().Checker.ConnectT.Duration
		tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			return dial(p, to, ctx, network, addr)
		}
	}

	// Store in cache with eviction when full. LoadOrStore, like the
	// collector's twin: two workers checking the same proxy concurrently both
	// miss Load, and a plain Store orphans the loser's transport mid-check
	// (up to 8 idle conns) while double-counting transportCacheSize for one
	// key — premature eviction of real entries under exactly the load spikes
	// the cache exists to absorb.
	actual, loaded := c.transportCache.LoadOrStore(key, tr)
	if loaded {
		tr.CloseIdleConnections() // lost the race; do not leak this handle
		return actual.(*http.Transport)
	}
	if atomic.AddInt64(&c.transportCacheSize, 1) > c.transportCacheMax {
		// Never evict the entry just inserted: Range order is undefined, so it
		// can return `key` itself, leaving the new transport uncached.
		c.transportCache.Range(func(k, v interface{}) bool {
			if kk, _ := k.(string); kk == key {
				return true // keep looking
			}
			if old, ok := v.(*http.Transport); ok {
				old.CloseIdleConnections()
			}
			if _, ok := c.transportCache.LoadAndDelete(k); ok {
				atomic.AddInt64(&c.transportCacheSize, -1)
			}
			return false
		})
	}
	return tr
}

// firstIP extracts the first IPv4 from a body.
func (c *Checker) firstIP(body string) net.IP {
	m := c.ipRe.FindString(body)
	if m == "" {
		return nil
	}
	if ip := net.ParseIP(m); ip != nil {
		return ip
	}
	return nil
}

// getBodyCtx performs a cancellable GET and returns the (size-bounded) body.
func getBodyCtx(ctx context.Context, client *http.Client, u string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", u, nil)
	if err != nil {
		return "", err
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))
		return "", fmt.Errorf("http status %d from %s", resp.StatusCode, u)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(b)), nil
}

// lookupGeoIP looks up the country and ASN for the given IP from the local
// MaxMind databases, if configured. Country comes from the City database
// (geoip_db_path), ASN from the separate ASN database (geoip_asn_db_path):
// the two are different MaxMind files, and neither field is invented when its
// database is absent.
func (c *Checker) lookupGeoIP(ip net.IP) (country, asn string) {
	if c.geoDB != nil {
		if record, err := c.geoDB.City(ip); err == nil {
			country = record.Country.IsoCode
		}
	}
	if c.geoASN != nil {
		if record, err := c.geoASN.ASN(ip); err == nil {
			if record.AutonomousSystemOrganization != "" {
				asn = fmt.Sprintf("AS%d %s", record.AutonomousSystemNumber, record.AutonomousSystemOrganization)
			} else if record.AutonomousSystemNumber != 0 {
				asn = fmt.Sprintf("AS%d", record.AutonomousSystemNumber)
			}
		}
	}
	return country, asn
}
