package proxy

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// One HTTP fetch of one site: how a response is requested, whether it counts
// as a usable page (content type, captcha, block page, retry hints), and the
// per-proxy transport cache it goes through. The collector loop, the site
// rotation and the candidate dedup stay in collector.go.

// fetchResult is the outcome of one fetch attempt with a one-line diagnosis.
type fetchResult struct {
	cands []Candidate
	note  string
	// proxyFault reports that the failure points at the upstream proxy itself
	// (transport error / EOF / device-junk status), as opposed to a
	// target-side block or a page that simply yielded nothing. Only proxy
	// faults feed back into the pool health.
	proxyFault bool
	// notModified reports a 304: the source is healthy and simply has no new
	// content. Treating it as a failure (the old behavior, since the empty
	// candidate list was indistinguishable from a dead fetch) made every
	// ETag'd source fail every cycle, burn via-proxy retries and a browser
	// render, and cool down after site_max_fails — then keep failing from
	// the cooldown branch until the remote content happened to change.
	notModified bool
	// unchanged reports a 200 whose body or candidate-set fingerprint matches
	// the previous fetch: healthy, but nothing new to emit.
	unchanged bool
	bodyHash  string
	candHash  uint64
	candCount int
	// kind classifies a failed attempt (see failKind); retryAfter is the
	// server's Retry-After hint for rate-limited answers.
	kind       failKind
	retryAfter time.Duration
}

// statusFailKind maps an unhealthy HTTP status to its scheduling class.
func statusFailKind(code int) failKind {
	switch code {
	case http.StatusNotFound, http.StatusGone:
		return failKindNotFound
	case http.StatusTooManyRequests, http.StatusServiceUnavailable:
		return failKindRateLimited
	case http.StatusUnauthorized, http.StatusForbidden:
		return failKindBlocked
	default:
		if code >= 500 {
			return failKindNetwork
		}
		return failKindOther
	}
}

// noteViaFailure folds one via-proxy attempt into the source-level failure
// classification. A proxy fault is evidence about the proxy (already charged
// through MarkServeFail), not about the target source: its kind and
// Retry-After must not park or block a healthy source.
func noteViaFailure(r fetchResult, kinds *[]failKind, retry *time.Duration) {
	if r.proxyFault {
		return
	}
	if r.kind != "" {
		*kinds = append(*kinds, r.kind)
	}
	if r.retryAfter > *retry {
		*retry = r.retryAfter
	}
}

// aggregateFailKind combines the direct attempt's failure class with the
// via-proxy attempts' classes so the source policy reflects what the target
// actually did. A captcha anywhere means anti-bot; direct 404 is authoritative
// for a dead URL; transient network errors otherwise.
func aggregateFailKind(direct failKind, via []failKind) failKind {
	if direct == failKindNotFound {
		return failKindNotFound
	}
	has := func(k failKind) bool {
		for _, v := range via {
			if v == k {
				return true
			}
		}
		return false
	}
	switch {
	case direct == failKindCaptcha || has(failKindCaptcha):
		return failKindCaptcha
	case has(failKindNotFound):
		return failKindNotFound
	case direct == failKindRateLimited || has(failKindRateLimited):
		return failKindRateLimited
	case direct == failKindBlocked || has(failKindBlocked):
		return failKindBlocked
	case direct == failKindNetwork || has(failKindNetwork):
		return failKindNetwork
	default:
		return failKindOther
	}
}

// encryptedCandidateSchema reports whether a candidate is an encrypted tunnel
// protocol (the ones the stable export/gate consumes). These keep flowing to
// the checker even when the SLO intake controller has paused plain intake.
func encryptedCandidateSchema(schema string) bool {
	switch schema {
	case "vless", "trojan", "ss", "hy2", "hysteria2", "tuic":
		return true
	}
	return false
}

// retryAfterHint parses Retry-After for scheduling a source, capped by the
// configured park duration so a broken/hostile header cannot freeze it.
func (c *Collector) retryAfterHint(h string) time.Duration {
	limit := c.config().Collector.SiteParkDuration.Duration
	if limit <= 0 {
		limit = 24 * time.Hour
	}
	return retryAfterSecs(h, limit)
}

// collectViaAttemptTimeout caps a single via-proxy fetch. Dead/blackholed
// proxies otherwise eat the full collector http_timeout (45s) per attempt.
const collectViaAttemptTimeout = 20 * time.Second

// setBrowserHeaders makes a plain GET look like a browser navigation.
func setBrowserHeaders(req *http.Request) {
	req.Header.Set("User-Agent", defaultUAs[uaIndex()])
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
	req.Header.Set("Accept-Language", "en-US,en;q=0.9")
	req.Header.Set("Upgrade-Insecure-Requests", "1")
	req.Header.Set("Sec-Fetch-Site", "none")
	req.Header.Set("Sec-Fetch-Mode", "navigate")
	req.Header.Set("Sec-Fetch-User", "?1")
	req.Header.Set("Sec-Fetch-Dest", "document")
}

// skipContentType reports whether a body is certainly not a proxy list
// (images, fonts, archives, ...).
var skipContentTypes = []string{"image/", "audio/", "video/", "font/", "application/pdf", "application/zip"}

func skipContentType(ct string) bool {
	ct = strings.ToLower(strings.TrimSpace(ct))
	for _, p := range skipContentTypes {
		if strings.HasPrefix(ct, p) {
			return true
		}
	}
	return false
}

// retryAfterSecs parses a Retry-After header, bounded by maxWait.
func retryAfterSecs(h string, maxWait time.Duration) time.Duration {
	h = strings.TrimSpace(h)
	if h == "" {
		return 0
	}
	var d time.Duration
	if n, err := strconv.Atoi(h); err == nil {
		d = time.Duration(n) * time.Second
	} else if t, err := http.ParseTime(h); err == nil {
		d = time.Until(t)
		if d < 0 {
			return 0
		}
	} else {
		return 0
	}
	if d > maxWait {
		d = maxWait
	}
	return d
}

// lowerBody returns the first 128 KB of body lowercased. A fetch computes it
// once and hands the same copy to the captcha check and (on a zero-candidate
// page) jsHint; each used to lowercase the body independently. The signature
// list lives here too, because the two checks also allocated their string
// slices per call.
var bodySigs = []string{
	"captcha", "recaptcha", "cf-browser-verification", "challenge-platform",
	"hcaptcha", "are you a human", "please verify you are human",
	"access denied", "403 forbidden", "just a moment...",
}

const bodyScanLimit = 128 << 10

func lowerBody(body []byte) string {
	if len(body) > bodyScanLimit {
		body = body[:bodyScanLimit]
	}
	return strings.ToLower(string(body))
}

// jsHint guesses why a sizable body yielded nothing (for operator logs). lower
// is the shared lowerBody copy and size the original body length.
func jsHint(lower string, size int) string {
	if size < 2000 {
		return ""
	}
	switch {
	case strings.Contains(lower, "document.write"):
		return "js-obfuscated?"
	case strings.Contains(lower, "__next_data__") || strings.Contains(lower, "__nuxt") ||
		strings.Contains(lower, `id="root"`) || strings.Contains(lower, `id="app"`):
		return "js-rendered?"
	case strings.Contains(lower, "enable javascript"):
		return "js-required?"
	case strings.Contains(lower, "challenge-platform") || strings.Contains(lower, "just a moment"):
		return "cf-challenge?"
	}
	return ""
}

// extractHTTP GETs the site without a proxy.
// Uses conditional GET (If-None-Match / If-Modified-Since) based on SiteStat.
func (c *Collector) extractHTTP(ctx context.Context, site string) fetchResult {
	// Check for cached validators
	var etag, lastMod string
	if s := c.stats.Site(site); s != nil {
		etag = s.ETag
		lastMod = s.LastModified
	}

	req, err := http.NewRequestWithContext(ctx, "GET", site, nil)
	if err != nil {
		return fetchResult{note: "bad url: " + err.Error(), kind: failKindOther}
	}
	setBrowserHeaders(req)
	// Conditional GET headers
	if etag != "" {
		req.Header.Set("If-None-Match", etag)
	}
	if lastMod != "" {
		req.Header.Set("If-Modified-Since", lastMod)
	}

	resp, err := c.client.Do(req)
	if err != nil {
		return fetchResult{note: "get: " + shortErr(err), kind: failKindNetwork}
	}
	// 304 Not Modified: healthy source, no new content.
	if resp.StatusCode == http.StatusNotModified {
		_ = resp.Body.Close()
		return fetchResult{note: "304 not modified", notModified: true}
	}
	// One immediate retry on rate-limit/challenge with server-guided wait.
	if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusServiceUnavailable {
		code := resp.StatusCode
		wait := retryAfterSecs(resp.Header.Get("Retry-After"), 30*time.Second)
		hint := c.retryAfterHint(resp.Header.Get("Retry-After"))
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))
		_ = resp.Body.Close()
		if wait > 0 {
			// Bounded by the cycle context: a bare sleep outlived SIGTERM by
			// up to 30s and held a fetch_workers slot the whole time.
			timer := time.NewTimer(wait)
			select {
			case <-ctx.Done():
				timer.Stop()
				return fetchResult{note: "rate-limited, shutdown", kind: failKindRateLimited, retryAfter: hint}
			case <-timer.C:
			}
			if resp2, err2 := c.client.Do(req); err2 == nil {
				resp = resp2
			} else {
				return fetchResult{note: fmt.Sprintf("status %d, retry: %s", code, shortErr(err2)), kind: failKindNetwork}
			}
		} else {
			return fetchResult{note: fmt.Sprintf("status %d (rate-limited)", code), kind: statusFailKind(code), retryAfter: hint}
		}
	}
	// The retried response can also be 304 Not Modified.
	if resp.StatusCode == http.StatusNotModified {
		_ = resp.Body.Close()
		return fetchResult{note: "304 not modified", notModified: true}
	}
	defer func() { _ = resp.Body.Close() }()
	if !isHealthyResponse(resp) {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))
		return fetchResult{
			note:       fmt.Sprintf("status %d", resp.StatusCode),
			kind:       statusFailKind(resp.StatusCode),
			retryAfter: c.retryAfterHint(resp.Header.Get("Retry-After")),
		}
	}
	ct := resp.Header.Get("Content-Type")
	if skipContentType(ct) {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))
		return fetchResult{note: "content-type " + ct, kind: failKindOther}
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return fetchResult{note: "read: " + shortErr(err), kind: failKindNetwork}
	}
	lower := lowerBody(body)
	if isHTMLResponse(ct, body) && isCaptchaLower(lower) {
		return fetchResult{note: fmt.Sprintf("captcha (%d bytes)", len(body)), kind: failKindCaptcha}
	}

	// Update cached validators on successful fetch (200)
	newETag := resp.Header.Get("ETag")
	newLastMod := resp.Header.Get("Last-Modified")
	if newETag != "" || newLastMod != "" {
		c.stats.UpdateValidators(site, newETag, newLastMod)
	}

	// Same body as last time: skip extraction and candidate cloning entirely.
	bodyHash := bodyHashBytes(body)
	if candHash, candCount, ok := c.unchangedBody(site, bodyHash); ok {
		return fetchResult{
			note:     fmt.Sprintf("200 %d bytes %d cands (unchanged)", len(body), candCount),
			bodyHash: bodyHash, candHash: candHash, candCount: candCount,
			unchanged: true,
		}
	}
	cands := c.ext.Extract(body)
	candHash := candidateSetHash(cands)
	candCount := len(cands)

	note := fmt.Sprintf("200 %d bytes %d cands", len(body), candCount)
	if candCount == 0 {
		if h := jsHint(lower, len(body)); h != "" {
			note += " " + h
		}
	}
	if c.unchangedContent(site, bodyHash, candHash, candCount) {
		return fetchResult{
			cands: cands, note: note + " (unchanged)", bodyHash: bodyHash,
			candHash: candHash, candCount: candCount, unchanged: true,
		}
	}
	return fetchResult{
		cands: cands, note: note, bodyHash: bodyHash,
		candHash: candHash, candCount: candCount,
	}
}

// viaProxyUsable reports whether the HTTP fetch path can route through p:
// net/http's Transport.ProxyURL understands http/https/socks5/socks5h only.
// A socks4/vless/trojan/ss/hy2/tuic proxy is a valid pipeline citizen (the
// checker and the serving dialer swap dialers for them) but cannot be used
// here.
func viaProxyUsable(p *Proxy) bool {
	switch p.Schema {
	case "http", "https", "socks5", "socks5h":
		return true
	default:
		return false
	}
}

// extractViaProxy GETs the site through a specific upstream proxy. Failures
// are classified: transport-level errors and device-junk statuses mark the
// proxy as at fault (proxyFault), while target-side blocks *(a tiny 200
// lander, a 403/404/429, a 5xx) leave the proxy's health untouched.
func (c *Collector) extractViaProxy(ctx context.Context, site string, p *Proxy) fetchResult {
	// A socks4/vless/trojan/ss proxy fails instantly with "unsupported protocol
	// scheme" - and that used to be charged as a proxy fault, so the
	// collector silently evicted healthy non-http proxies on every
	// via-proxy attempt.
	if !viaProxyUsable(p) {
		return fetchResult{note: "via-proxy unsupported for schema " + p.Schema, kind: failKindOther}
	}
	proxyURL, err := url.Parse(p.URL())
	if err != nil {
		return fetchResult{note: "bad proxy url", proxyFault: true, kind: failKindOther}
	}
	to := c.config().Collector.HTTPTimeout.Duration
	if to > collectViaAttemptTimeout {
		to = collectViaAttemptTimeout
	}

	// Use cached transport per proxy address to enable connection reuse.
	tr := c.getTransport(p, proxyURL)

	client := &http.Client{
		Timeout:   to,
		Transport: tr,
	}
	if c.jar != nil {
		client.Jar = c.jar
	}

	// Check for cached validators
	var etag, lastMod string
	if s := c.stats.Site(site); s != nil {
		etag = s.ETag
		lastMod = s.LastModified
	}

	req, err := http.NewRequestWithContext(ctx, "GET", site, nil)
	if err != nil {
		return fetchResult{note: "bad url", proxyFault: true, kind: failKindOther}
	}
	setBrowserHeaders(req)
	// Conditional GET headers
	if etag != "" {
		req.Header.Set("If-None-Match", etag)
	}
	if lastMod != "" {
		req.Header.Set("If-Modified-Since", lastMod)
	}

	resp, err := client.Do(req)
	if err != nil {
		return fetchResult{note: "via " + p.Addr() + ": " + shortErr(err), proxyFault: true, kind: failKindNetwork}
	}
	// 304 Not Modified: healthy source, no new content.
	if resp.StatusCode == http.StatusNotModified {
		_ = resp.Body.Close()
		return fetchResult{note: "304 not modified", notModified: true}
	}
	defer func() { _ = resp.Body.Close() }()
	if !isHealthyResponse(resp) {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))
		// A tiny 400/405/501/505 to a plain GET means a device answered, not a
		// forwarding proxy (mirrors the serving-path device-junk detector).
		fault := resp.StatusCode == 400 || resp.StatusCode == 405 ||
			resp.StatusCode == 501 || resp.StatusCode == 505
		return fetchResult{
			note:       fmt.Sprintf("via %s: status %d", p.Addr(), resp.StatusCode),
			proxyFault: fault,
			kind:       statusFailKind(resp.StatusCode),
			retryAfter: c.retryAfterHint(resp.Header.Get("Retry-After")),
		}
	}
	ct := resp.Header.Get("Content-Type")
	if skipContentType(ct) {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))
		return fetchResult{note: "content-type " + ct, kind: failKindOther}
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return fetchResult{note: "read: " + shortErr(err), proxyFault: true, kind: failKindNetwork}
	}
	if isHTMLResponse(ct, body) && isCaptchaLower(lowerBody(body)) {
		return fetchResult{note: fmt.Sprintf("via %s: captcha", p.Addr()), kind: failKindCaptcha}
	}

	// Update cached validators on successful fetch (200)
	newETag := resp.Header.Get("ETag")
	newLastMod := resp.Header.Get("Last-Modified")
	if newETag != "" || newLastMod != "" {
		c.stats.UpdateValidators(site, newETag, newLastMod)
	}

	// Same body as last time: skip extraction and candidate cloning entirely.
	bodyHash := bodyHashBytes(body)
	if candHash, candCount, ok := c.unchangedBody(site, bodyHash); ok {
		return fetchResult{
			note:     fmt.Sprintf("via %s: 200 %d bytes %d cands (unchanged)", p.Addr(), len(body), candCount),
			bodyHash: bodyHash, candHash: candHash, candCount: candCount,
			unchanged: true,
		}
	}
	cands := c.ext.Extract(body)
	candHash := candidateSetHash(cands)
	candCount := len(cands)

	note := fmt.Sprintf("via %s: 200 %d bytes %d cands", p.Addr(), len(body), candCount)
	if c.unchangedContent(site, bodyHash, candHash, candCount) {
		return fetchResult{
			cands: cands, note: note + " (unchanged)", bodyHash: bodyHash,
			candHash: candHash, candCount: candCount, unchanged: true,
		}
	}
	return fetchResult{
		cands: cands, note: note, bodyHash: bodyHash,
		candHash: candHash, candCount: candCount,
	}
}

// getTransport returns a cached http.Transport for the given proxy.
// Transports are cached per proxy address to enable connection reuse.
//
// The transport has real idle limits: keep-alives are on here (unlike the
// serving transport), so without them each cached transport holds its sockets
// to a dead upstream forever. The cache is bounded and eviction closes the
// idle connections it drops.
func (c *Collector) getTransport(p *Proxy, proxyURL *url.URL) *http.Transport {
	key := p.Key()
	if tr, ok := c.transportCache.Load(key); ok {
		return tr.(*http.Transport)
	}
	tr := &http.Transport{
		Proxy: http.ProxyURL(proxyURL),
		// https-schema proxies routinely present IP-SAN-less certs; the pool
		// self-validates them elsewhere, this fetch must not fail on that.
		TLSClientConfig:       &tls.Config{InsecureSkipVerify: true}, // #nosec G402 -- proxy nodes are self-signed; REALITY authenticates separately
		MaxIdleConns:          4,
		MaxIdleConnsPerHost:   2,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   15 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
	}
	actual, loaded := c.transportCache.LoadOrStore(key, tr)
	if loaded {
		tr.CloseIdleConnections() // lost the race; do not leak this handle
		return actual.(*http.Transport)
	}
	if atomic.AddInt64(&c.transportCacheSize, 1) > collectorTransportCacheMax {
		// Evict one entry, and never the one just inserted: sync.Map.Range
		// order is undefined, so it can hand back `key` itself, and the
		// transport would then be uncached despite having been stored.
		c.transportCache.Range(func(k, v interface{}) bool {
			if kk, _ := k.(string); kk == key {
				return true // keep looking
			}
			if old, ok := v.(*http.Transport); ok {
				old.CloseIdleConnections()
			}
			c.transportCache.Delete(k)
			atomic.AddInt64(&c.transportCacheSize, -1)
			return false
		})
	}
	return tr
}

// CloseTransportCache drops every cached via-proxy transport and its idle
// connections. Called on shutdown so the fetcher does not hold sockets open
// past exit.
func (c *Collector) CloseTransportCache() {
	c.transportCache.Range(func(k, v interface{}) bool {
		if tr, ok := v.(*http.Transport); ok {
			tr.CloseIdleConnections()
		}
		c.transportCache.Delete(k)
		atomic.AddInt64(&c.transportCacheSize, -1)
		return true
	})
}

// shortErr trims verbose network errors for one-line logs.
func shortErr(err error) string {
	s := err.Error()
	if i := strings.Index(s, ": "); i >= 0 {
		if j := strings.LastIndex(s, ": "); j > i {
			return s[j+2:]
		}
	}
	if len(s) > 120 {
		return s[:120]
	}
	return s
}

// isHealthyResponse checks whether a response is a real page (not an error
// page, captcha, or Cloudflare challenge).
func isHealthyResponse(resp *http.Response) bool {
	if resp.StatusCode < 200 || resp.StatusCode >= 400 {
		return false
	}
	ct := resp.Header.Get("Content-Type")
	// If it says it's HTML but the body is tiny — likely a captcha/challenge
	// redirect page. We'll read and check further below.
	if strings.Contains(ct, "text/html") || ct == "" {
		// We can't peek the body without consuming it, so rely on status + size
		// heuristic: a <500 byte HTML page is almost never a real proxy list.
		if resp.ContentLength >= 0 && resp.ContentLength < 500 {
			return false
		}
	}
	return true
}

// isCaptchaLower inspects the shared lowerBody copy for known captcha/challenge
// signatures.
func isCaptchaLower(lower string) bool {
	for _, s := range bodySigs {
		if strings.Contains(lower, s) {
			return true
		}
	}
	return false
}

// isHTMLResponse reports whether the response is HTML (or, with an empty
// Content-Type, whether the body head looks like an HTML document). Anti-bot
// challenge/captcha pages are HTML; proxy lists, subscriptions and config
// files (text/plain, JSON, YAML, base64) legitimately contain words such as
// "captcha" or hostnames like "hcaptcha.com" in comments and VLESS links, and
// matching signatures on those parked healthy sources for 24 hours.
func isHTMLResponse(ct string, body []byte) bool {
	lc := strings.ToLower(ct)
	if strings.Contains(lc, "text/html") || strings.Contains(lc, "application/xhtml+xml") {
		return true
	}
	if strings.TrimSpace(ct) != "" {
		return false
	}
	head := body
	if len(head) > 1024 {
		head = head[:1024]
	}
	s := strings.ToLower(string(head))
	return strings.Contains(s, "<html") || strings.Contains(s, "<!doctype html") || strings.Contains(s, "<head")
}
