package app

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log"
	"math/rand/v2"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hzcht/protator/proxy"
)

// exportProfileTitle is the subscription display name sent as the base64
// profile-title header (Clash/mihomo and compatible clients).
const exportProfileTitle = "Protator"

// The list distribution service: one more channel for handing out proxies,
// next to the serving fronts and the admin page. A plain HTTP listener that
// answers GET / with the requested number of live proxies (txt, json or
// singbox), from a list rebuilt as a random sample of the proven tier every n
// minutes.
//
// It is deliberately NOT part of the admin surface: no editing, no per-request
// ranking; an optional exported bearer/query token and per-IP rate limit guard
// it when it is exposed. A consumer script polls it on a schedule; the served
// list is a snapshot, so two consumers inside one refresh window share it and
// consecutive windows hand out different proxies.

// exportListDefaultCount is what ?count absent means: small enough to eyeball,
// big enough to be useful from curl without parameters.
const exportListDefaultCount = 10

// exportSnapshot is one rebuilt list. The proxies are pointers into the live
// queue; identity fields (schema/host/port) are immutable after construction,
// so the snapshot stays valid even while the checker revalidates the same
// entries. A proxy evicted from the queue mid-window still serves from the
// snapshot — the list is n-minutes stale by design, the next rebuild drops it.
type exportSnapshot struct {
	list   []*proxy.Proxy
	stable []*proxy.Proxy
	built  time.Time
}

type exportService struct {
	bucket *proxy.Bucket
	// listSize is both the rebuild sample size and the per-request count cap.
	listSize int
	// stableSize caps the curated stable slice (see export_stable.go).
	stableSize int
	// pacProxy is the advertised forward-proxy host:port for /proxy.pac;
	// proxyListen (server.listen) is the fallback when it is empty.
	pacProxy       string
	proxyListen    string
	token          string
	limiter        *ipRateLimiter
	refreshMinutes int
	corsOrigins    map[string]struct{}

	snap atomic.Pointer[exportSnapshot]
}

// startExportListServer binds and serves the list endpoint when enabled. The
// first rebuild runs synchronously before the bind: the service starts fully
// ready and the 503 path stays unreachable in practice (kept for defense).
func startExportListServer(ctx context.Context, cfg *proxy.Config, bucket *proxy.Bucket, logNoise *log.Logger, wg *sync.WaitGroup) {
	if !cfg.Export.Enabled {
		return
	}
	svc := &exportService{
		bucket:         bucket,
		listSize:       cfg.Export.ListSize,
		stableSize:     cfg.Export.StableSize,
		pacProxy:       strings.TrimSpace(cfg.Export.PACProxy),
		proxyListen:    cfg.Server.Listen,
		token:          cfg.Export.Token,
		refreshMinutes: cfg.Export.RefreshMinutes,
	}
	if cfg.Export.RateLimitPerMin > 0 {
		svc.limiter = newIPRateLimiter(cfg.Export.RateLimitPerMin)
	}
	if len(cfg.Export.CORSOrigins) > 0 {
		svc.corsOrigins = make(map[string]struct{}, len(cfg.Export.CORSOrigins))
		for _, origin := range cfg.Export.CORSOrigins {
			if origin = strings.TrimSpace(origin); origin != "" && origin != "*" {
				svc.corsOrigins[origin] = struct{}{}
			}
		}
	}
	svc.rebuild()

	warnExportExposure(cfg.Export.Listen)

	ln, err := net.Listen("tcp", cfg.Export.Listen)
	if err != nil {
		log.Fatalf("export: listen %s: %v", cfg.Export.Listen, err)
	}
	if cfg.Export.TLSCertFile != "" || cfg.Export.TLSKeyFile != "" {
		tlsLn, err := wrapExportTLS(cfg.Export.TLSCertFile, cfg.Export.TLSKeyFile, ln)
		if err != nil {
			log.Fatalf("export: tls: %v", err)
		}
		ln = tlsLn
	}
	srv := &http.Server{
		Handler:           svc,
		ErrorLog:          logNoise,
		ReadHeaderTimeout: 30 * time.Second,
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer proxy.RecoverPanic("export: listener")
		log.Printf("export: list service on %s (proven sample %d, stable %d, refresh every %dm)",
			ln.Addr(), svc.listSize, svc.stableSize, cfg.Export.RefreshMinutes)
		// Runtime accept failure must not exit: log.Fatalf would skip main's
		// defers and lose the unsaved queue. The bind above is already fatal.
		if err := srv.Serve(ln); err != nil && err != http.ErrServerClosed {
			log.Printf("export: serve stopped on %s: %v", ln.Addr(), err)
		}
	}()
	wg.Add(1)
	go func() { // #nosec G118 -- shutdown must outlive the request-scoped context.
		defer wg.Done()
		defer proxy.RecoverPanic("export: shutdown")
		<-ctx.Done()
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
	}()
	wg.Add(1)
	go func() {
		defer wg.Done()
		svc.refreshLoop(ctx, time.Duration(cfg.Export.RefreshMinutes)*time.Minute)
	}()
}

// refreshLoop rebuilds the served list every n minutes. The first rebuild ran
// synchronously at startup; the ticker only re-samples.
func (s *exportService) refreshLoop(ctx context.Context, period time.Duration) {
	defer proxy.RecoverPanic("export: refresh")
	t := time.NewTicker(period)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.rebuild()
		}
	}
}

// rebuild samples the proven tier: every entry that carries recent proof of
// life (served traffic or a passed validation inside the liveness window —
// the same set the admin's scope=checked lists, and the tier /ready and the
// picker trust). The sample is random, not ranked: a ranked top-N would hand
// the same head to every consumer, a random sample spreads the load. The
// unranked scan is the cheap one — ranking the whole queue is the admin
// page's cost, and a list rebuilt every n minutes does not need the order.
func (s *exportService) rebuild() {
	all := s.bucket.LiveListUnranked(proxy.AliveChecked, liveWindow)
	proven := make([]*proxy.Proxy, 0, len(all))
	for _, p := range all {
		if !p.IsPrivate() {
			proven = append(proven, p)
		}
	}
	rand.Shuffle(len(proven), func(i, j int) { proven[i], proven[j] = proven[j], proven[i] })
	total := len(proven)
	if total > s.listSize {
		proven = proven[:s.listSize]
	}
	stable := s.stableSample()
	s.snap.Store(&exportSnapshot{list: proven, stable: stable, built: time.Now()})
	proxy.Stats.ExportListRebuilds.Add(1)
	log.Printf("export: list rebuilt: %d sampled of %d proven, %d stable (window %s)",
		len(proven), total, len(stable), liveWindow)
}

// validExportSchema accepts the same schemes the checker knows. The list is a
// filter over the snapshot, not a re-check: asking for socks5 does not turn an
// http entry into a socks5 one.
func validExportSchema(s string) bool {
	switch s {
	case "http", "https", "socks4", "socks5", "vless", "trojan", "ss", "vmess", "hy2", "hysteria2", "tuic":
		return true
	}
	return false
}

// exportEntry is the json row of the list: the identity four of liveRow, and
// nothing else. The distribution channel is an external contract — country,
// latency and counters are the admin page's business; url is here because a
// vless/trojan row without its userinfo is not usable, and credentials ride
// the canonical renderer (Proxy.URL) so the raw percent-encoded auth survives.
type exportEntry struct {
	URL    string `json:"url"`
	Schema string `json:"schema"`
	Host   string `json:"host"`
	Port   int    `json:"port"`
}

func (s *exportService) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if s.limiter != nil && !s.limiter.allow(clientIP(r.RemoteAddr)) {
		proxy.Stats.ExportRateLimited.Add(1)
		w.Header().Set("Retry-After", "60")
		http.Error(w, "too many export requests from this address", http.StatusTooManyRequests)
		return
	}
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	corsAllowed := false
	if origin != "" {
		_, corsAllowed = s.corsOrigins[origin]
	}
	if corsAllowed {
		h := w.Header()
		h.Set("Access-Control-Allow-Origin", origin)
		h.Add("Vary", "Origin")
		h.Set("Access-Control-Allow-Methods", "GET, HEAD, OPTIONS")
		h.Set("Access-Control-Allow-Headers", "Authorization")
		h.Set("Access-Control-Expose-Headers", "ETag, Last-Modified, Profile-Title, Profile-Update-Interval, Content-Disposition")
	}
	if r.Method == http.MethodOptions {
		if corsAllowed {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if origin != "" {
			http.Error(w, "origin not allowed", http.StatusForbidden)
			return
		}
		w.Header().Set("Allow", http.MethodGet+", "+http.MethodHead)
		http.Error(w, "list service answers GET and HEAD only", http.StatusMethodNotAllowed)
		return
	}
	if s.token != "" && !tokenMatches(tokenFromRequest(r), s.token) {
		w.Header().Set("WWW-Authenticate", `Bearer realm="protator-export"`)
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", http.MethodGet+", "+http.MethodHead)
		http.Error(w, "list service answers GET and HEAD only", http.StatusMethodNotAllowed)
		return
	}
	if r.URL.Path == "/proxy.pac" {
		s.servePAC(w, r)
		return
	}
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	q := r.URL.Query()
	count := exportListDefaultCount
	if raw := q.Get("count"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n <= 0 {
			http.Error(w, "count must be a positive integer", http.StatusBadRequest)
			return
		}
		// Above list_size a request clamps to the list instead of erroring:
		// "give me everything you have" is a legitimate ask, spelled count=999999.
		if n > s.listSize {
			n = s.listSize
		}
		count = n
	}
	format := q.Get("format")
	if format == "" {
		format = "txt"
	}
	if format != "txt" && format != "json" && format != "singbox" &&
		format != "clash" && format != "xray" && format != "v2rayn" {
		http.Error(w, "format must be txt, json, singbox, clash, xray or v2rayn", http.StatusBadRequest)
		return
	}
	stable := false
	if raw := strings.ToLower(strings.TrimSpace(q.Get("stable"))); raw != "" {
		switch raw {
		case "1", "true", "yes":
			stable = true
		case "0", "false", "no":
			stable = false
		default:
			http.Error(w, "stable must be 0 or 1", http.StatusBadRequest)
			return
		}
	}
	if format == "singbox" && !stable {
		http.Error(w, "format=singbox requires stable=1", http.StatusBadRequest)
		return
	}
	schema := q.Get("schema")
	if schema != "" && !validExportSchema(schema) {
		http.Error(w, "schema must be http, https, socks4, socks5, vless, trojan, ss, vmess, hy2 or tuic", http.StatusBadRequest)
		return
	}
	if schema == "hysteria2" {
		schema = "hy2"
	}
	country := strings.ToUpper(strings.TrimSpace(q.Get("country")))
	asn := strings.ToLower(strings.TrimSpace(q.Get("asn")))

	snap := s.snap.Load()
	if snap == nil {
		http.Error(w, "list is being built, retry shortly", http.StatusServiceUnavailable)
		return
	}
	rows := snap.list
	if stable {
		rows = snap.stable
	}
	// Filtering is a read-only view of the snapshot, so it cannot change what
	// other consumers in the same refresh window see. Unknown or empty filters
	// are rejected above rather than silently returning nothing.
	if schema != "" || country != "" || asn != "" {
		filtered := make([]*proxy.Proxy, 0, len(rows))
		for _, p := range rows {
			if schema != "" && p.Schema != schema {
				continue
			}
			if country != "" && !strings.EqualFold(p.GetCountry(), country) {
				continue
			}
			if asn != "" && !strings.Contains(strings.ToLower(p.GetASN()), asn) {
				continue
			}
			filtered = append(filtered, p)
		}
		rows = filtered
	}
	if count < len(rows) {
		rows = rows[:count]
	}

	proxy.Stats.ExportRequests.Add(1)
	proxy.Stats.ExportProxiesServed.Add(int64(len(rows)))
	var body []byte
	contentType := "text/plain; charset=utf-8"
	switch format {
	case "singbox":
		out := make([]map[string]any, 0, len(rows))
		for _, p := range rows {
			ob, ok := singBoxOutbound(p)
			if !ok {
				continue
			}
			out = append(out, ob)
		}
		b, err := json.Marshal(out)
		if err != nil {
			http.Error(w, "render singbox: "+err.Error(), http.StatusInternalServerError)
			return
		}
		body = append(b, '\n')
		contentType = "application/json"
	case "clash":
		body = renderClash(rows)
		contentType = "text/yaml; charset=utf-8"
	case "xray":
		out, err := renderXray(rows)
		if err != nil {
			http.Error(w, "render xray: "+err.Error(), http.StatusInternalServerError)
			return
		}
		body = append(out, '\n')
		contentType = "application/json"
	case "v2rayn":
		body = renderV2RayN(rows)
	case "json":
		out := make([]exportEntry, 0, len(rows)) // len 0, not nil: an empty list marshals [] not null
		for _, p := range rows {
			out = append(out, exportEntry{URL: p.URL(), Schema: p.Schema, Host: p.Host, Port: p.Port})
		}
		b, err := json.Marshal(out)
		if err != nil {
			http.Error(w, "render json: "+err.Error(), http.StatusInternalServerError)
			return
		}
		body = append(b, '\n')
		contentType = "application/json"
	default:
		buf := make([]byte, 0, 64*len(rows))
		for _, p := range rows {
			buf = append(buf, p.URL()...)
			buf = append(buf, '\n')
		}
		body = buf
	}
	s.writeListResponse(w, r, contentType, format, stable, body, snap.built)
}

// writeListResponse adds cache validators (ETag/Last-Modified, 304), HEAD,
// gzip and subscription headers on top of the rendered list. The ETag is the
// hash of the exact representation (after gzip when used), so a client that
// revalidates with If-None-Match always agrees with the body it would get.
func (s *exportService) writeListResponse(w http.ResponseWriter, r *http.Request, contentType, format string, stable bool, body []byte, built time.Time) {
	payload := body
	compressed := false
	if len(body) > 0 && acceptsGzip(r.Header.Get("Accept-Encoding")) {
		if gz, err := gzipBytes(body); err == nil {
			payload = gz
			compressed = true
		}
	}
	sum := sha256.Sum256(payload)
	etag := `"` + fmt.Sprintf("%x", sum[:12]) + `"`
	built = built.UTC().Truncate(time.Second)
	h := w.Header()
	h.Set("Content-Type", contentType)
	h.Set("Cache-Control", "no-cache")
	h.Set("ETag", etag)
	if vary := h.Get("Vary"); vary == "" {
		h.Set("Vary", "Accept-Encoding")
	} else if !strings.Contains(vary, "Accept-Encoding") {
		h.Set("Vary", vary+", Accept-Encoding")
	}
	if !built.IsZero() {
		h.Set("Last-Modified", built.Format(http.TimeFormat))
	}
	// Subscription metadata understood by Clash/mihomo-compatible clients.
	hours := s.refreshMinutes / 60
	if hours < 1 {
		hours = 1
	}
	h.Set("Profile-Update-Interval", strconv.Itoa(hours))
	h.Set("Profile-Title", "base64:"+base64.StdEncoding.EncodeToString([]byte(exportProfileTitle)))
	name := "protator-" + format
	if stable {
		name += "-stable"
	}
	h.Set("Content-Disposition", `inline; filename="`+name+`.txt"`)
	if compressed {
		h.Set("Content-Encoding", "gzip")
	}
	if listNotModified(r, etag, built) {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	if r.Method == http.MethodHead {
		if compressed || len(payload) == 0 {
			h.Set("Content-Length", strconv.Itoa(len(payload)))
		}
		w.WriteHeader(http.StatusOK)
		return
	}
	_, _ = w.Write(payload)
}

func acceptsGzip(header string) bool {
	for _, part := range strings.Split(header, ",") {
		token := strings.TrimSpace(part)
		if token == "" {
			continue
		}
		encoding, params, _ := strings.Cut(token, ";")
		if !strings.EqualFold(strings.TrimSpace(encoding), "gzip") {
			continue
		}
		for _, param := range strings.Split(params, ";") {
			k, v, ok := strings.Cut(strings.TrimSpace(param), "=")
			if !ok || !strings.EqualFold(strings.TrimSpace(k), "q") {
				continue
			}
			if q, err := strconv.ParseFloat(strings.TrimSpace(v), 64); err == nil && q <= 0 {
				return false
			}
		}
		return true
	}
	return false
}

func gzipBytes(body []byte) ([]byte, error) {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write(body); err != nil {
		_ = zw.Close()
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func listNotModified(r *http.Request, etag string, built time.Time) bool {
	if inm := strings.TrimSpace(r.Header.Get("If-None-Match")); inm != "" {
		for _, candidate := range strings.Split(inm, ",") {
			candidate = strings.TrimSpace(candidate)
			if candidate == "*" || candidate == etag {
				return true
			}
		}
		return false
	}
	if built.IsZero() {
		return false
	}
	if ims := strings.TrimSpace(r.Header.Get("If-Modified-Since")); ims != "" {
		t, err := http.ParseTime(ims)
		if err == nil && !built.After(t) {
			return true
		}
	}
	return false
}

// servePAC answers GET /proxy.pac with a proxy auto-config script pointing
// browsers at this instance's forward HTTP proxy.
func (s *exportService) servePAC(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", http.MethodGet+", "+http.MethodHead)
		http.Error(w, "PAC answers GET and HEAD only", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "application/x-ns-proxy-autoconfig")
	w.Header().Set("Cache-Control", "no-store")
	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return
	}
	_, _ = fmt.Fprintf(w, "function FindProxyForURL(url, host) {\n  return \"PROXY %s; DIRECT\";\n}\n", s.pacProxyFor(r))
}

func (s *exportService) pacProxyFor(r *http.Request) string {
	if s.pacProxy != "" && safeHostPort(s.pacProxy) {
		return s.pacProxy
	}
	listen := strings.TrimSpace(s.proxyListen)
	if listen == "" {
		listen = "127.0.0.1:8888"
	}
	host, port, err := net.SplitHostPort(listen)
	if err != nil || port == "" {
		host, port = "127.0.0.1", "8888"
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		// A client-supplied Host is only trusted on an open listener. When a
		// token protects the export, an unauthenticated request can claim any
		// Host value and get it embedded in the PAC; require an explicit
		// export.pac_proxy for that deployment instead.
		if rh := r.Host; rh != "" && s.token == "" {
			if h, _, err := net.SplitHostPort(rh); err == nil {
				host = h
			} else {
				host = rh
			}
		}
		if host == "" || host == "0.0.0.0" || host == "::" {
			host = "127.0.0.1"
		}
	}
	addr := net.JoinHostPort(strings.Trim(host, "[]"), port)
	if !safeHostPort(addr) {
		return "127.0.0.1:8888"
	}
	return addr
}

// safeHostPort keeps the generated PAC script free of quotes/control bytes.
func safeHostPort(s string) bool {
	if s == "" || len(s) > 255 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') || c == '.' || c == '-' || c == ':' ||
			c == '[' || c == ']'
		if !ok {
			return false
		}
	}
	return true
}

// wrapExportTLS wraps the export listener in TLS when a cert/key pair is
// configured. Both files are required together; the certificate is loaded
// with the same loader the HTTPS front uses, so expiry/error handling matches.
func wrapExportTLS(certFile, keyFile string, ln net.Listener) (net.Listener, error) {
	if certFile == "" || keyFile == "" {
		return nil, fmt.Errorf("export.tls_cert_file and export.tls_key_file must be set together")
	}
	cert, err := proxy.LoadOrCreateTLS(certFile, keyFile)
	if err != nil {
		return nil, err
	}
	return tls.NewListener(ln, &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
	}), nil
}

// warnExportExposure is warnAdminExposure's sibling: the admin token warning
// exists because the page edits files, this one because the endpoint gives
// away live proxies to anyone who can reach the port. Loopback default keeps
// a fresh deployment safe; firewalled distribution hosts are legitimate.
func warnExportExposure(addr string) {
	if addr == "" || loopbackAddr(addr) {
		return
	}
	log.Printf("export: WARNING %s is not a loopback address — the list service hands "+
		"live proxies to anyone who can reach the port; keep it firewalled or on loopback", addr)
}

// exportRefreshInterval is the export beat's staleness yardstick: the list
// refresh period, or 0 when the service is disabled — nothing will ever move
// that beat, so /health gives no verdict for it.
func exportRefreshInterval(cfg *proxy.Config) time.Duration {
	if !cfg.Export.Enabled {
		return 0
	}
	return time.Duration(cfg.Export.RefreshMinutes) * time.Minute
}
