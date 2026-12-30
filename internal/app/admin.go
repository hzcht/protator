package app

import (
	"context"
	"crypto/tls"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/hzcht/protator/proxy"
	"golang.org/x/net/websocket"
)

// peekConn replays bytes that were read while deciding what a connection was.
// The admin listener uses it to inspect the first byte of every connection
// without consuming it.
type peekConn struct {
	net.Conn
	buf []byte
	off int
}

// Read replays the sniffed prefix first, then reads from the real connection.
func (c *peekConn) Read(p []byte) (int, error) {
	if c.off < len(c.buf) {
		n := copy(p, c.buf[c.off:])
		c.off += n
		return n, nil
	}
	return c.Conn.Read(p)
}

// mixedListener answers HTTP and HTTPS on the same port. It reads the first
// byte of every accepted connection: 0x16 is a TLS handshake record, anything
// else is a plaintext HTTP request line.
//
// This exists because a plaintext listener behind an https:// URL fails with
// ERR_SSL_RECORD_TOO_LONG / ERR_SSL_WRONG_VERSION_NUMBER: the browser sends a
// TLS ClientHello, the server answers with HTTP, and the record boundaries no
// longer line up. Handing net/http either the raw connection or a *tls.Conn
// keeps a single http.Server for both, since net/http does the handshake and
// fills in r.TLS whenever the connection it is given is a *tls.Conn.
type mixedListener struct {
	net.Listener
	tlsConfig *tls.Config
	// mu guards closed and sniffing: connections parked in the first-byte
	// sniff are tracked so Close can wake them instead of waiting out
	// sniffTimeout during shutdown.
	mu        sync.Mutex
	closed    bool
	sniffing  map[net.Conn]struct{}
	acceptOne sync.Once
	closeOne  sync.Once
	ready     chan net.Conn
	acceptErr chan error
	done      chan struct{}
}

// sniffTimeout bounds how long a connection may sit without sending its first
// byte before it is dropped.
const sniffTimeout = 5 * time.Second

// Close stops the listener and aborts any Accept calls waiting for a first
// byte, so server shutdown is not delayed by a silent client.
func (l *mixedListener) Close() error {
	l.closeOne.Do(func() {
		l.mu.Lock()
		l.closed = true
		pending := make([]net.Conn, 0, len(l.sniffing))
		for c := range l.sniffing {
			pending = append(pending, c)
		}
		l.mu.Unlock()
		close(l.done)
		for _, c := range pending {
			_ = c.Close()
		}
	})
	return l.Listener.Close()
}

func (l *mixedListener) register(c net.Conn) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return false
	}
	if l.sniffing == nil {
		l.sniffing = make(map[net.Conn]struct{})
	}
	l.sniffing[c] = struct{}{}
	return true
}

func (l *mixedListener) unregister(c net.Conn) {
	l.mu.Lock()
	delete(l.sniffing, c)
	l.mu.Unlock()
}

// startPump launches one accept pump that sniffs connections concurrently, so
// a single silent client cannot stall the accept loop for sniffTimeout.
func (l *mixedListener) startPump() {
	l.acceptOne.Do(func() {
		go l.pump()
	})
}

func (l *mixedListener) pump() {
	defer proxy.RecoverPanic("admin: mixed accept pump")
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			select {
			case l.acceptErr <- err:
			case <-l.done:
			}
			return
		}
		if !l.register(c) {
			_ = c.Close()
			select {
			case l.acceptErr <- net.ErrClosed:
			case <-l.done:
			}
			return
		}
		go l.sniff(c)
	}
}

// sniff reads the first byte to decide plain HTTP vs TLS and hands the
// wrapped connection to Accept. A failed or stalled sniff drops the conn
// without blocking any other.
func (l *mixedListener) sniff(c net.Conn) {
	defer l.unregister(c)
	pc := &peekConn{Conn: c}
	_ = c.SetReadDeadline(time.Now().Add(sniffTimeout))
	var b [1]byte
	if _, err := io.ReadFull(pc, b[:]); err != nil {
		_ = c.Close()
		return
	}
	_ = c.SetReadDeadline(time.Time{})
	pc.buf = b[:]
	pc.off = 0
	var out net.Conn = pc
	if b[0] == 0x16 { // TLS handshake record
		out = tls.Server(pc, l.tlsConfig)
	}
	select {
	case l.ready <- out:
	case <-l.done:
		_ = c.Close()
	}
}

// Accept returns the next sniffed connection. Sniffing runs off the accept
// loop so one silent client cannot stall other connections.
func (l *mixedListener) Accept() (net.Conn, error) {
	l.startPump()
	select {
	case c := <-l.ready:
		return c, nil
	case err := <-l.acceptErr:
		return nil, err
	case <-l.done:
		return nil, net.ErrClosed
	}
}

// listenMixed binds addr and, when tlsConfig is non-nil, wraps it so the same
// port answers HTTP and HTTPS.
func listenMixed(addr string, tlsConfig *tls.Config) (net.Listener, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	if tlsConfig == nil {
		return ln, nil
	}
	return &mixedListener{
		Listener:  ln,
		tlsConfig: tlsConfig,
		ready:     make(chan net.Conn),
		acceptErr: make(chan error, 1),
		done:      make(chan struct{}),
	}, nil
}

// newAdminServer builds the admin listener. ErrorLog goes through the shared
// noise dampener — the mixed port takes TLS handshakes (and the failures that
// come with untrusted self-signed certs, scanners, plain-HTTP mistakes), and
// without it every failed handshake lands raw in stderr.
//
// IdleTimeout is set because ReadHeaderTimeout alone leaves an idle keep-alive
// connection (and its goroutine) parked indefinitely. ReadTimeout and
// WriteTimeout are deliberately NOT set: the /ws handler hijacks the
// connection and golang.org/x/net/websocket does not clear the deadline off it,
// so either one would cut a live WebSocket after its timeout. The WebSocket
// manages its own deadline instead (see handleWebSocket).
func newAdminServer(a *admin, logNoise *log.Logger) *http.Server {
	return &http.Server{
		Handler:           a.routes(),
		ErrorLog:          logNoise,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
}

// routes builds the admin HTTP surface. Split out of startAdminServer so tests
// can exercise the exact same handlers.
//
// The token gate (requireAdminToken) covers everything that carries live
// data, except /health and /ready: those are supervisor probes that must keep
// answering when no human can authenticate, and they reveal nothing the
// process does not already treat as public by serving traffic.
// Deliberately public too: / serves the static shell and /static/* the CSS/JS
// — they carry no live data, and a browser cannot attach a token to a
// subresource, so gating them would break the page exactly when the token is
// set. The token prompt lives in that JS.
//
// Mutating methods pass limitMutating after the token check: a fixed per-IP
// budget (server.admin_rate_per_minute) and a 64 KiB request body cap. Reads
// keep polling without consuming the budget.
//
// When no token is configured (the default), mutating methods additionally
// pass requireSameOrigin: a simple cross-site POST (no preflight, no cookies
// needed) can hit every state-changing endpoint from any page the operator
// visits, and DNS rebinding gets the reads too. Browsers send
// Sec-Fetch-Site/Origin on these requests; a same-origin browser page passes,
// curl and scripts (no Origin, no Sec-Fetch-Site) pass, cross-site pages do not.
func (a *admin) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", a.handleIndex)
	mux.HandleFunc("/health", a.handleHealth)
	mux.HandleFunc("/ready", a.handleReady)
	mux.HandleFunc("/api/metrics", a.requireAdminToken(a.handleMetrics))
	mux.HandleFunc("/api/logs", a.requireAdminToken(a.handleLogs))
	mux.HandleFunc("/api/config", a.requireAdminToken(a.handleConfig))
	mux.HandleFunc("/api/config/reload", a.requireAdminToken(a.limitMutating(a.handleConfigReload)))
	mux.HandleFunc("/api/sources", a.requireAdminToken(a.handleSources))
	mux.HandleFunc("/api/sources/cooldown", a.requireAdminToken(a.limitMutating(a.handleSourceResetCooldown)))
	mux.HandleFunc("/api/collector/wake", a.requireAdminToken(a.limitMutating(a.handleCollectorWake)))
	mux.HandleFunc("/api/shutdown", a.requireAdminToken(a.limitMutating(a.handleShutdown)))
	mux.HandleFunc("/api/sites", a.requireAdminToken(a.limitMutating(a.handleSites)))
	mux.HandleFunc("/api/proxies", a.requireAdminToken(a.handleProxies))
	mux.HandleFunc("/api/proxies/revalidate", a.requireAdminToken(a.limitMutating(a.handleProxiesRevalidate)))
	mux.HandleFunc("/api/proxies/drop", a.requireAdminToken(a.limitMutating(a.handleProxiesDrop)))
	mux.HandleFunc("/api/stats/history", a.requireAdminToken(a.handleStatsHistory))
	// The WebSocket carries the same live inventory as /api/proxies, so it
	// goes through the same gate. The check runs on the HTTP upgrade request
	// before the hijack: the page appends ?token= to the WS URL (admin.js),
	// and a rejected handshake never becomes a socket.
	mux.Handle("/ws", a.requireAdminTokenWS(websocket.Handler(a.handleWebSocket)))
	// pprof, behind the same token: profiling the live process is a routine
	// debugging step, and an admin listener that cannot answer it sends the
	// developer back to SSH into a production box.
	for path, handler := range pprofHandlers {
		mux.HandleFunc(path, a.requireAdminToken(handler))
	}
	mux.HandleFunc("/static/admin.css", a.handleCSS)
	mux.HandleFunc("/static/admin.js", a.handleJS)
	return a.requireSameOrigin(mux)
}

// requireSameOrigin rejects browser requests that carry a cross-site
// Sec-Fetch-Site or an Origin pointing at another host, on mutating methods
// only. It is the CSRF/DNS-rebinding net that runs when admin_token is empty
// (with a token, the Authorization header already forces a preflight for
// cross-site XHR). Non-browser clients send neither header and pass.
func (a *admin) requireSameOrigin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
			if sfs := r.Header.Get("Sec-Fetch-Site"); sfs != "" && sfs != "same-origin" && sfs != "none" {
				writeError(w, http.StatusForbidden, "cross-site request rejected")
				return
			}
			if origin := r.Header.Get("Origin"); origin != "" {
				u, err := url.Parse(origin)
				scheme := "http"
				if r.TLS != nil {
					scheme = "https"
				}
				if err != nil || u.Host == "" || !sameHost(u.Scheme, u.Host, scheme, r.Host) {
					writeError(w, http.StatusForbidden, "cross-origin request rejected")
					return
				}
			}
		}
		next.ServeHTTP(w, r)
	})
}

// sameHost compares the authority of an Origin against the request Host,
// ports included: the same hostname on another port is another server and must
// not pass the no-token CSRF net. A port omitted on either side means the
// scheme's default (80 for http, 443 for https), so "host" and "host:443" over
// HTTPS still match.
func sameHost(originScheme, originHost, requestScheme, requestHost string) bool {
	oh, op := splitHostDefault(originHost, originScheme)
	rh, rp := splitHostDefault(requestHost, requestScheme)
	return strings.EqualFold(oh, rh) && op == rp
}

func splitHostDefault(hostport, scheme string) (string, string) {
	if h, p, err := net.SplitHostPort(hostport); err == nil {
		return h, p
	}
	if scheme == "https" {
		return hostport, "443"
	}
	return hostport, "80"
}

// startAdminServer exposes the local admin UI and JSON metrics on
// cfg.Server.AdminListen (empty = disabled). One port answers both HTTP and
// HTTPS: the first byte of each connection decides, so the page can be opened
// with either scheme without a port mismatch.
//
//	GET  /              admin UI (live proxies, per-source stats, sites editor)
//	GET  /health        full state: queue counts, heartbeats, metrics, goroutines
//	GET  /ready         200 only while the queue has *proven* proxies, 503 otherwise
//	GET  /api/metrics   counters + per-second rates + gauges (?format=text for Prometheus)
//	GET  /api/logs      in-memory tail of one log category (?category=collector|checker|serve|system)
//	GET  /api/config    effective config (secrets redacted)
//	GET  /api/sources   per-source telemetry
//	GET/POST/DELETE /api/sites  read and edit sites.txt in place (atomic + .bak)
//	GET  /api/proxies   live proxies; ?scope=hot|served|checked|all&format=text|csv|jsonl
//	POST /api/proxies/revalidate  force a re-check of the given proxies
//	POST /api/proxies/drop        remove the given proxies from the live queue now
//	POST /api/sources/cooldown     clear a source's failure cooldown
//	POST /api/collector/wake       force a collector cycle now
//	POST /api/shutdown             graceful process shutdown (drain + save)
//
// Everything but /health and /ready requires server.admin_token when that is
// set. It carries no proxy traffic; bind it to 127.0.0.1 unless the machine is
// firewalled.
func startAdminServer(ctx context.Context, cfg *proxy.Config, bucket *proxy.Bucket, pool *proxy.CandidatePool, collector *proxy.Collector, checker *proxy.Checker, debug *proxy.DebugProxies, sink *fileLogSink, beats *beats, workers *checkerWorkers, wake chan<- struct{}, candidates <-chan proxy.Candidate, logNoise *log.Logger, procCancel func(), wg *sync.WaitGroup) {
	if cfg.Server.AdminListen == "" {
		return
	}
	warnAdminExposure(cfg.Server.AdminListen, cfg.Server.AdminToken)

	cert, err := proxy.LoadOrCreateTLS(cfg.Server.TLSCertFile, cfg.Server.TLSKeyFile)
	var tlsConfig *tls.Config
	var certNotAfter time.Time
	certKnown := false
	if err != nil {
		// A broken cert pair must not cost the operator the metrics endpoint.
		log.Printf("admin: TLS unavailable (%v); serving plain HTTP only", err)
	} else {
		certNotAfter, certKnown = proxy.CertNotAfter(cert)
		tlsConfig = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	}

	a := &admin{
		cfg: cfg, bucket: bucket, pool: pool, collector: collector, checker: checker,
		debug: debug, sink: sink, beats: beats, workers: workers, wakeCollector: wake,
		candidates: candidates, ctx: ctx, started: time.Now(), cfgPath: cfg.Path(),
		tlsConfigured: tlsConfig != nil,
		certNotAfter:  certNotAfter,
		certKnown:     certKnown,
		ws:            newWSHub(),
		procCancel:    procCancel,
	}
	a.cfgPtr.Store(cfg)

	ln, err := listenMixed(cfg.Server.AdminListen, tlsConfig)
	if err != nil {
		log.Fatalf("admin: %v", err)
	}

	srv := newAdminServer(a, logNoise)
	// Wire bucket changes to WebSocket broadcasts. The subscriber callback
	// only records add-side URLs and flags a pending change: it runs inline
	// on the mutation path (every checker add, every revalidation drop,
	// every serving-path eviction), where a delta computation — scan, diff,
	// JSON marshal — must not run per mutation. startWSNotifier coalesces
	// the flags into at most one broadcast per tick, choosing between an
	// incremental apply and a full heal (P3).
	a.subscribeBucket(bucket)
	wg.Add(1)
	go func() {
		defer wg.Done()
		a.startWSNotifier(ctx)
	}()
	a.startStatsRecorder(ctx) // start 24h stats history recorder
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer proxy.RecoverPanic("admin: listener")
		log.Printf("admin: ui + health on %s (http and https)", ln.Addr())
		// Runtime accept failure must not exit: log.Fatalf would skip main's
		// defers and lose the unsaved queue. The bind above is already fatal.
		if err := srv.Serve(ln); err != nil && err != http.ErrServerClosed {
			log.Printf("admin: serve stopped on %s: %v", ln.Addr(), err)
		}
	}()
	wg.Add(1)
	go func() { // #nosec G118 -- shutdown must outlive the request-scoped context.
		defer wg.Done()
		defer proxy.RecoverPanic("admin: shutdown")
		<-ctx.Done()
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
	}()
}
