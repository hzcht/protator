package app

import (
	"context"
	"crypto/tls"
	"log"
	"net"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/elazarl/goproxy"
	"protator/proxy"
)

// startServers launches the HTTP, HTTPS and (optionally) SOCKS5 forward
// proxies. A listener that fails to bind is fatal. It returns a shutdown
// function for the graceful drain: SOCKS stops accepting immediately, then
// every http server drains in-flight requests up to the ctx deadline.
func startServers(ctx context.Context, cfg *proxy.Config, bucket *proxy.Bucket, fwd *proxy.ForwardDialer, logNoise *log.Logger) func(context.Context) {
	warnFrontExposure(cfg)
	var servers []*http.Server
	servers = append(servers, startHTTPServer(cfg, fwd, logNoise))
	servers = append(servers, startHTTPSServer(cfg, fwd, logNoise))

	var socks *proxy.Socks5Server
	if cfg.Socks5.Enabled {
		socks = proxy.NewSocks5Server(cfg, fwd)
		// Bind synchronously so a bind failure is fatal before the "all
		// listeners ready" line, exactly like the HTTP fronts.
		if err := socks.Listen(); err != nil {
			log.Fatalf("socks5: cannot listen on %s: %v", cfg.Socks5.Listen, err)
		}
		// Accept errors inside Serve are logged and retried; a panic here
		// must not exit without running main's deferred saves.
		go func() {
			defer proxy.RecoverPanic("socks5: listener")
			log.Printf("socks5: proxy listening on %s", cfg.Socks5.Listen)
			if err := socks.Serve(ctx); err != nil {
				log.Printf("socks5: serve stopped on %s: %v", cfg.Socks5.Listen, err)
			}
		}()
	}

	log.Printf("all listeners ready: http=%s https=%s socks5=%s (queue=%d)",
		cfg.Server.Listen, cfg.Server.ListenHTTPS, cfg.Socks5.Listen, bucket.Len())

	return func(cctx context.Context) {
		if socks != nil {
			if err := socks.Close(); err != nil {
				log.Printf("socks5: shutdown: %v", err)
			}
		}
		for _, srv := range servers {
			if err := srv.Shutdown(cctx); err != nil {
				log.Printf("http: shutdown: %v", err)
			}
		}
	}
}

// newForwardProxyServer builds the shared HTTP/TLS server shape. Both fronts
// use the same goproxy handler and timeouts; only the bind address and the
// TLS config differ.
func newForwardProxyServer(cfg *proxy.Config, fwd *proxy.ForwardDialer, logNoise *log.Logger, addr string, tlsConfig *tls.Config) *http.Server {
	handler := http.Handler(buildGoproxy(cfg, fwd, logNoise))
	users, err := proxy.ProxyAuthMap(cfg.Server.ProxyAuth)
	switch {
	case err != nil:
		// Config validation rejects this before the daemon starts; a hand-built
		// Config must fail closed, never silently become an open proxy.
		log.Printf("http: proxy_auth invalid (%v); refusing proxy requests", err)
		handler = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, "proxy auth misconfigured", http.StatusInternalServerError)
		})
	case len(users) > 0:
		handler = requireProxyAuth(users, handler)
	}
	// Per-client-IP serving limiter (opt-in via client_rate_limit_per_min).
	handler = proxy.RateLimitHTTP(proxy.NewRateLimiter(cfg.Server.ClientRateLimitPerMin), handler)
	srv := &http.Server{
		Addr:              addr,
		Handler:           handler,
		TLSConfig:         tlsConfig,
		ErrorLog:          logNoise,
		ReadTimeout:       cfg.Server.ReadTimeout.Duration,
		ReadHeaderTimeout: 30 * time.Second,
		WriteTimeout:      cfg.Server.WriteTimeout.Duration,
		IdleTimeout:       cfg.Server.IdleTimeout.Duration,
	}
	srv.SetKeepAlivesEnabled(cfg.Server.KeepAlives)
	return srv
}

// requireProxyAuth guards the HTTP and HTTPS fronts (absolute-URI requests and
// CONNECT) with Proxy-Authorization: Basic. The header is consumed here and
// removed before goproxy sees the request, so it can never leak to a target.
func requireProxyAuth(users map[string]string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, pass, ok := proxy.ParseProxyBasicAuth(r.Header.Get("Proxy-Authorization"))
		if !ok || !proxy.ProxyAuthAllowed(users, user, pass) {
			proxy.Stats.FrontAuthFailures.Add(1)
			w.Header().Set("Proxy-Authenticate", `Basic realm="protator"`)
			w.Header().Set("Connection", "close")
			http.Error(w, "Proxy Authentication Required", http.StatusProxyAuthRequired)
			return
		}
		r.Header.Del("Proxy-Authorization")
		next.ServeHTTP(w, r)
	})
}

// bindForwardProxy binds synchronously (a failed bind is fatal) and serves in
// the background. Splitting the two means a *runtime* accept failure no longer
// calls log.Fatalf: log.Fatalf would exit without running main's defers, so
// saveQueue, pool.Close and CloseGoodWriters would all be skipped and the last
// queue change lost from disk.
func bindForwardProxy(srv *http.Server, ln net.Listener, name, addr string, tlsConfig *tls.Config) {
	if tlsConfig != nil {
		// NextProtos explicitly: ListenAndServeTLS used to configure HTTP/2 +
		// ALPN for us, and Serve does not - with TLSConfig.NextProtos empty the
		// shouldConfigureHTTP2_Serve check fails, so the front would stop
		// advertising ALPN and never negotiate h2.
		srv.TLSConfig.NextProtos = []string{"http/1.1"}
		ln = tls.NewListener(ln, srv.TLSConfig)
	}
	log.Printf("%s: proxy listening on %s", name, addr)
	go serveListener(srv, ln, name, addr)
}

// startHTTPServer launches the plaintext forward proxy (upstream: CONNECT
// tunnels and absolute-URI requests).
func startHTTPServer(cfg *proxy.Config, fwd *proxy.ForwardDialer, logNoise *log.Logger) *http.Server {
	srv := newForwardProxyServer(cfg, fwd, logNoise, cfg.Server.Listen, nil)
	ln, err := net.Listen("tcp", cfg.Server.Listen)
	if err != nil {
		log.Fatalf("http: listen %s: %v", cfg.Server.Listen, err)
	}
	bindForwardProxy(srv, ln, "http", cfg.Server.Listen, nil)
	return srv
}

// serveListener runs an accept loop that logs failures instead of exiting.
// Bind errors are fatal and happen before this is called; everything after
// that is a runtime condition (descriptor exhaustion, a listener closed
// unexpectedly) and must not take the process down with an unsaved queue.
// Logged before Serve is called rather than inside the goroutine, so the
// "all listeners ready" summary in startServers cannot print first and make
// the startup banner lie about what is listening.
func serveListener(srv *http.Server, ln net.Listener, name, addr string) {
	// Bare goroutine per the wiring above: net/http recovers its own
	// per-connection panics, but nothing recovers this frame itself.
	defer proxy.RecoverPanic(name + ": listener")
	if err := srv.Serve(ln); err != nil && err != http.ErrServerClosed {
		log.Printf("%s: serve stopped on %s: %v", name, addr, err)
	}
}

// startHTTPSServer launches the TLS forward proxy with the loaded (or
// generated, in-memory, self-signed) cert from proxy.LoadOrCreateTLS.
func startHTTPSServer(cfg *proxy.Config, fwd *proxy.ForwardDialer, logNoise *log.Logger) *http.Server {
	cert, err := proxy.LoadOrCreateTLS(cfg.Server.TLSCertFile, cfg.Server.TLSKeyFile)
	if err != nil {
		log.Fatalf("tls:  %v", err)
	}
	// An expired pair fails every https:// upstream dial with a TLS error that
	// reads exactly like proxy death. Shout while there is still time to
	// regenerate (delete the pair, or point at a new one) instead.
	if exp, ok := proxy.CertNotAfter(cert); ok {
		left := time.Until(exp)
		if left <= 0 {
			log.Printf("tls:  CRITICAL certificate expired %s ago; https:// upstream dials will fail", -left)
		} else {
			log.Printf("tls:  certificate expires in %s", left.Round(24*time.Hour))
			if left < proxy.CertWarnDays {
				log.Printf("tls:  WARNING certificate expires in %s; regenerate before it lapses", left.Round(24*time.Hour))
			}
		}
	}
	tlsConfig := &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
	}
	srv := newForwardProxyServer(cfg, fwd, logNoise, cfg.Server.ListenHTTPS, tlsConfig)
	// Same split as the plaintext front: bind synchronously (fatal on failure),
	// then serve with a loop that logs runtime errors instead of exiting.
	ln, err := net.Listen("tcp", cfg.Server.ListenHTTPS)
	if err != nil {
		log.Fatalf("https: listen %s: %v", cfg.Server.ListenHTTPS, err)
	}
	bindForwardProxy(srv, ln, "https", cfg.Server.ListenHTTPS, tlsConfig)
	return srv
}

func buildGoproxy(cfg *proxy.Config, fwd *proxy.ForwardDialer, noise *log.Logger) *goproxy.ProxyHttpServer {
	gop := goproxy.NewProxyHttpServer()
	gop.Verbose = cfg.Server.Verbose
	gop.Logger = noise

	for _, pat := range cfg.Server.BlockConnect {
		re, err := regexp.Compile(pat)
		if err != nil {
			log.Printf("config: bad block_connect regex %q: %v", pat, err)
			continue
		}
		gop.OnRequest(goproxy.ReqHostMatches(re)).HandleConnect(goproxy.AlwaysReject)
	}

	for _, host := range cfg.Server.WasteHosts {
		gop.OnRequest(goproxy.DstHostIs(host)).DoFunc(wasteResponse)
		gop.OnRequest(goproxy.DstHostIs(host + ":443")).DoFunc(wasteResponse)
	}

	for _, suf := range cfg.Server.BlockURLSuffix {
		re, err := regexp.Compile(regexp.QuoteMeta(suf) + `$`)
		if err != nil {
			continue
		}
		gop.OnRequest(goproxy.UrlMatches(re)).DoFunc(wasteResponse)
	}

	gop.Tr = fwd.NewTransport()
	gop.ConnectDial = fwd.Dial

	// Request-level failover transport (response-time health, interstitial
	// block detection, total per-request deadline) plus session stickiness.
	// goproxy's Tr field is a concrete *http.Transport, so the resilience
	// layer is injected per request through ProxyCtx.RoundTripper.
	rt := &ctxRoundTripper{rt: proxy.NewProxyTransport(cfg, fwd)}
	gop.OnRequest().DoFunc(func(r *http.Request, ctx *goproxy.ProxyCtx) (*http.Request, *http.Response) {
		if r.Method == "CONNECT" {
			return r, nil // tunnels are already sticky per connection
		}
		if fwd.TargetDenied(r.URL.Host) {
			proxy.Stats.DestinationDenied.Add(1)
			return r, goproxy.NewResponse(r, goproxy.ContentTypeText, http.StatusForbidden, "destination denied")
		}
		ctx.RoundTripper = rt
		kctx := r.Context()
		if key := cfg.Server.PinKey(r.RemoteAddr); key != "" {
			kctx = proxy.WithConnKey(kctx, key)
		}
		if sess := stickySession(r.Header); sess != "" {
			kctx = proxy.WithSessionKey(kctx, "s="+sess)
		}
		stripControlHeaders(r.Header)
		return r.WithContext(kctx), nil
	})

	// Supervised CONNECT tunnels: request-level failover for HTTPS too. The
	// default ConnectDial path only gets dial-time retries — a proxy that
	// answers CONNECT and then blackholes the tunnel stays invisible to health
	// accounting. Registered after the block_connect rules so blocked hosts are
	// rejected first (handlers are chained first-match-wins).
	gop.OnRequest().HijackConnect(func(req *http.Request, client net.Conn, _ *goproxy.ProxyCtx) {
		host := req.URL.Host
		if host == "" {
			host = req.Host
		}
		// Pin the whole client connection to one upstream, as the config
		// promises ("the ConnKey pin then holds a single upstream for the
		// whole page"). The non-CONNECT DoFunc above skips CONNECT before it
		// reaches WithConnKey, so without this every host on one browser
		// connection got a different exit IP and PinPool stayed empty for
		// HTTPS traffic.
		ctx := req.Context()
		if key := cfg.Server.PinKey(req.RemoteAddr); key != "" {
			ctx = proxy.WithConnKey(ctx, key)
		}
		// A CONNECT request does carry headers (Proxy-Authorization always),
		// so a client that bothers to send the session header gets true
		// session stickiness for HTTPS too. Browsers cannot: the header would
		// have to travel inside the tunnel. For them serve_pin_by = "client"
		// is the only way to hold one exit IP.
		if sess := stickySession(req.Header); sess != "" {
			ctx = proxy.WithSessionKey(ctx, "s="+sess)
		}
		stripControlHeaders(req.Header)
		_ = fwd.ServeConnect(ctx, client, "tcp", host)
	})
	return gop
}

// stickyHeaderNames are the accepted spellings of the session header, in
// priority order. The X-Proxy-* spelling reads as the family the other control
// headers use; the older one stays supported because the docs and the admin
// page taught it.
var stickyHeaderNames = []string{"X-Sticky-Session", "X-Proxy-Session"}

// stickySessionIDMax bounds a client-supplied session id. The value becomes a
// map key in PinPool, and an empty session id is indistinguishable from "no
// header" — both would be wrong to accept.
const stickySessionIDMax = 64

// stickySession returns the session id from whichever spelling the client
// used, truncated to a sane length.
func stickySession(h http.Header) string {
	for _, name := range stickyHeaderNames {
		v := h.Get(name)
		if v == "" {
			continue
		}
		if len(v) > stickySessionIDMax {
			v = v[:stickySessionIDMax]
		}
		return v
	}
	return ""
}

// stripControlHeaders removes every X-Proxy-* header from an incoming request.
// They are addressed to this proxy; one that reaches the target would name the
// tool and the session it belongs to in the target's own logs.
func stripControlHeaders(h http.Header) {
	for k := range h {
		if len(k) > len("X-Proxy-") && strings.EqualFold(k[:len("X-Proxy-")], "X-Proxy-") {
			h.Del(k)
		}
	}
}

// ctxRoundTripper adapts the http.RoundTripper contract to goproxy's
// ProxyCtx.RoundTripper interface.
type ctxRoundTripper struct{ rt http.RoundTripper }

// RoundTrip implements goproxy's round-tripper hook by delegating to the
// underlying transport; goproxy's ctx is not needed for the call.
func (a *ctxRoundTripper) RoundTrip(req *http.Request, _ *goproxy.ProxyCtx) (*http.Response, error) {
	return a.rt.RoundTrip(req)
}

// wasteResponse short-circuits requests to tracking/asset hosts.
func wasteResponse(r *http.Request, ctx *goproxy.ProxyCtx) (*http.Request, *http.Response) {
	return r, goproxy.NewResponse(r, goproxy.ContentTypeText, http.StatusOK, "Waste")
}
