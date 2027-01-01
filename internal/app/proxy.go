// Command protator: transit proxy collector + rotating forward proxy
// (HTTP/HTTPS/SOCKS5). Data flow: collector and startup re-validation emit
// proxies -> checker validates -> live queue (bucket) serves client dials.
package app

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"github.com/hzcht/protator/internal/logx"
	"github.com/hzcht/protator/proxy"
)

// warnNestedLayout catches the stale-duplicate layout: running the binary from
// cmd/protator/ instead of the repository root resolves config/ and data/ inside the
// subdirectory, so the service silently reads old files. A .git in the current
// directory means the expected root; a .git only in an ancestor means a
// subdirectory of a checkout.
func warnNestedLayout() {
	cwd, err := os.Getwd()
	if err != nil {
		return
	}
	if msg := nestedLayoutWarning(cwd); msg != "" {
		log.Print(msg)
	}
}

func nestedLayoutWarning(cwd string) string {
	if _, err := os.Stat(filepath.Join(cwd, ".git")); err == nil {
		return ""
	}
	for dir := filepath.Dir(cwd); ; dir = filepath.Dir(dir) {
		if _, err := os.Stat(filepath.Join(dir, ".git")); err == nil {
			return fmt.Sprintf(
				"config: WARNING: running from %s, a subdirectory of a git checkout; config/data paths resolve here, not at the repository root",
				cwd)
		}
		if parent := filepath.Dir(dir); parent == dir {
			return ""
		}
	}
}

type runOptions struct {
	config      string
	checkOnly   bool
	showVersion bool
	debug       bool
	action      cliAction
	adminURL    string
	token       string
}

// parseRunOptions parses the command line into runOptions. It uses a private
// FlagSet so tests can drive it without touching the global flag.CommandLine
// (and so two runs in one process would not registry-conflict). Parse errors
// keep the standard command-line behaviour: usage on stderr, exit 2.
func parseRunOptions(args []string) runOptions {
	fs := flag.NewFlagSet("protator", flag.ExitOnError)
	cfgPath := fs.String("config", "config/config.toml", "path to TOML config")
	checkOnly := fs.Bool("check", false, "validate config and required files, then exit")
	showVersion := fs.Bool("version", false, "print the build version and exit")
	debugLog := fs.Bool("debug", false, "verbose per-site/per-candidate/per-dial logging")
	status := fs.Bool("status", false, "print running instance health (admin API) and exit")
	sources := fs.Bool("sources", false, "list sources from the running instance and exit")
	reload := fs.Bool("reload", false, "hot-reload the running instance config and exit")
	adminURL := fs.String("admin-url", "", "admin base URL for CLI actions (default from admin_listen)")
	token := fs.String("token", "", "admin token for CLI actions (default from server.admin_token)")
	_ = fs.Parse(args)
	action := cliNone
	switch {
	case *status:
		action = cliStatus
	case *sources:
		action = cliSources
	case *reload:
		action = cliReload
	}
	return runOptions{
		config: *cfgPath, checkOnly: *checkOnly, showVersion: *showVersion, debug: *debugLog,
		action: action, adminURL: *adminURL, token: *token,
	}
}

func Run() {
	opts := parseRunOptions(os.Args[1:])
	logx.SetDebug(opts.debug)

	if opts.showVersion {
		log.Printf("protator %s", displayVersion())
		return
	}
	warnNestedLayout()

	cfg, err := proxy.LoadConfig(opts.config)
	if err != nil {
		log.Fatalf("config: %v", err)
	}
	applyEnvOverrides(cfg)
	if opts.checkOnly {
		if err := checkConfig(cfg); err != nil {
			log.Fatalf("check: %v", err)
		}
		log.Println("config OK")
		return
	}
	if opts.action != cliNone {
		os.Exit(runCLI(opts.action, cfg, opts.adminURL, opts.token))
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	// Keep a plain cancel for the cooperative admin shutdown: stop() from
	// NotifyContext unregisters the signal handlers as a side effect, which
	// a repeated /api/shutdown POST must not do.
	if err := runService(ctx, func() { stop() }, cfg); err != nil {
		log.Fatalf("%v", err)
	}
}

// runService wires and runs the daemon until ctx is cancelled. Split from Run
// so tests can drive the complete wiring (pipeline, workers, listeners, admin,
// export, background loops and the graceful save/shutdown path) against temp
// files and local test addresses without touching the process signal handlers.
// procCancel is the cooperative shutdown hook: it cancels ctx / unregisters
// signal handling; admin /api/shutdown calls it.
func runService(ctx context.Context, procCancel func(), cfg *proxy.Config) error {
	restoreLog, sink := setupLogging(cfg)
	defer restoreLog()
	sweepOrphanTemps(cfg)

	// One dampener shared by all listeners and goproxy loggers (see
	// logging.go): filters stdlib TLS-handshake noise and coalesces the
	// goproxy "Error dialing to ..." WARN flood. Its output also lands in the
	// per-category files below (system.log) via the same sink.
	logNoise := log.New(newNoiseWriter(sink, 30*time.Second), "", log.LstdFlags)

	bucket, checker, pool, debug, candidates, err := buildPipeline(cfg)
	if err != nil {
		return err
	}

	// wg tracks every long-running background cycle so runService can wait for
	// them to exit before saving the queue and closing the pool on shutdown.
	var wg sync.WaitGroup

	// The validation worker pool is owned by its supervisor, which restarts any
	// worker that exits. Started before the first candidate is produced so
	// nothing is emitted into an empty pipeline.
	workers := startCheckerWorkers(cfg, checker, pool, bucket, debug, candidates)

	// Startup: revalidate the previous queue first (spec stage 5), while the
	// first collection runs in parallel. Waited on before the final save so no
	// candidate is written after the queue file is closed.
	snap := bucket.Snapshot()
	log.Printf("queue: revalidating %d seeded proxies while collecting (rate-limited)", len(snap))
	seedDone := make(chan struct{})
	wg.Add(1)
	go func() {
		defer wg.Done()
		proxy.RevalidateSeeded(ctx, candidates, snap, cfg.Storage.RevalidateSeedRate, cfg.Storage.RevalidateSeedMax, seedDone)
	}()

	// Shared dialer: every CONNECT/tunnel/direct dial is routed through the
	// live queue with per-attempt retries and eviction (proxy/upstream.go).
	fwd := proxy.NewForwardDialer(bucket, cfg)

	// Construct the collector before any listener binds: a bad regexp/sites
	// config returns an error here, before serving sockets are up.
	collector, wakeCollector, err := startCollector(ctx, cfg, bucket, pool, candidates, seedDone, &wg)
	if err != nil {
		return err
	}
	shutdown := startServers(ctx, cfg, bucket, fwd, logNoise)

	// Subsystem heartbeats: the last time each long-running loop made
	// progress, derived from its counters. The health endpoint and the
	// shutdown log both report them.
	beats := newBeats()
	startBeatTracker(ctx, beats)
	startAdminServer(ctx, cfg, bucket, pool, collector, checker, debug, sink, beats, workers, wakeCollector, candidates, logNoise, procCancel, &wg)
	// The list distribution channel: a third kind of listener, read-only and
	// optionally token-gated - see export.go.
	startExportListServer(ctx, cfg, bucket, logNoise, &wg)
	startBackgroundLoops(ctx, cfg, bucket, pool, collector, checker, debug, candidates, wakeCollector, beats, &wg)

	drainAndStop(ctx, cfg, procCancel, shutdown, workers, collector, bucket, pool, &wg)
	return nil
}

// setupLogging redirects the standard logger to the rotating per-category
// file sink (every line still mirrors to stderr) and returns the restore func.
func setupLogging(cfg *proxy.Config) (func(), *fileLogSink) {
	prevLog := log.Writer()
	sink := newFileLogSink(cfg.Logging)
	log.SetOutput(sink)
	return func() {
		log.SetOutput(prevLog)
		_ = sink.Close()
	}, sink
}

// sweepOrphanTemps removes atomic-write temp files left behind by a crash
// between CreateTemp and rename. It must run before any writer starts.
func sweepOrphanTemps(cfg *proxy.Config) {
	proxy.SweepOrphanTMP(
		filepath.Dir(cfg.Storage.QueueFile),
		filepath.Dir(cfg.Storage.CandidatesFile),
		filepath.Dir(cfg.Collector.SitesFile),
		filepath.Dir(cfg.Collector.StateFile),
		filepath.Dir(cfg.Storage.DebugProxiesFile),
		filepath.Dir(cfg.Private.ListFile),
		filepath.Dir(cfg.Private.QuotaFile),
	)
}

// drainAndStop handles the shutdown sequence after ctx is cancelled: drain
// in-flight requests, stop the validation workers, await background cycles,
// then save the queue and flush the pools.
func drainAndStop(ctx context.Context, cfg *proxy.Config, procCancel func(), shutdown func(context.Context), workers *checkerWorkers, collector *proxy.Collector, bucket *proxy.Bucket, pool *proxy.CandidatePool, wg *sync.WaitGroup) {
	<-ctx.Done()
	procCancel()
	log.Println("shutting down")

	// Let new connections stop being accepted, then wait up to the shutdown
	// budget for in-flight requests to complete before saving the queue.
	drainCtx, cancel := context.WithTimeout(context.Background(), cfg.Server.ShutdownTimeout.Duration)
	defer cancel()
	shutdown(drainCtx)

	// Stop the validation workers here, between the drain and the final save:
	// they are the last writer of the queue, the pool file and the good-proxy
	// audit. The candidate channel is never closed for the process's life, so
	// stopping the pool is the only way they learn to stop, and without it they
	// keep appending through the per-line fallback to files those saves have
	// just closed. It has to happen after the drain so the last request's dial
	// result is still accounted for, and before the saves so they see every
	// write. The wait is bounded by the same shutdown budget: a worker inside
	// a 230s check must not turn SIGTERM into a SIGKILL that skips the saves.
	workers.stopAndWait(cfg.Server.ShutdownTimeout.Duration)
	log.Printf("checker: worker pool stopped (%d restarts total)", workers.Restarts())

	// All background cycles (collector, save/stats/revalidate/reprobe/smoke
	// loops, admin and export goroutines, seed revalidation) have observed
	// ctx cancellation; wait for them to exit so none of them touches the
	// bucket or pool after the final save.
	wg.Wait()
	log.Println("background cycles stopped")

	// Final save and flush, now that no writer remains.
	collector.CloseTransportCache()
	saved := saveQueue(cfg, bucket)
	if !saved {
		log.Println("queue: final save failed")
	}
	pool.Close()
	proxy.CloseGoodWriters()
	proxy.CloseProtocolClients()

	log.Println("stopped")
}

// checkConfig validates the non-daemon requirements of a config without
// starting listeners: required data files must exist, the log dir is usable.
//
// The checks are ordered (not map-driven) so the operator sees one stable
// failure per run instead of a different one each time several files are
// missing.
func checkConfig(cfg *proxy.Config) error {
	// Only files the daemon does NOT create on demand. The candidates pool
	// used to be on this list: a fresh deploy (no data/ yet) failed -check
	// for a file the first run would have created itself.
	required := []struct {
		name string
		path string
	}{
		{"sites", cfg.Collector.SitesFile},
		{"regexp", cfg.Collector.RegexFile},
		{"checkers", cfg.Checker.TestsFile},
	}
	for _, f := range required {
		if _, err := os.Stat(f.path); err != nil {
			if os.IsNotExist(err) && proxy.IsEmbeddedDefaultPath(f.path) {
				continue
			}
			return fmt.Errorf("%s file %s: %w", f.name, f.path, err)
		}
	}
	// Validate the tests file the way the daemon does: a Stat used to let a
	// file with zero [[tests]] entries pass -check and then log.Fatalf at
	// boot — the exact moment the pre-deploy validation was supposed to help.
	if _, err := proxy.LoadTests(cfg.Checker.TestsFile); err != nil {
		return fmt.Errorf("checkers %s: %w", cfg.Checker.TestsFile, err)
	}
	if err := os.MkdirAll(cfg.Logging.Dir, 0o755); err != nil { // #nosec G301 -- data directory needs owner traversal; Windows ACLs apply
		return fmt.Errorf("log dir %s: %w", cfg.Logging.Dir, err)
	}
	// A typo'd GeoIP path otherwise fails much later, inside the checker
	// constructor — after the queue was already seeded. The country/ASN filters
	// stay empty until a database is configured; that is a product decision
	// (ship the DB or drop the filters), but a wrong path is always a bug.
	if cfg.Checker.GeoIPDBPath != "" {
		if _, err := os.Stat(cfg.Checker.GeoIPDBPath); err != nil {
			return fmt.Errorf("geoip_db_path %s: %w", cfg.Checker.GeoIPDBPath, err)
		}
	}
	if cfg.Checker.GeoIPASNDBPath != "" {
		if _, err := os.Stat(cfg.Checker.GeoIPASNDBPath); err != nil {
			return fmt.Errorf("geoip_asn_db_path %s: %w", cfg.Checker.GeoIPASNDBPath, err)
		}
	}
	// The TLS pair outlives every other config: warn here, not at 3am when the
	// https:// dials start failing with errors that read like proxy death.
	if cfg.Server.TLSCertFile != "" && cfg.Server.TLSKeyFile != "" {
		cert, err := proxy.LoadOrCreateTLS(cfg.Server.TLSCertFile, cfg.Server.TLSKeyFile)
		if err != nil {
			return fmt.Errorf("tls pair %s/%s: %w", cfg.Server.TLSCertFile, cfg.Server.TLSKeyFile, err)
		}
		if exp, ok := proxy.CertNotAfter(cert); ok {
			if left := time.Until(exp); left <= 0 {
				return fmt.Errorf("tls certificate expired %s ago", -left)
			} else if left < proxy.CertWarnDays {
				log.Printf("check: WARNING tls certificate expires in %s", left.Round(24*time.Hour))
			}
		}
	}
	// Same exposure warning the daemon prints at start: a pre-deploy -check
	// that stays silent about a non-loopback tokenless admin listener misses
	// the one finding that is cheapest to fix before the box goes live.
	warnAdminExposure(cfg.Server.AdminListen, cfg.Server.AdminToken)
	warnFrontExposure(cfg)
	return nil
}

// buildPipeline seeds the persisted queue and builds the checker, candidate
// pool and debug hook. It does NOT start the validation workers: those are
// owned by startCheckerWorkers, which keeps the pool at its configured size
// for the life of the process. Every candidate producer (startup
// revalidation, collector, pool re-probing) feeds the returned channel.
//
// The stop channel this used to hand back was `defer`red inside this function,
// so it closed when it *returned*, before a single request was served: every
// worker exited at startup, nothing consumed the candidate channel, the
// collector's blocking emit filled it and wedged, and the queue was never
// replenished again.
func buildPipeline(cfg *proxy.Config) (*proxy.Bucket, *proxy.Checker, *proxy.CandidatePool, *proxy.DebugProxies, chan proxy.Candidate, error) {
	// Seed from the queue file plus the append-only audit of every good
	// proxy (capped tail: the audit grows without bound). Seed dedups, so
	// overlap is free and completeness is maximal.
	bucket := proxy.NewBucket(cfg.Server.MaxProxies)
	// How recent a proof of life must be for an entry to count as proven when
	// picking an upstream. Set before the first Seed so the very first client
	// request already aims at the working tail.
	bucket.SetFreshnessWindows(cfg.Server.PickServeWindow.Duration, cfg.Server.PickFreshWindow.Duration)
	// Fail-closed serving: with nothing proven, requests fail instead of going
	// out through an unvalidated proxy. Off by default.
	bucket.SetRequireProven(cfg.Server.ServeRequireProven)
	// Geo allowlists for serving picks (serve_countries/serve_asns; empty = any).
	bucket.SetAllowedCountries(cfg.Server.ServeCountries)
	bucket.SetAllowedASNs(cfg.Server.ServeASNs)
	log.Printf("queue: pick windows serve=%s fresh=%s (revalidate_interval=%s)",
		cfg.Server.PickServeWindow.Duration, cfg.Server.PickFreshWindow.Duration,
		cfg.Storage.RevalidateInterval.Duration)
	var privateQuota *proxy.PrivateQuota
	if cfg.Private.Enabled {
		bucket.SetPrivatePolicy(cfg.Private.Mode, cfg.Private.MinPublicProven, cfg.Private.ResumePublicProven)
		privateQuota = proxy.NewPrivateQuota(cfg.Private.QuotaFile, int64(cfg.Private.MonthlyServeQuota), int64(cfg.Private.MonthlyCheckQuota))
		bucket.SetPrivateQuota(privateQuota)
	}
	privKeys := make(map[string]struct{})
	if cfg.Private.Enabled && cfg.Private.ListFile != "" {
		for _, p := range proxy.ReadQueue(cfg.Private.ListFile) {
			if k := p.Key(); k != "" {
				privKeys[k] = struct{}{}
			}
		}
	}
	seed := proxy.ReadQueue(cfg.Storage.QueueFile)
	for _, p := range seed {
		if _, ok := privKeys[p.Key()]; ok {
			p.SetPrivate(true)
		}
	}
	seedN := bucket.Seed(seed)
	log.Printf("queue: loaded %d unique proxies from %s", seedN, cfg.Storage.QueueFile)
	if cfg.Storage.GoodFile != "" {
		// Audit trail: only the tail is seeded. The file is capped by
		// good_file_max_lines, but a file from an older build can still hold
		// half a million lines, and a bounded read means the number of lines
		// on disk never decides the process's RSS.
		extra := proxy.ReadQueueLast(cfg.Storage.GoodFile, cfg.Storage.RevalidateSeedMax)
		for _, p := range extra {
			if _, ok := privKeys[p.Key()]; ok {
				p.SetPrivate(true)
			}
		}
		if n := bucket.Seed(extra); n > 0 {
			log.Printf("queue: +%d from audit %s (total %d)", n, cfg.Storage.GoodFile, bucket.Len())
		}
	}
	// Warm restart: the queue file carries URLs only, so without this the
	// process starts with zero proven entries — /ready reports a dead pool and
	// every request goes out through the unverified bulk until revalidation
	// catches up. A failure here is a slow start, never a fatal error.
	if idx, bad, err := proxy.LoadProvenIndex(cfg.Storage.ProvenFile); err != nil {
		log.Printf("queue: proven index %s unreadable: %v", cfg.Storage.ProvenFile, err)
	} else if len(idx) > 0 {
		restored, aging, discarded := proxy.ApplyProvenIndex(bucket, idx, time.Now(), cfg.Server.PickFreshWindow.Duration)
		log.Printf("queue: restored %d proofs of life from %s (%d aging -> re-checked first, %d too old, %d malformed lines)",
			restored, cfg.Storage.ProvenFile, aging, discarded, bad)
		// Capacity invariant: a warm tier larger than what one periodic pass
		// can reach inside a freshness window decays no matter how healthy it
		// was at restart, and the decay shows up as "the pool is dying" long
		// after the configuration caused it. Say it at startup instead.
		warnRevalCapacity(cfg, bucket)
	}

	checker, err := proxy.NewChecker(cfg)
	if err != nil {
		return nil, nil, nil, nil, nil, fmt.Errorf("checker: %w", err)
	}
	checker.SetPrivateQuota(privateQuota)
	log.Printf("checker: self IP %s", checker.SelfIP())

	// Persisted candidate pool: candidates that fail validation are stored
	// here and re-probed on later cycles (host:port lines); when one finally
	// validates it is moved into the bucket and dropped from re-probing.
	pool := proxy.NewCandidatePool(cfg.Storage.CandidatesFile, cfg.Storage.MaxBytes, cfg.Collector.MaxCandidates)
	log.Printf("pool: loaded %d persisted candidates from %s", pool.Len(), cfg.Storage.CandidatesFile)

	// Debug hook: the last N freshly validated proxies, for direct-browser
	// testing (proves whether the fault is in our logic or in the pool).
	debug := proxy.NewDebugProxies(cfg.Storage.DebugProxiesFile, cfg.Storage.DebugProxiesMax)

	candidates := make(chan proxy.Candidate, cfg.Checker.ChannelSize)
	return bucket, checker, pool, debug, candidates, nil
}

// warnRevalCapacity reports a warm tier that one freshness window of
// revalidation cannot reach. capacity = revalidate_max_per_pass × how many
// passes fit into pick_fresh_window; below the warm count the proven share
// decays every window, and the symptom (a slowly dying pool) looks like
// upstream rot rather than a configuration that was never sized. A zero
// revalidate_max_per_pass means "no cap" and cannot be short.
func warnRevalCapacity(cfg *proxy.Config, bucket *proxy.Bucket) {
	window := cfg.Server.PickFreshWindow.Duration
	interval := cfg.Storage.RevalidateInterval.Duration
	perPass := cfg.Storage.RevalidateMaxPerPass
	if window <= 0 || interval <= 0 || perPass <= 0 || bucket == nil {
		return
	}
	passes := int64(window / interval)
	if passes < 1 {
		passes = 1
	}
	capacity := int64(perPass) * passes
	if warm := int64(bucket.ProvenCount()); warm > capacity {
		log.Printf("queue: warm tier %d exceeds revalidation capacity %d per %s (%d passes x %d) — proven share will decay; raise revalidate_max_per_pass or shorten pick_fresh_window",
			warm, capacity, window, passes, perPass)
	}
}

// startCollector launches the scraper; it emits candidates into the
// validation pipeline (see config/sites.txt). It returns the collector (so the
// admin page can report per-source telemetry) and the wake channel that
// background loops use to kick an emergency cycle when the queue is empty.
func startCollector(ctx context.Context, cfg *proxy.Config, bucket *proxy.Bucket, pool *proxy.CandidatePool, candidates chan<- proxy.Candidate, seedDone <-chan struct{}, wg *sync.WaitGroup) (*proxy.Collector, chan<- struct{}, error) {
	collector, err := proxy.NewCollector(cfg, bucket)
	if err != nil {
		return nil, nil, fmt.Errorf("collector: %w", err)
	}
	collector.SetPool(pool)
	wake := make(chan struct{}, 1)
	wg.Add(1)
	go func() {
		defer wg.Done()
		if !waitStartupSeeds(ctx, seedDone, startupSeedBarrierTimeout) && ctx.Err() == nil {
			log.Printf("collector: startup seed barrier timed out after %s; starting cycle", startupSeedBarrierTimeout)
		}
		if ctx.Err() != nil {
			return
		}
		collector.Run(ctx, candidates, wake)
	}()
	return collector, wake, nil
}

// startupSeedBarrierTimeout bounds how long the first collection cycle waits
// for RevalidateSeeded to queue the startup seed batch. 5000 seeds at the
// default 200/s take 25s; the channel holds 10000, so letting seeds win the
// first slots prevents the fresh cold-cycle flood from starving them and
// leaving the stable export/gate empty after a restart.
const startupSeedBarrierTimeout = 35 * time.Second

// waitStartupSeeds reports whether the collector may start: true when the
// seed feeder finished (or there was no barrier), false on timeout/cancel.
func waitStartupSeeds(ctx context.Context, done <-chan struct{}, timeout time.Duration) bool {
	if done == nil {
		return true
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-done:
		return true
	case <-timer.C:
		return false
	case <-ctx.Done():
		return false
	}
}
