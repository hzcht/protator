package proxy

import (
	"fmt"
	"log"
	"net/url"
	"path/filepath"
	"strings"
	"time"
)

// fillDefaults applies sane defaults for missing fields and validates values.
// The per-section helpers keep a new knob close to its neighbours instead of
// growing one 300-line function.
func (c *Config) fillDefaults() error {
	if err := c.fillServerDefaults(); err != nil {
		return err
	}
	c.fillSocks5Defaults()
	c.fillExportDefaults()
	if err := c.fillPrivateDefaults(); err != nil {
		return err
	}
	if err := c.fillAlertsDefaults(); err != nil {
		return err
	}
	if err := c.fillCheckerDefaults(); err != nil {
		return err
	}
	c.fillCollectorDefaults()
	c.fillStorageDefaults()
	c.fillLoggingDefaults()
	return c.validateFrontSecurity()
}

func defaultDenyDestinations() []string {
	return []string{
		"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
		"169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16",
		"::1/128", "fc00::/7", "fe80::/10",
	}
}

// validateFrontSecurity validates the forward-front auth/ACL knobs after all
// defaults are filled, and refuses an open non-loopback front when the
// operator explicitly required auth.
func (c *Config) validateFrontSecurity() error {
	if c.Server.DenyDestinations == nil {
		return fmt.Errorf("internal: deny_destinations default not applied")
	}
	if _, err := ParseDestinationDenylist(c.Server.DenyDestinations); err != nil {
		return fmt.Errorf("server.deny_destinations: %w", err)
	}
	if _, err := ProxyAuthMap(c.Server.ProxyAuth); err != nil {
		return fmt.Errorf("server.proxy_auth: %w", err)
	}
	if c.Server.RequireProxyAuth && len(c.Server.ProxyAuth) == 0 {
		listeners := []struct{ name, addr string }{
			{"server.listen", c.Server.Listen},
			{"server.listen_https", c.Server.ListenHTTPS},
		}
		if c.Socks5.Enabled {
			listeners = append(listeners, struct{ name, addr string }{"socks5.listen", c.Socks5.Listen})
		}
		for _, l := range listeners {
			if l.addr != "" && !ListenAddrLoopback(l.addr) {
				return fmt.Errorf("server.require_proxy_auth is true but %s=%s is not loopback and server.proxy_auth is empty", l.name, l.addr)
			}
		}
	}
	return nil
}

func (c *Config) fillServerDefaults() error {
	if c.Server.DenyDestinations == nil {
		c.Server.DenyDestinations = defaultDenyDestinations()
	}
	if c.Server.AdminRatePerMinute <= 0 {
		c.Server.AdminRatePerMinute = 60
	}
	// Loopback by default: a minimal config must never become an open relay
	// on every interface. Exposing a front is explicit - bind a non-loopback
	// address and set server.proxy_auth (with require_proxy_auth = true to
	// make an unauthenticated non-loopback bind a startup error).
	if c.Server.Listen == "" {
		c.Server.Listen = "127.0.0.1:8888"
	}
	if c.Server.ListenHTTPS == "" {
		c.Server.ListenHTTPS = "127.0.0.1:8443"
	}
	if c.Server.MaxProxies <= 0 {
		c.Server.MaxProxies = 2000000
	}
	if c.Server.DialTimeout.Duration <= 0 {
		c.Server.DialTimeout = Duration{time.Second * 5}
	}
	if c.Server.TLSHandshake.Duration <= 0 {
		c.Server.TLSHandshake = Duration{time.Second * 8}
	}
	if c.Server.ResponseHeader.Duration <= 0 {
		c.Server.ResponseHeader = Duration{time.Second * 10}
	}
	if c.Server.MaxIdleConns <= 0 {
		c.Server.MaxIdleConns = 128
	}
	if c.Server.IdleConnTimeout.Duration <= 0 {
		c.Server.IdleConnTimeout = Duration{time.Second * 90}
	}
	// < 0, not <= 0: config.toml documents 0 as "no timeout" (net/http
	// semantics), and read_timeout already honored that - write/idle
	// overwriting 0 with a default made the documented knob a lie.
	if c.Server.WriteTimeout.Duration < 0 {
		c.Server.WriteTimeout = Duration{time.Second * 60}
	}
	if c.Server.IdleTimeout.Duration < 0 {
		c.Server.IdleTimeout = Duration{time.Second * 90}
	}
	if c.Server.ServeRetries < 1 {
		c.Server.ServeRetries = 3
	}
	if c.Server.ServeMaxFails < 1 {
		c.Server.ServeMaxFails = 3
	}
	if c.Server.PickProbes < 1 {
		c.Server.PickProbes = 8
	}
	if c.Server.PickServeWindow.Duration <= 0 {
		c.Server.PickServeWindow = Duration{defaultPickServeWindow}
	}
	if c.Server.PickFreshWindow.Duration <= 0 {
		c.Server.PickFreshWindow = Duration{defaultPickFreshWindow}
	}
	// A fresh window shorter than the revalidation interval guarantees the
	// picker runs out of proven entries between passes and falls back to the
	// unverified bulk. Warn rather than silently override: the operator may
	// have a reason (a very fast revalidation loop), but it is the single
	// setting that most quietly destroys serving stability.
	// Compared against the effective values (storage defaults are filled
	// later), so an omitted revalidate_interval still triggers the warning.
	freshWin := c.Server.PickFreshWindow.Duration
	if freshWin <= 0 {
		freshWin = defaultPickFreshWindow
	}
	revalEvery := c.Storage.RevalidateInterval.Duration
	if revalEvery <= 0 {
		revalEvery = 15 * time.Minute
	}
	if freshWin < revalEvery {
		log.Printf("config: pick_fresh_window (%s) is shorter than revalidate_interval (%s); "+
			"between revalidation passes the picker will have no proven proxies to choose from",
			freshWin, revalEvery)
	}
	// Serve timeouts: the consumers all gate on "> 0 means on", and
	// config.toml documents 0 as "disabled". Only a negative value (which
	// TOML cannot express, i.e. only a programmatic misconfig) falls back to
	// the default - the old "<= 0" made the documented "0 disables" knobs
	// impossible to turn off.
	if c.Server.ServeTotalTimeout.Duration < 0 {
		c.Server.ServeTotalTimeout = Duration{time.Second * 25}
	}
	if c.Server.ServeConnectProbe.Duration < 0 {
		c.Server.ServeConnectProbe = Duration{time.Second * 3}
	}
	if c.Server.ServeResponseProbe.Duration < 0 {
		c.Server.ServeResponseProbe = Duration{time.Second * 3}
	}
	if c.Server.ServeBlockMaxBytes <= 0 {
		c.Server.ServeBlockMaxBytes = 16384
	}
	if c.Server.ServeSniffTimeout.Duration <= 0 {
		c.Server.ServeSniffTimeout = Duration{time.Second * 3}
	}
	if c.Server.ServePinTTL.Duration <= 0 {
		c.Server.ServePinTTL = Duration{time.Minute * 10}
	}
	if c.Server.ServePinMax <= 0 {
		c.Server.ServePinMax = 100000
	}
	// A typo here would silently switch the deployment back to per-connection
	// pinning, which is the one failure mode this knob exists to avoid, so an
	// unknown value is reported instead of being accepted quietly.
	switch c.Server.ServePinBy {
	case "":
		c.Server.ServePinBy = PinByConn
	case PinByConn, PinByClient:
	default:
		log.Printf("config: unknown serve_pin_by %q (want %q or %q); using %q",
			c.Server.ServePinBy, PinByConn, PinByClient, PinByConn)
		c.Server.ServePinBy = PinByConn
	}
	if c.Server.ShutdownTimeout.Duration <= 0 {
		c.Server.ShutdownTimeout = Duration{time.Second * 10}
	}
	// A half-configured TLS pair used to silently fall back to the in-memory
	// self-signed cert at listener start: the operator set a path, saw no
	// error, and got a cert that changes every boot.
	if (c.Server.TLSCertFile == "") != (c.Server.TLSKeyFile == "") {
		return fmt.Errorf("tls_cert_file and tls_key_file must be set together (got cert=%q key=%q)",
			c.Server.TLSCertFile, c.Server.TLSKeyFile)
	}
	if c.Server.ClientRateLimitPerMin < 0 {
		c.Server.ClientRateLimitPerMin = 0
	}
	if c.Server.SmokeInterval.Duration <= 0 {
		c.Server.SmokeInterval = Duration{6 * time.Hour}
	}
	if strings.TrimSpace(c.Server.SmokeURL) == "" {
		c.Server.SmokeURL = "http://checkip.amazonaws.com/"
	}
	// Geo allowlist: normalize codes to trimmed upper-case ISO alpha-2.
	if len(c.Server.ServeCountries) > 0 {
		norm := make([]string, 0, len(c.Server.ServeCountries))
		for _, code := range c.Server.ServeCountries {
			if code = strings.ToUpper(strings.TrimSpace(code)); code != "" {
				norm = append(norm, code)
			}
		}
		c.Server.ServeCountries = norm
	}
	if len(c.Server.ServeASNs) > 0 {
		norm := make([]string, 0, len(c.Server.ServeASNs))
		for _, asn := range c.Server.ServeASNs {
			if n := normalizeASN(asn); n != "" {
				norm = append(norm, n)
			}
		}
		c.Server.ServeASNs = norm
	}
	if c.Server.ChainProxy != "" {
		p, err := ParseProxyLine(c.Server.ChainProxy)
		if err != nil {
			return fmt.Errorf("server.chain_proxy: %w", err)
		}
		switch p.Schema {
		case "http", "https", "socks5":
		default:
			return fmt.Errorf("server.chain_proxy: unsupported scheme %q (want http, https or socks5)", p.Schema)
		}
	}
	return nil
}

func (c *Config) fillSocks5Defaults() {
	if c.Socks5.Listen == "" {
		c.Socks5.Listen = "127.0.0.1:1080"
	}
	if c.Socks5.DialTimeout.Duration <= 0 {
		c.Socks5.DialTimeout = Duration{time.Second * 12}
	}
	// <= 0 on purpose, unlike the serve knobs: 0 here would arm a zero read
	// deadline (deadlines fire at time zero) and kill every SOCKS5 session
	// instantly, so 0 means "use the default", not "off".
	if c.Socks5.IdleTimeout.Duration <= 0 {
		c.Socks5.IdleTimeout = Duration{time.Minute * 5}
	}
}

func (c *Config) fillExportDefaults() {
	// The list service is opt-in (Enabled), so a config without [export] gets
	// the same defaults it would run with: the values are always filled so a
	// later enabled=true cannot boot with zero/empty knobs.
	if c.Export.Listen == "" {
		c.Export.Listen = "127.0.0.1:8899"
	}
	if c.Export.RefreshMinutes <= 0 {
		c.Export.RefreshMinutes = 5
	}
	if c.Export.ListSize <= 0 {
		c.Export.ListSize = 1000
	}
	if c.Export.StableSize <= 0 {
		c.Export.StableSize = 12
	}
}

func (c *Config) fillPrivateDefaults() error {
	if c.Private.File == "" {
		c.Private.File = "config/private.txt"
	}
	if c.Private.ListFile == "" {
		c.Private.ListFile = "data/private.lst"
	}
	if c.Private.QuotaFile == "" {
		c.Private.QuotaFile = "data/private_quota.json"
	}
	if c.Private.MonthlyServeQuota < 0 {
		return fmt.Errorf("private.monthly_serve_quota must be >= 0")
	}
	if c.Private.MonthlyCheckQuota < 0 {
		return fmt.Errorf("private.monthly_check_quota must be >= 0")
	}
	if c.Private.Mode == "" {
		c.Private.Mode = "fallback"
	}
	c.Private.Mode = strings.ToLower(strings.TrimSpace(c.Private.Mode))
	if c.Private.Mode != "fallback" && c.Private.Mode != "priority" {
		return fmt.Errorf("private.mode must be fallback or priority")
	}
	if c.Private.MinPublicProven <= 0 {
		c.Private.MinPublicProven = 40
	}
	if c.Private.ResumePublicProven <= 0 {
		c.Private.ResumePublicProven = 80
	}
	if c.Private.ResumePublicProven < c.Private.MinPublicProven {
		c.Private.ResumePublicProven = c.Private.MinPublicProven
	}
	return nil
}

func (c *Config) fillAlertsDefaults() error {
	// Alerts are opt-in: an empty URL leaves the notifier inert, but the
	// knobs are filled so a later enabled=true cannot boot with zero values.
	if c.Alerts.WebhookCooldown.Duration <= 0 {
		c.Alerts.WebhookCooldown = Duration{15 * time.Minute}
	}
	if c.Alerts.WebhookTimeout.Duration <= 0 {
		c.Alerts.WebhookTimeout = Duration{5 * time.Second}
	}
	if c.Alerts.WebhookURL != "" {
		u, err := url.Parse(c.Alerts.WebhookURL)
		// An operator typo here used to turn into a silently dead notifier.
		// Fail the config check loudly instead: alerts are the last line of
		// visibility when the pool is dying.
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return fmt.Errorf("alerts.webhook_url must be an absolute http(s) URL")
		}
	}
	return nil
}

func (c *Config) fillCheckerDefaults() error {
	if len(c.Checker.SelfIPURLs) == 0 {
		return fmt.Errorf("checker.self_ip_urls must not be empty")
	}
	if c.Checker.Workers <= 0 {
		c.Checker.Workers = 300
	}
	if c.Checker.ChannelSize <= 0 {
		c.Checker.ChannelSize = 10000
	}
	if c.Checker.ConnectT.Duration <= 0 {
		c.Checker.ConnectT = Duration{time.Second * 10}
	}
	if c.Checker.TCPTimeout.Duration <= 0 {
		c.Checker.TCPTimeout = Duration{time.Second * 4}
	}
	if c.Checker.TLSHandshake.Duration <= 0 {
		c.Checker.TLSHandshake = Duration{time.Second * 10}
	}
	if c.Checker.TLSProbeHost == "" {
		c.Checker.TLSProbeHost = "api.ipify.org:443"
	}
	if c.Checker.ResponseT.Duration <= 0 {
		c.Checker.ResponseT = Duration{time.Second * 20}
	}
	if c.Checker.TotalT.Duration <= 0 {
		c.Checker.TotalT = Duration{time.Second * 30}
	}
	// Default is >= 2 attempts at the default TotalT, so a mislabeled list
	// still gets its protocol fallback (see Check's hint handling).
	if c.Checker.Budget.Duration <= 0 {
		c.Checker.Budget = Duration{time.Second * 60}
	}
	if len(c.Checker.ProbeOrder) == 0 {
		c.Checker.ProbeOrder = []string{"http", "socks5", "socks4", "https"}
	}
	for _, s := range c.Checker.ProbeOrder {
		if !validSchema(s) {
			return fmt.Errorf("checker.probe_order contains unknown scheme %q", s)
		}
	}
	return nil
}

func (c *Config) fillCollectorDefaults() {
	if c.Collector.SitesFile == "" {
		c.Collector.SitesFile = "config/sites.txt"
	}
	if c.Collector.RegexFile == "" {
		c.Collector.RegexFile = "config/regexp.txt"
	}
	if c.Collector.StateFile == "" {
		c.Collector.StateFile = "data/sites.idx"
	}
	if c.Collector.FetchWorkers <= 0 {
		c.Collector.FetchWorkers = 4
	}
	if c.Collector.FetchRetries <= 0 {
		c.Collector.FetchRetries = 3
	}
	if c.Collector.HTTPTimeout.Duration <= 0 {
		c.Collector.HTTPTimeout = Duration{time.Second * 45}
	}
	if c.Collector.PageTimeout.Duration <= 0 {
		c.Collector.PageTimeout = Duration{time.Second * 30}
	}
	if c.Collector.CycleSleep.Duration <= 0 {
		c.Collector.CycleSleep = Duration{time.Minute * 25}
	}
	if c.Collector.SiteCooldown.Duration <= 0 {
		c.Collector.SiteCooldown = Duration{time.Minute * 30}
	}
	if c.Collector.SiteMaxFails <= 0 {
		c.Collector.SiteMaxFails = 3
	}
	if c.Collector.SiteParkDuration.Duration <= 0 {
		c.Collector.SiteParkDuration = Duration{24 * time.Hour}
	}
	if c.Collector.SiteExcludeAfter <= 0 {
		c.Collector.SiteExcludeAfter = 5
	}
	if c.Collector.SiteExcludeDuration.Duration <= 0 {
		c.Collector.SiteExcludeDuration = Duration{7 * 24 * time.Hour}
	}
	if c.Collector.SiteNotFoundExcludeAfter <= 0 {
		c.Collector.SiteNotFoundExcludeAfter = 3
	}
	if c.Collector.SiteZeroYieldParkCycles <= 0 {
		c.Collector.SiteZeroYieldParkCycles = 6
	}
	if c.Collector.LowYieldCandidatesPerSite <= 0 {
		c.Collector.LowYieldCandidatesPerSite = 100
	}
	if c.Collector.ProvenLowWater <= 0 {
		c.Collector.ProvenLowWater = 220
	}
	if c.Collector.ProvenHighWater <= 0 {
		c.Collector.ProvenHighWater = 350
	}
	if c.Collector.ProvenLowWater >= c.Collector.ProvenHighWater {
		c.Collector.ProvenLowWater = c.Collector.ProvenHighWater / 2
	}
	if c.Collector.PlainIntakeTricklePercent <= 0 {
		c.Collector.PlainIntakeTricklePercent = 15
	}
	if c.Collector.PlainIntakeTricklePercent > 100 {
		c.Collector.PlainIntakeTricklePercent = 100
	}
	if c.Collector.PublishIntakePercent == 0 {
		c.Collector.PublishIntakePercent = 5
	}
	if c.Collector.PublishIntakePercent > 100 {
		c.Collector.PublishIntakePercent = 100
	}
	if c.Collector.SourceExplorePercent <= 0 {
		c.Collector.SourceExplorePercent = 15
	}
	if c.Collector.SourceExplorePercent > 100 {
		c.Collector.SourceExplorePercent = 100
	}
	// 0 = the default, not "report immediately": a source needs a few cycles
	// before zero yield means anything.
	if c.Collector.SiteZeroYieldCycles <= 0 {
		c.Collector.SiteZeroYieldCycles = 3
	}
	// 20000 was a pre-measurement guess: the 2026-12-20 soak showed re-probe
	// passes at 0.36% against 4.6% for fresh checks, so the default now
	// matches the shipped config's small batch instead of flooding the
	// checker with the whole pool every few minutes.
	if c.Collector.PoolRetryBatch <= 0 {
		c.Collector.PoolRetryBatch = 250
	}
	if c.Collector.PoolRetryInterval.Duration <= 0 {
		c.Collector.PoolRetryInterval = Duration{time.Minute * 3}
	}
	if c.Collector.MaxCandidatesPerSite < 0 {
		c.Collector.MaxCandidatesPerSite = 0
	}
	if c.Collector.MaxSitesPerCycle < 0 {
		c.Collector.MaxSitesPerCycle = 0
	}
	if c.Collector.MaxCandidates <= 0 {
		c.Collector.MaxCandidates = 200000
	}
}

func (c *Config) fillStorageDefaults() {
	if c.Storage.RevalidateSeedRate < 0 {
		c.Storage.RevalidateSeedRate = 200
	}
	if c.Storage.RevalidateSeedMax < 0 {
		c.Storage.RevalidateSeedMax = 5000
	}
	// Explicit 0/1 keeps the strict "drop on first failure" behaviour some
	// operators want; only an unset key picks the three-strike default. Two
	// strikes turned out to drop ~20% of the checked pool per pass on flaky
	// nights; three keeps the same protection against truly dead entries
	// without churning healthy ones.
	if c.Storage.DemoteAfterFails == 0 {
		c.Storage.DemoteAfterFails = 3
	}
	if c.Storage.QueueFile == "" {
		c.Storage.QueueFile = "data/proxy.lst"
	}
	if c.Storage.ProvenFile == "" && c.Storage.QueueFile != "" {
		c.Storage.ProvenFile = filepath.Join(filepath.Dir(c.Storage.QueueFile), "proven.idx")
	}
	// 0 = default, never "unbounded": an append-only audit file is exactly the
	// kind of leak that looks harmless for months and then costs 640 MB at
	// startup.
	if c.Storage.GoodFileMaxLines <= 0 {
		c.Storage.GoodFileMaxLines = 50000
	}
	if c.Storage.SaveInterval.Duration <= 0 {
		c.Storage.SaveInterval = Duration{time.Minute}
	}
	if c.Storage.RevalidateInterval.Duration <= 0 {
		c.Storage.RevalidateInterval = Duration{time.Minute * 15}
	}
	if c.Storage.RevalidateWorkers <= 0 {
		c.Storage.RevalidateWorkers = 100
	}
	if c.Storage.RevalidateFreshServers.Duration <= 0 {
		c.Storage.RevalidateFreshServers = Duration{time.Minute * 10}
	}
	if c.Storage.RevalidateColdPerPass <= 0 {
		c.Storage.RevalidateColdPerPass = 256
	}
	if c.Storage.CandidatesFile == "" {
		c.Storage.CandidatesFile = "data/candidates.lst"
	}
	if c.Storage.DebugProxiesMax <= 0 {
		c.Storage.DebugProxiesMax = 50
	}
	if c.Storage.MaxBytes <= 0 {
		c.Storage.MaxBytes = 256 << 20
	}
}

func (c *Config) fillLoggingDefaults() {
	if c.Logging.Dir == "" {
		c.Logging.Dir = "data/logs"
	}
	if c.Logging.MaxBytes <= 0 {
		c.Logging.MaxBytes = 32 << 20
	}
	// Clamped, not just defaulted: a typo'd keep of 10^6 meant a rotation
	// renamed a million files, once per rotation.
	if c.Logging.Keep < 1 {
		c.Logging.Keep = 5
	} else if c.Logging.Keep > 100 {
		c.Logging.Keep = 100
	}
	switch c.Logging.Format {
	case "", "text", "json":
	default:
		bad := c.Logging.Format
		c.Logging.Format = "text"
		log.Printf("config: logging.format %q is not text or json; using text", bad)
	}
}
