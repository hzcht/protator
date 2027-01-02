package proxy

import (
	"fmt"
	"log"
	"net"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/BurntSushi/toml"
	configembed "github.com/hzcht/protator/config"
)

// Duration is a TOML-friendly duration ("10s", "2m30s").
type Duration struct {
	time.Duration
}

// UnmarshalTOML decodes the string form ("10s", "2m30s") into a Duration. A
// non-string value is rejected: TOML integers there are almost always a unit
// mistake (10 meaning "ten seconds" reads as ten nanoseconds).
func (d *Duration) UnmarshalTOML(v interface{}) error {
	s, ok := v.(string)
	if !ok {
		return fmt.Errorf("duration must be a string like \"10s\", got %T", v)
	}
	dd, err := time.ParseDuration(s)
	if err != nil {
		return err
	}
	d.Duration = dd
	return nil
}

// MarshalText renders a Duration back into its TOML string form, so a config
// dump round-trips into a file the loader accepts.
func (d Duration) MarshalText() ([]byte, error) {
	return []byte(d.String()), nil
}

// ServerConfig controls the local HTTP forward proxy.
type ServerConfig struct {
	Listen       string   `toml:"listen"`
	ListenHTTPS  string   `toml:"listen_https"`
	TLSCertFile  string   `toml:"tls_cert_file"`
	TLSKeyFile   string   `toml:"tls_key_file"`
	ReadTimeout  Duration `toml:"read_timeout"`
	WriteTimeout Duration `toml:"write_timeout"`
	IdleTimeout  Duration `toml:"idle_timeout"`
	KeepAlives   bool     `toml:"keep_alives"`
	Verbose      bool     `toml:"verbose"`
	MaxProxies   int      `toml:"max_proxies"`
	// ProxyAuth lists "user:pass" credentials accepted by the HTTP, HTTPS and
	// SOCKS5 forward fronts (HTTP Basic via Proxy-Authorization, RFC 1929 on
	// SOCKS5). Empty = open proxy; see RequireProxyAuth.
	ProxyAuth []string `toml:"proxy_auth"`
	// RequireProxyAuth refuses to start when a forward listener binds a
	// non-loopback address and ProxyAuth is empty.
	RequireProxyAuth bool `toml:"require_proxy_auth"`
	// DenyDestinations lists IPs/CIDRs the forward fronts refuse as tunnel
	// targets (literal IPs and localhost names; hostnames are resolved by the
	// exit proxy). Defaults to the private/bogon ranges; an explicit empty
	// list disables the ACL.
	DenyDestinations []string `toml:"deny_destinations"`
	BlockConnect     []string `toml:"block_connect"`
	WasteHosts       []string `toml:"waste_hosts"`
	BlockURLSuffix   []string `toml:"block_url_suffixes"`
	DialTimeout      Duration `toml:"dial_timeout"`
	TLSHandshake     Duration `toml:"tls_handshake_timeout"`
	ResponseHeader   Duration `toml:"response_header_timeout"`
	MaxIdleConns     int      `toml:"max_idle_conns"`
	IdleConnTimeout  Duration `toml:"idle_conn_timeout"`
	// ^ Both configure the idle pool of the forward dialer's HTTP transport.
	// The serving transport forces DisableKeepAlives - every client request
	// gets a fresh chain - so the pool is never populated and these knobs do
	// nothing on the serving path despite living in [server]; the checker and
	// collector build their own transports with independent pools.
	// Serving-path resilience: every client request gets a freshly picked
	// proxy; on dial failure it is retried with a different one.
	ServeRetries  int `toml:"serve_retries"`
	ServeMaxFails int `toml:"serve_max_fails"`
	PickProbes    int `toml:"pick_probes"`
	// How recent a proof of life must be for an entry to count as proven when
	// picking an upstream. PickFreshWindow must outlast
	// storage.revalidate_interval: between two revalidation passes the warm
	// tier is what the picker has to aim at, and a shorter window leaves it
	// serving the unverified bulk of the queue.
	PickServeWindow Duration `toml:"pick_serve_window"`
	PickFreshWindow Duration `toml:"pick_fresh_window"`
	// Fail closed when nothing is proven: refuse the request instead of serving
	// it through an unvalidated proxy. Off by default (availability over
	// strictness); an operator who would rather 502 than "maybe" turns it on.
	ServeRequireProven bool `toml:"serve_require_proven"`
	// ServeCountries restricts serving picks to proxies whose GeoIP exit
	// country (ISO 3166-1 alpha-2, upper-case) is in the list. Empty = any
	// country. Proxies with no GeoIP country are skipped while the list is
	// non-empty; the checker must have geoip_db_path set for this to match.
	ServeCountries []string `toml:"serve_countries"`
	// ServeASNs restricts serving picks to proxies whose GeoIP exit ASN is in
	// the list ("AS12345", normalized upper-case; a bare number is accepted).
	// Empty = any ASN. Works together with ServeCountries (AND); proxies with
	// no ASN are skipped while the list is non-empty.
	ServeASNs []string `toml:"serve_asns"`
	// ChainProxy is an optional fixed upstream proxy URL (http/https/socks5)
	// that every serving-path connection to the chosen pool proxy must pass
	// through (client -> protator -> chain_proxy -> pool proxy -> target).
	// Empty disables chaining. UDP upstreams (hysteria2/tuic) are not chained.
	ChainProxy string `toml:"chain_proxy"`
	// Maximum wall-clock budget for a single client request across all
	// failover attempts (0 = unbounded, rely on parent deadlines).
	ServeTotalTimeout Duration `toml:"serve_total_timeout"`
	// CONNECT-tunnel supervision: after the upstream answers "200 Connection
	// established" we wait up to this long for the far target's first byte.
	// If the client is sending data while the tunnel stays silent, the proxy
	// is charged as a serving failure and the tunnel is transparently
	// re-established through a different proxy (early client bytes up to
	// serve_connect_replay_max are replayed). 0 disables supervision (plain
	// pass-through, the old behavior).
	ServeConnectProbe Duration `toml:"serve_connect_probe"`
	// First-response-byte supervision for plain HTTP: after the upstream answers
	// the dial, the far side must produce the first response byte within this
	// window or the attempt is abandoned and the request is retried through a
	// different proxy. Same failure class as ServeConnectProbe, which covers
	// CONNECT tunnels; without it a blackholed proxy burns the whole
	// response_header_timeout before failover. 0 disables.
	ServeResponseProbe Duration `toml:"serve_response_probe"`
	// Enable the interstitial/block-page detector: a 200 text/html response
	// with a small body matching known blocker markers is treated as "no
	// content" and re-requested through another proxy.
	ServeBlockDetect   bool `toml:"serve_block_detect"`
	ServeBlockMaxBytes int  `toml:"serve_block_max_bytes"`
	// Wall-clock budget for the interstitial sniff itself. The detector reads
	// up to serve_block_max_bytes+1 of the *response body* inside RoundTrip,
	// before any of it reaches the client; an upstream that answers headers
	// and then stalls mid-body (chunked, or a lying Content-Length) would
	// otherwise hold the client's headers hostage for the rest of
	// serve_total_timeout (25s) before failover. On expiry the body is
	// closed and the attempt is charged as a response-level failure and
	// retried through another proxy. 0/negative falls back to 3s (there is
	// no legitimate "unbounded" mode — disable the detector instead via
	// serve_block_detect = false).
	ServeSniffTimeout Duration `toml:"serve_sniff_timeout"`
	// Session stickiness. ConnKey pins the upstream proxy per client TCP
	// connection (recommended); SessionKey (from the client-supplied
	// "X-Sticky-Session" / "X-Proxy-Session" header, stripped before
	// forwarding) pins across connections. A pinned proxy that fails is
	// remapped to a fresh pick.
	ServePinTTL Duration `toml:"serve_pin_ttl"`
	ServePinMax int      `toml:"serve_pin_max"`
	// What the connection key is: "conn" (default) keys each client TCP
	// connection, so every connection pins independently; "client" drops the
	// source port, so every connection from one machine shares one exit IP.
	// A browser opens several proxy connections in parallel, and inside a
	// CONNECT tunnel there is no header to carry a session id — "client" is
	// the only way to give one machine a stable exit IP across them, at the
	// cost of funnelling all of its traffic through one upstream (and
	// capping that machine's parallelism at one proxy's capacity).
	ServePinBy string `toml:"serve_pin_by"`
	// Graceful shutdown: after SIGINT/SIGTERM, in-flight requests get up to
	// this long to finish before the process exits.
	ShutdownTimeout Duration `toml:"shutdown_timeout"`
	// Admin/health endpoint (JSON metrics + /ready), empty = disabled.
	// Listening on 127.0.0.1 (or "localhost:port") recommended; the port
	// carries no proxy traffic and no auth by default.
	//
	// admin_token, when set, is required on every request but /health, /ready
	// and the static shell (/ and /static/*), either as "Authorization: Bearer
	// <token>" or as a ?token= query parameter. It exists for the case admin_listen leaves the loopback
	// interface: the page edits sites.txt and can drop proxies from the queue,
	// so an unauthenticated listener on a routable address is a remote kill
	// switch. Empty token + non-loopback address is a loud startup warning,
	// not a refusal — firewalled deployments are legitimate.
	AdminListen string `toml:"admin_listen"`
	AdminToken  string `toml:"admin_token"`
	// AdminRatePerMinute caps mutating admin requests per client IP. It is a
	// guard against a runaway operator script or a brute-force kill switch,
	// not an authentication substitute; the token, when set, is checked first.
	AdminRatePerMinute int `toml:"admin_rate_per_minute"`
	// ClientRateLimitPerMin caps serving requests/sessions per client IP on
	// all forward fronts (HTTP, HTTPS, SOCKS5). 0 disables the limiter, which
	// is the default: one client exhausting the pool is a real risk, but so is
	// throttling a legitimate burst.
	ClientRateLimitPerMin int `toml:"client_rate_limit_per_min"`
	// SmokeInterval runs a tiny periodic self-check through the local HTTP,
	// HTTPS and SOCKS5 fronts (default 6h) so the serving path is exercised
	// and its metrics stay fresh on quiet deployments. 0 also uses the default;
	// disable by setting smoke_url = "off".
	SmokeInterval Duration `toml:"smoke_interval"`
	// SmokeURL is the target URL requested through each front during the
	// periodic smoke; "off" disables the smoke loop.
	SmokeURL string `toml:"smoke_url"`
}

// Socks5Config controls the local SOCKS5 forward proxy.
type Socks5Config struct {
	Enabled     bool     `toml:"enabled"`
	Listen      string   `toml:"listen"`
	DialTimeout Duration `toml:"dial_timeout"`
	IdleTimeout Duration `toml:"idle_timeout"`
}

// ExportConfig controls the list distribution service: a plain HTTP listener
// that hands out the requested number of live (proven-tier) proxies as txt,
// json or singbox. It is a read-only data channel - no editing, optional
// bearer/query token and per-IP rate limit, loopback by default, loud warning
// when bound outside the host.
type ExportConfig struct {
	Enabled bool   `toml:"enabled"`
	Listen  string `toml:"listen"`
	// RefreshMinutes is how often the served list is rebuilt: a random sample
	// of the proven tier taken every n minutes, so consecutive rebuilds hand
	// out different proxies and requests between rebuilds share one list.
	RefreshMinutes int `toml:"refresh_minutes"`
	// ListSize is both the sample size and the per-request count cap: the
	// service never returns more proxies than the list holds.
	ListSize int `toml:"list_size"`
	// StableSize caps the curated stable slice (?stable=1): encrypted,
	// strike-free, non-slow, non-forged proven entries ranked by proof count
	// then latency.
	StableSize int `toml:"stable_size"`
	// PACProxy is the host:port advertised by GET /proxy.pac for the forward
	// HTTP proxy. Empty derives it from server.listen, replacing a wildcard
	// bind host with the request's Host name.
	PACProxy string `toml:"pac_proxy"`
	// Token, when set, gates every export request (list and PAC) via
	// Authorization: Bearer <token> or ?token=<token>. It is redacted from
	// /api/config. Empty keeps the endpoint open (loopback default).
	Token string `toml:"token"`
	// RateLimitPerMin caps export requests per client IP per fixed minute
	// window (0 disables it). Tokens protect content; the limiter protects
	// the loopback/hosted listener from runaway consumers and scanners.
	RateLimitPerMin int `toml:"rate_limit_per_min"`
	// CORSOrigins is an explicit allowlist of origins (scheme://host[:port])
	// for browser list/PAC consumers. Empty (default) sends no CORS headers;
	// "*" is not a wildcard here and never matches.
	CORSOrigins []string `toml:"cors_origins"`
	// TLSCertFile/TLSKeyFile enable HTTPS on the export listener when both are
	// set (for a remote gate-sync). Setting only one is a startup error.
	TLSCertFile string `toml:"tls_cert_file"`
	TLSKeyFile  string `toml:"tls_key_file"`
}

// PrivateConfig loads operator-owned (private/paid) proxies from a local file
// using the same share-link/subscription formats as static_links_file. Private
// entries are never exported/published and may take priority over or back up
// the public pool according to Mode.
type PrivateConfig struct {
	Enabled            bool   `toml:"enabled"`
	File               string `toml:"file"`
	ListFile           string `toml:"list_file"`
	Mode               string `toml:"mode"` // fallback | priority
	MinPublicProven    int    `toml:"min_public_proven"`
	ResumePublicProven int    `toml:"resume_public_proven"`
	// MonthlyServeQuota caps serving dial attempts through private proxies per
	// UTC calendar month (0 = unlimited). On exhaustion private entries are
	// excluded from picks (public fallback) and one alert is emitted.
	MonthlyServeQuota int `toml:"monthly_serve_quota"`
	// MonthlyCheckQuota caps validation/revalidation checks of private proxies
	// separately from serving (0 = unlimited); exhaustion pauses private checks
	// without dropping entries and without affecting serving.
	MonthlyCheckQuota int `toml:"monthly_check_quota"`
	// QuotaFile persists the monthly usage across restarts.
	QuotaFile string `toml:"quota_file"`
}

// CheckerConfig controls proxy validation.
type CheckerConfig struct {
	SelfIPURLs   []string `toml:"self_ip_urls"`
	TestsFile    string   `toml:"tests_file"`
	Workers      int      `toml:"workers"`
	ChannelSize  int      `toml:"channel_size"`
	ConnectT     Duration `toml:"connect_timeout"`
	TCPTimeout   Duration `toml:"tcp_timeout"`
	TLSHandshake Duration `toml:"tls_handshake_timeout"`
	ResponseT    Duration `toml:"response_timeout"`
	TotalT       Duration `toml:"total_timeout"`
	// Budget is the whole-candidate ceiling: pre-dial plus every protocol
	// attempt together, not per protocol. TotalT stays the per-attempt
	// ceiling, so an attempt gets min(TotalT, what is left of Budget).
	//
	// It exists because a candidate used to get a fresh TotalT for each of
	// probe_order's protocols: 4 x (tcp_timeout + total_timeout) is ~18
	// minutes of one worker for a dead host, which is how 600 workers ended
	// up producing 5 checks/s at 6% CPU. It is also the acceptance/serving
	// coherence knob: a proxy that cannot be confirmed inside this window
	// cannot serve a 25s request either.
	Budget Duration `toml:"check_budget"`
	// ProvenLatencyMax is the serve-grade gate: a validation whose IP stage
	// (first answer through the proxy) took longer than this still enters the
	// queue, but the picker ranks it as stale instead of warm — the acceptance
	// tolerance must not exceed what serving can use. 0 disables the gate
	// (default): it ships off until the check-duration histogram says where
	// the threshold belongs.
	ProvenLatencyMax Duration `toml:"proven_latency_max"`
	ProbeOrder       []string `toml:"probe_order"`
	// Header-echo endpoints used to detect proxies that forward the client
	// IP in X-Forwarded-For/Via headers (transparent-leak detection).
	// Empty = stage skipped. Leak verdicts are only trusted when the echo
	// endpoint actually responded; service errors never fail a proxy.
	LeakProbeURLs []string `toml:"leak_probe_urls"`
	// RequireStableExit re-probes the winning self-IP URL and rejects
	// proxies whose exit IP differs between the two probes (rotators).
	RequireStableExit bool `toml:"require_stable_exit"`
	// E2EProbe opens a tunnel through the exact serving dial path
	// (dialProxy) to the first self-IP URL before accepting a proxy.
	E2EProbe bool `toml:"e2e_probe"`
	// TLSProbeHost is the exit-honesty probe target, "host:port" (a bare host
	// means :443). The probe tunnels through the exit and verifies the chain
	// against the system roots; an exit that forges certificates is marked,
	// never rejected — it still carries plain HTTP, so the picker merely
	// prefers a probed-honest one. Defaults to "api.ipify.org:443" (already a
	// checker dependency); the literal "off" disables the probe, because an
	// empty string cannot express "disabled" when the default fills it in.
	TLSProbeHost string `toml:"tls_probe_host"`
	// GeoIPDBPath is the path to a MaxMind GeoIP2-City.mmdb file.
	// If set, the checker looks up the country for each validated proxy's
	// exit IP and attaches it for admin display and the country filter.
	GeoIPDBPath string `toml:"geoip_db_path"`
	// GeoIPASNDBPath is the path to a MaxMind GeoLite2-ASN.mmdb (or
	// GeoIP2-ASN) file — a separate database from the City one. If set, the
	// checker looks up the ASN ("AS12345 Provider") for each validated
	// proxy's exit IP. Empty = ASN stays blank (the City file has no ASN).
	GeoIPASNDBPath string `toml:"geoip_asn_db_path"`
	// ShadowScoring enables the online logistic-regression shadow predictor
	// for check outcomes. It never ranks or changes a check or serving pick;
	// it only records shadow_p in the dataset and calibration counters.
	ShadowScoring bool `toml:"shadow_scoring"`
	// DatasetFile, when set, appends one JSONL row per check outcome (no
	// credentials/URLs/raw sources; /24 or /48 prefix, hashed source) and
	// rotates at 64 MiB keeping one .1 generation. Opt-in; empty disables it.
	DatasetFile string `toml:"dataset_file"`
}

// CollectorConfig controls proxy list collection.
type CollectorConfig struct {
	SitesFile string `toml:"sites_file"`
	RegexFile string `toml:"regex_file"`
	// StateFile persists per-source telemetry, ETag/Last-Modified validators,
	// content fingerprints and next-due times across restarts (atomic save each
	// cycle). Empty gets the default data/sites.idx in fillDefaults; the
	// constructor's save path treats an empty path as disabled for tests.
	StateFile    string   `toml:"state_file"`
	FetchWorkers int      `toml:"fetch_workers"`
	FetchRetries int      `toml:"fetch_retries"`
	HTTPTimeout  Duration `toml:"http_timeout"`
	PageTimeout  Duration `toml:"page_timeout"`
	UseBrowser   bool     `toml:"use_browser"`
	BrowserHead  bool     `toml:"browser_headless"`
	CycleSleep   Duration `toml:"cycle_sleep"`
	// Failing sites are reduced to cheap direct attempts for this long
	// after this many consecutive failures.
	SiteCooldown Duration `toml:"site_cooldown"`
	SiteMaxFails int      `toml:"site_max_fails"`
	// Failure-kind policy: hard failures (404/410, captcha/blocked after
	// SiteMaxFails) park for SiteParkDuration; network/rate-limit failures use
	// exponential backoff capped at SiteParkDuration. A source that keeps
	// failing SiteExcludeAfter consecutive fetches is excluded from scheduling
	// for SiteExcludeDuration; it is never removed from sites.txt.
	SiteParkDuration    Duration `toml:"site_park_duration"`
	SiteExcludeAfter    int      `toml:"site_exclude_after"`
	SiteExcludeDuration Duration `toml:"site_exclude_duration"`
	// SiteNotFoundExcludeAfter excludes a source after this many consecutive
	// 404/410 failures (each already parked for SiteParkDuration), instead of
	// waiting for the generic SiteExcludeAfter threshold across days. 0 keeps
	// the generic threshold.
	SiteNotFoundExcludeAfter int `toml:"site_not_found_exclude_after"`
	// SiteZeroYieldParkCycles parks a source for SiteParkDuration once it has
	// been fetched this many times and never emitted a single candidate
	// (Total == 0). 0 disables the auto-park.
	SiteZeroYieldParkCycles int `toml:"site_zero_yield_park_cycles"`
	// LowYieldCandidatesPerSite caps candidates emitted per cycle from a
	// source in the low-yield band (proven but with no recent live output),
	// instead of spending the full max_candidates_per_site on it.
	LowYieldCandidatesPerSite int `toml:"low_yield_candidates_per_site"`
	// SLO intake controller: proven/hot count decides how much fresh intake is
	// admitted. At/above ProvenHighWater bulk plain candidates are archived
	// instead of sent to the checker (encrypted candidates continue for the
	// stable slice); intake resumes at/below ProvenLowWater. Zero values use
	// the built-in defaults (220/350).
	ProvenLowWater  int `toml:"proven_low_water"`
	ProvenHighWater int `toml:"proven_high_water"`
	// PlainIntakeTricklePercent is the share of plain candidates (0-100) that
	// still passes while the SLO latch is paused and proven is below
	// ProvenHighWater, so a long pause between low and high water does not
	// starve the serving tier. At/above high water everything plain is
	// archived. Zero uses the built-in default (15); 100 disables the pause
	// for plain candidates below high water.
	PlainIntakeTricklePercent int `toml:"plain_intake_trickle_percent"`
	// PublishIntakePercent keeps a small share of anonymous plain candidates
	// from public sites flowing even when the SLO latch is saturated (at or
	// above ProvenHighWater). Those are the entries the public list channels
	// publish; without this quota the list drains while encrypted protocols
	// keep flowing for the stable gate. Zero uses the built-in default (5).
	PublishIntakePercent int `toml:"publish_intake_percent"`
	// SourceExplorePercent reserves this share of the per-cycle source slots
	// for exploration sources (never fetched or still unproven), so ranked
	// productive sources cannot starve discovery of new lists.
	SourceExplorePercent int `toml:"source_explore_percent"`
	// SiteZeroYieldCycles is how many fetches a source must have attempted
	// before the stats loop reports it when it has never emitted a single
	// candidate (Total == 0) and is not in cooldown. Visibility only: scoring
	// and ordering already deprioritise such sources, but without a periodic
	// line they stay invisible until somebody opens /api/sources.
	SiteZeroYieldCycles int `toml:"site_zero_yield_cycles"`
	// Persisted-candidate re-probing: every PoolRetryInterval the pool
	// re-emits up to PoolRetryBatch candidates (oldest first) for another
	// validation pass. Dead-at-probe-time proxies often come up later.
	PoolRetryBatch    int      `toml:"pool_retry_batch"`
	PoolRetryInterval Duration `toml:"pool_retry_interval"`
	// Cap the number of candidates emitted per site per cycle (0 = no cap).
	// Huge auto-generated lists (100k+ entries) otherwise monopolize the
	// pipeline and starve fresh sites; a per-site sample keeps every source's
	// share fair while the pool_retry loop re-visits the rest.
	MaxCandidatesPerSite int `toml:"max_candidates_per_site"`
	// Cap the number of sources fetched per cycle (0 = the whole list). The
	// list is fetched in registry priority order (live output first), so a cap
	// simply spends each cycle on the most productive sources; the rest follow
	// as soon as the leader's cooldown/yield drops off.
	MaxSitesPerCycle int `toml:"max_sites_per_cycle"`
	// Cap on the persisted candidate pool (found-but-not-yet-validated
	// proxies). The pool re-probe loop re-emits pool_retry_batch every
	// pool_retry_interval, but the checker can only churn a few candidates per
	// second, so an unbounded pool grows without limit — 391k entries and
	// counting on the author's machine. Once full, new candidates are dropped,
	// which is the right behaviour: a candidate the checker has no capacity
	// for is not worth keeping.
	MaxCandidates int `toml:"max_candidates"`
	// StaticLinksFile is an optional local file (share links or a subscription
	// profile document) re-read every collector cycle and emitted with a
	// "static://<path>" source. Private/local upstreams therefore refresh like
	// any other source without being scraped over the network.
	StaticLinksFile string `toml:"static_links_file"`
}

// StorageConfig controls queue persistence.
type StorageConfig struct {
	QueueFile string `toml:"queue_file"`
	GoodFile  string `toml:"good_file"`
	// GoodFileMaxLines caps the append-only audit trail. It grows with every
	// validated proxy and used to be unbounded (20 MB / 500k lines on the
	// author's box, and the startup seed read every one of them). At the cap
	// the file is rewritten atomically down to its newest half, so the audit
	// stays useful without becoming a memory and disk leak.
	GoodFileMaxLines int `toml:"good_file_max_lines"`
	// ProvenFile is the warm-tier sidecar: the queue file stores URLs (plus an optional source suffix) but no proof timestamps, so
	// without it every restart forgets which entries had proof of life and
	// /ready reports zero until revalidation churns the pool again
	// (provenidx.go).
	ProvenFile         string   `toml:"proven_file"`
	SaveInterval       Duration `toml:"save_interval"`
	RevalidateInterval Duration `toml:"revalidate_interval"`
	RevalidateWorkers  int      `toml:"revalidate_workers"`
	MaxBytes           int64    `toml:"max_bytes"`
	// Passive telemetry: proxies that specifically served a client dial more
	// recently than this are skipped by the periodic revalidation (real time
	// serving success is fresher proof of life than an old validation stamp).
	RevalidateFreshServers Duration `toml:"revalidate_fresh_servers"`
	// Cap on the number of proxies re-checked per periodic pass (0 = no cap).
	// The queue can hold 50k+ entries and a full sweep rarely converges inside
	// one revalidate_interval; a per-pass budget (oldest first) keeps the
	// freshness rotation always making progress instead of chasing a tail
	// that grows faster than it shrinks.
	RevalidateMaxPerPass int `toml:"revalidate_max_per_pass"`
	// Cap on non-hot (cold queue) proxies re-checked per periodic pass. The
	// hot tail (entries with recent proof of life) is refreshed first; the cold
	// slice rotates oldest-check-first so dead seeds drain slowly instead of
	// consuming the whole validation budget every interval. 0 = default 256.
	RevalidateColdPerPass int `toml:"revalidate_cold_per_pass"`
	// Rate limit for feeding the seeded queue back into the validation
	// pipeline at startup (seeds per second, 0 = 200). Without it a 65k seed
	// dump floods the candidate channel and starves the collector's fresh
	// candidates and the pool re-probe loop.
	RevalidateSeedRate int `toml:"revalidate_seed_rate"`
	// Cap on how many seeded proxies are fed back into validation at startup
	// (0 = 5000). The periodic revalidation pass churns the rest; feeding all
	// 65k at once — even rate-limited — keeps the checker busy with dead seeds
	// for hours while fresh candidates wait.
	RevalidateSeedMax int `toml:"revalidate_seed_max"`
	// How many consecutive failed revalidations demote (remove) an entry
	// (0 or 1 = drop on the first failure, the pre-I3 behaviour). A single
	// failed pass is usually the wire, not the proxy: the test server
	// throttled us, DNS blipped, our uplink hiccuped. Two strikes means the
	// entry survived a full revalidate_interval between the failures, which
	// is evidence. Costs one extra pass of checking per dying entry; buys a
	// queue that does not churn on noise.
	DemoteAfterFails int `toml:"demote_after_fails"`
	// Path of the persisted candidate pool (found-but-not-yet-validated
	// proxies that are re-probed on later cycles; see collector.pool_*).
	CandidatesFile string `toml:"candidates_file"`
	// Debug output: a small rolling window of freshly validated proxies
	// (every entry passed the full checker incl. the e2e serving-path probe),
	// written as one URL per line. Point a browser directly at one of these to
	// prove whether a failure lives in the serving logic or in the pool itself.
	DebugProxiesFile string `toml:"debug_proxies_file"`
	DebugProxiesMax  int    `toml:"debug_proxies_max"`
}

// LoggingConfig controls per-category file logging.
type LoggingConfig struct {
	// Dir holds per-category log files (collector.log, checker.log,
	// serve.log, system.log). fillDefaults forces data/logs when empty; to
	// disable file logging entirely, point Dir at a path you can write and
	// ignore the files — there is no "stderr only" mode (the sink always
	// mirrors to stderr anyway).
	Dir string `toml:"dir"`
	// Every category file is rotated once it reaches MaxBytes; the newest
	// file is <dir>/<cat>.log and rotated generations are <cat>.log.1..Keep
	// (.1 oldest... keep it simple: .1 is the most recent rotated one).
	MaxBytes int64 `toml:"max_bytes"`
	Keep     int   `toml:"keep"`
	// Format selects the line format: "text" (default, stdlog-compatible
	// lines like "2006/01/02 15:04:05 collector: ...") or "json" (one JSON
	// object per line with ts, level, component, msg fields). JSON is easier
	// to ship to Loki/ELK/Datadog; text is easier to read on a console.
	Format string `toml:"format"`
}

// AlertsConfig configures optional external notification of the watchdog
// events that are already logged locally. Nothing is sent unless webhook_url
// is set; the notifier never carries proxy credentials or URLs.
type AlertsConfig struct {
	// WebhookURL receives POST requests with a small JSON alert object. It is
	// redacted from /api/config because operators commonly embed a token in
	// the path or query string.
	WebhookURL string `toml:"webhook_url"`
	// WebhookCooldown is the minimum interval between two alerts of the same
	// kind. Without it a two-minute watchdog that has already woken the
	// collector would keep posting every minute until the condition clears.
	WebhookCooldown Duration `toml:"webhook_cooldown"`
	// WebhookTimeout bounds one delivery attempt. A hung alert endpoint must
	// never stall the stats loop that owns it.
	WebhookTimeout Duration `toml:"webhook_timeout"`
}

// Config is the root application configuration.
type Config struct {
	Server    ServerConfig    `toml:"server"`
	Socks5    Socks5Config    `toml:"socks5"`
	Export    ExportConfig    `toml:"export"`
	Private   PrivateConfig   `toml:"private"`
	Checker   CheckerConfig   `toml:"checker"`
	Collector CollectorConfig `toml:"collector"`
	Storage   StorageConfig   `toml:"storage"`
	Logging   LoggingConfig   `toml:"logging"`
	Alerts    AlertsConfig    `toml:"alerts"`

	// path is where this config was loaded from. It is not a config field: it
	// is the answer to "which file is this instance running", which the admin
	// page shows next to the effective values, and which -check exists to
	// validate.
	path string
}

// Path returns the config file this instance was loaded from.
func (c *Config) Path() string { return c.path }

func validSchema(s string) bool {
	switch s {
	case "http", "https", "socks4", "socks5", "vless", "trojan", "ss", "vmess", "hy2", "hysteria2", "tuic":
		return true
	}
	return false
}

// LoadConfig reads and validates a TOML config file. When the default
// config/config.toml is absent (a standalone release binary), the embedded
// shipped defaults are used instead.
func LoadConfig(path string) (*Config, error) {
	cfg := &Config{path: path}
	var md toml.MetaData
	var err error
	if _, statErr := os.Stat(path); os.IsNotExist(statErr) && normalizeDefaultPath(path) == embeddedConfigPath {
		md, err = toml.Decode(string(configembed.DefaultTOML), cfg)
		if err == nil {
			log.Printf("config: %s not found; using built-in defaults", path)
		}
	} else {
		md, err = toml.DecodeFile(path, cfg)
	}
	if err != nil {
		return nil, fmt.Errorf("decode config %s: %w", path, err)
	}
	// BurntSushi silently ignores keys that match no struct field. That is
	// how revalidate_seed_rate/revalidate_seed_max living under [collector]
	// (while decoding into StorageConfig) shipped dead for weeks: the
	// operator's values never reached the program and nothing said so.
	if undecoded := md.Undecoded(); len(undecoded) > 0 {
		keys := make([]string, 0, len(undecoded))
		for _, k := range undecoded {
			keys = append(keys, k.String())
		}
		sort.Strings(keys)
		log.Printf("config: %s has keys this build does not understand (typo, wrong section, or a future/removed option): %s",
			path, strings.Join(keys, ", "))
	}
	if err := cfg.fillDefaults(); err != nil {
		return nil, err
	}
	return cfg, nil
}

// Accepted values of server.serve_pin_by.
const (
	// PinByConn keys the upstream pin by the full client address. Each client
	// TCP connection pins independently; a browser's parallel connections to
	// the proxy can land on different exit IPs.
	PinByConn = "conn"
	// PinByClient keys it by the client host only, so every connection from
	// one machine shares one exit IP.
	PinByClient = "client"
)

// PinKey derives the stickiness key for a client network address. With
// serve_pin_by = "client" the source port is dropped; otherwise the address is
// used as-is. An address that does not parse is returned unchanged rather than
// dropped: a pin on a malformed key is harmless, an empty key disables
// stickiness for that connection.
func (s ServerConfig) PinKey(remoteAddr string) string {
	if remoteAddr == "" || s.ServePinBy != PinByClient {
		return remoteAddr
	}
	if host, _, err := net.SplitHostPort(remoteAddr); err == nil {
		return host
	}
	return remoteAddr
}

// ContentTest is a check that must succeed through every validated proxy.
type ContentTest struct {
	Name        string   `toml:"name"`
	URL         string   `toml:"url"`
	MustContain []string `toml:"must_contain"`
}

// TestsConfig is the special config holding test server URLs and templates
// of the expected answer.
type TestsConfig struct {
	Tests []ContentTest `toml:"tests"`
}

// LoadTests reads the content-test config from disk; the shipped
// config/checkers.toml falls back to the embedded copy when the file is absent.
func LoadTests(path string) ([]ContentTest, error) {
	tc := &TestsConfig{}
	var err error
	if _, statErr := os.Stat(path); os.IsNotExist(statErr) && normalizeDefaultPath(path) == embeddedCheckersPath {
		_, err = toml.Decode(string(configembed.DefaultCheckers), tc)
	} else {
		_, err = toml.DecodeFile(path, tc)
	}
	if err != nil {
		return nil, fmt.Errorf("decode tests %s: %w", path, err)
	}
	if len(tc.Tests) == 0 {
		return nil, fmt.Errorf("tests file %s contains no [[tests]] entries", path)
	}
	return tc.Tests, nil
}
