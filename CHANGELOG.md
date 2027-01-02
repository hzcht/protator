# Changelog

All notable changes to this project are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
Tagged releases get a heading with the tag's date; unreleased work lives in
`## [Unreleased]`.

## [Unreleased]

### Added

- **Export caching and subscription UX.** The export list service now answers `HEAD`, compresses with gzip (`Accept-Encoding: gzip`, ETag over the compressed representation), supports conditional requests (`ETag`/`If-None-Match`, `Last-Modified`/`If-Modified-Since` → `304`, `Cache-Control: no-cache`), and sends subscription headers (`profile-update-interval`, base64 `profile-title`, `Content-Disposition` with format and stable flag); `format=clash` doubles as a Clash/Mihomo proxy-provider payload.
- **GeoIP refresh helper.** Added `scripts/update-geoip.sh` wrapping the official MaxMind `geoipupdate` (account/EULA required, no unofficial mirrors) with an optional `PROTATOR_RESTART=1` service restart; documented in the README.
- **Public list metadata.** `proxies.json` rows now include `asn`, `reliability` (Beta-smoothed `(ok+1)/(ok+fail+2)`), `ok_total`, `fail_total`, `served`, `checked` alongside country/latency/proof age; still no sources or credentials.
- **Admin log search.** `GET /api/logs?category=…&limit=…&q=…&level=warn|error` filters the bounded in-memory tail (case-insensitive substring text plus keyword severity: warn matches warning/warn, error matches error/panic/fatal/fail), and the Logs tab gained filter/level controls.
- **Fast publication tier floor.** `publish_proxies.py` now defaults `PUBLISH_FAST_MIN_OK=1` and `PUBLISH_FAST_MAX_LATENCY_MS=3000` (both env-overridable) so `fast.txt` does not collapse to zero while free proxies churn between revalidation passes; the generated README text uses the configured values.
- **PAC host trust on protected listeners.** When `export.token` is set and `server.listen` binds a wildcard address, `GET /proxy.pac` no longer embeds the client-supplied `Host` header; set `export.pac_proxy` explicitly for remote PAC consumers.
- **Export CORS allowlist.** Opt-in `export.cors_origins` (explicit origins only; empty = no CORS headers, `*` never matches) adds `Access-Control-Allow-Origin`/`Vary: Origin`, preflight `OPTIONS` 204 for allowed origins, and keeps preflights out of the token gate.

### Fixed

- **Private revalidation budget when check quota is exhausted.** `revalidationSnapshot` now drops private entries before slicing the pass budget when `private.monthly_check_quota` is used up, so no-op private revalidations cannot displace cold public work or skew the measured pass rate; covered by `TestRevalidationSnapshotDropsPrivateWhenCheckQuotaExhausted`.
- **Picker public-proven count.** `freshPool` now caches the number of non-private proven entries during its rebuild and returns it with the snapshot, replacing the per-pick scan of the proven slice in fallback private mode.
- **Quota API cleanup.** Removed the duplicate `PrivateQuota.Limit()` accessor (`LimitServe()` is the single reader), and documented that the dataset `source_hash` is a fixed-salt join key, not anonymization.
- **Gate-sync VMess/transport acceptance.** `deploy/gate/protator-gate-sync.py` now accepts `vmess` outbounds (with TLS, UUID, security/alter_id checks) and WebSocket `transport` objects (`type=ws`, path, Host header) that the export stable slice can emit, and allows `utls` on VMess; previously any VMess entry failed validation with `unsupported type`/`unsupported field` and put the gate in hold.

## [0.5.0-rc.3] - 2027-01-02

### Added

- **Docs landing, roadmap and installer.** Added the static GitHub Pages landing (`docs/index.html`), `ROADMAP.md`, a checksum-verifying `scripts/install.sh`, dynamic live-proxy count badges in both READMEs, and roadmap/docs-site links.

### Fixed

- **Dataset privacy and geo coverage.** Removed the full `host` field from checker dataset rows (only `/24`/`/48` prefix, port, schema and hashed source remain) and split geo into `entry_asn`/`entry_country` (recorded for failed checks too) and `exit_asn`/`exit_country` (successful checks only); updated the `config.toml` and architecture promises.
- **Shadow scorer documentation.** Softened the offline Brier claim to note the host-memorization caveat, required separate promotion evaluation on first-seen candidates and reprobes, and documented that weights reset at restart.
- **Private eviction protection.** `Bucket` now refuses a newcomer when every resident entry is private instead of evicting a protected private entry; covered by `TestEvictionRefusesPublicOverPrivate`.
- **`proxy.Validate` resources and cancellation.** `Checker.Close` now releases GeoIP readers and the dataset writer, `Validate` closes it on return, clips each check budget to the context deadline and stops between protocol attempts on cancellation; it never writes the daemon queue/audit files.
- **Installer and landing quickstart.** `scripts/install.sh` resolves the latest stable release via `/releases/latest` (prereleases require an explicit `VERSION`), and the landing Docker example sets `PROTATOR_*_LISTEN` so published ports work.

## [0.5.0-rc.2] - 2027-01-01

### Added

- **Standalone release binary and public Go API.** The default `config.toml`, `sites.txt`, `regexp.txt` and `checkers.toml` are embedded (`github.com/hzcht/protator/config`), and `LoadConfig`/`LoadSites`/`LoadRegexLines`/`LoadTests` fall back to them when the shipped default files are absent, so a downloaded release binary runs in an empty directory; `writeFileAtomicTo` creates missing parent data directories. Added `proxy.DefaultConfig`, `proxy.Validate`, `proxy.DialThrough`, `CheckResult`, and the runnable example `examples/validate/main.go`.
- **Admin dashboard preview.** Added `docs/assets/dashboard.gif` to README.md and README.ru.md; `.gitattributes` marks image assets binary.

## [0.5.0-rc.1] - 2027-01-01

### Highlights

- Private/paid proxy pool (`[private]`) with independent monthly serve/check quotas, per-class metrics and public fallback.
- Remote gate TLS with export certificate watchdog and distinct `gate_tls` alerts; public list on the orphan `proxies` branch.
- Checker outcome dataset plus online hashed logistic-regression shadow scorer (measurement-only), adaptive revalidation, ASN allowlist and container onboarding.
- Nested-module packaging makes `go install` and pkg.go.dev work; release pipeline validates a clean `go install @tag`.

### Added

- **Release and trust hardening.** Export TLS certificate is covered by the cert watchdog (`export_cert_expiry`); gate-sync reports TLS verification failures as a distinct `gate_tls` webhook kind; CI checks nested module tags against `go.mod` and a release job runs a clean `go install @tag`; shadow scorer has an invariant test against wiring into the picker/dial path; Grafana dashboard has a private-class traffic/quota panel.
- **Source list cleanup.** Removed 61 `not_found` URLs from `config/sites.txt` (653→592 sources), keeping the backup in `.opencode/backup/sites.txt.bak-20270101`.
- **Module packaging for `go install` / pkg.go.dev.** The vendored `goproxy` and `hysteria` forks are now nested Go modules referenced by module path and tag (`github.com/hzcht/protator/third_party/...`) instead of local `replace` directories stripped from the published module zip; added pkg.go.dev and Codecov badges/links plus Codecov upload in CI.
- **Shadow check-outcome predictor.** Opt-in `checker.shadow_scoring` runs an online hashed logistic-regression predictor (schema, port, reprobe flag, source hash, `/24`/`/48` prefix and host features, SGD with L2) in parallel with each check; it never affects check selection or the serving path, emits `shadow_p` into the dataset and exposes calibration counters (`shadow_predictions_total`, `shadow_brier_milli_total`).
- **Source attribution across restarts.** `data/proxy.lst` lines now carry the optional `\t<source>` suffix (parsed back by `ReadQueue`, class marked private for `private://`); previously a restart dropped the `sites.txt` origin of seeded proxies, which starved the public publication feed and per-source counters.
- **Adaptive revalidation.** Revalidation ordering (hot/cold snapshot and pass queue) now weights the age of the last successful check by predicted hazard from lifetime ok/fail survival, check strikes, serving failure streaks, slow checks and young-proxy uncertainty instead of sorting by timestamp alone; equal health keeps oldest-first rotation.
- **Private quota and per-class counters.** Independent `private.monthly_serve_quota` and `private.monthly_check_quota` budgets per UTC month (persisted in `private.quota_file`): serving exhaustion excludes private entries from picks with public fallback and one `private_quota` alert; check exhaustion pauses private validation/revalidation without dropping entries, serving unaffected, with one `private_check_quota` alert; added `private_checks_total`, `private_checks_passed_total`, `private_served_total`, `public_served_total`, `private_quota_blocked_total`, `private_quota_exhausted` and `private_quota_checks_exhausted`.
- **ASN serving allowlist.** `server.serve_asns` restricts serving picks to proxies whose GeoIP exit ASN is in the list (`AS12345` or bare number), combined with `serve_countries` (AND), hot-reloadable like the country list.
- **Publication on orphan branch.** `deploy/publish_proxies.py` now publishes to the orphan `proxies` branch (files at the branch root; `LIST_BRANCH`/`LIST_FOLDER`/`LIST_REMOTE` override, the branch is created orphan on first run) instead of `master/protator-proxies/`; master keeps only a stub `protator-proxies/README.md`.
- **Private/paid proxy pool.** `[private]` loads operator-owned proxies from a local share-link/subscription file under `private://<path>`: validated like public entries, persistent class (`data/private.lst`), sticky by key (private wins on public collision), protected from capacity eviction and SLO pause, never exported or published, with `fallback` hysteresis or `priority` picker mode.
- **Remote gate TLS.** Export listener supports `export.tls_cert_file` + `export.tls_key_file` (both required together); `protator-gate-sync.py` accepts `PROTATOR_EXPORT_URL=https://...`, `PROTATOR_EXPORT_TOKEN` (Bearer header) and `PROTATOR_EXPORT_CA` for certificate verification, reporting TLS verification failures separately.
- **Checker outcome dataset.** Opt-in `checker.dataset_file` appends one JSONL row per validation outcome (schema, host, port, ASN, country, `/24` or `/48` prefix, hashed source, ok, fail stage, latency, reprobe) and rotates at 64 MiB; no credentials, URLs or raw sources are written.
- **Publication intake quota.** `collector.publish_intake_percent` (default 5%) keeps anonymous plain candidates from public HTTP(S) sources flowing even while the SLO latch is saturated at/above `proven_high_water`, so the public list no longer drains when encrypted candidates take the checker budget; private/static sources and credentialed candidates never bypass.
- **Container onboarding.** Added a narrow env override layer (`PROTATOR_HTTP_LISTEN`, `PROTATOR_HTTPS_LISTEN`, `PROTATOR_SOCKS5_LISTEN`, `PROTATOR_ADMIN_LISTEN`, `PROTATOR_EXPORT_LISTEN`, `PROTATOR_PROXY_AUTH`, `PROTATOR_ADMIN_TOKEN`, `PROTATOR_GEOIP_DB`, `PROTATOR_GEOIP_ASN_DB`) applied before `-check`, plus `deploy/docker-compose.yml`; the README Docker quickstart now works with the shipped image without mounting a custom config, and GeoIP databases can be mounted for country/ASN filters.

- **Publication tiers and metadata.** `publish_proxies.py` now also writes `fast.txt` (at least 2 checks and latency ≤ 2 s), `proxies.json` (schema/host/port/country/latency/proof age, no sources), and a shields.io endpoint `badge.json`; `stats.json` carries `fast_total` and stale runs mark the badge stale too.

## [0.4.0] - 2026-12-31

### Highlights

- VMess and WebSocket transports broaden supported subscriptions alongside VLESS, Trojan, Shadowsocks, Hysteria2 and TUIC.
- Multi-arch Docker images on GHCR and six release targets with build-provenance attestations.
- Export token auth, per-IP rate limit, country/ASN filters and PAC endpoint; nightly fuzzing and CodeQL.

### Added

- **Anonymous proxy publication.** Standalone `deploy/publish_proxies.py` (10-minute `protator-publish.timer`, no app code or app config) reads the admin API, filters credential-free `http`/`https`/`socks4`/`socks5` proxies from public `sites.txt` sources (defaults: `PUBLISH_MIN_OK=1`, `PUBLISH_MAX_LATENCY_MS=10000`, `PUBLISH_MAX_PER_SCHEMA=500`), writes `protator-proxies/` (per-protocol files plus `all.txt`, `README.md`, `stats.json`, `LICENSE`) with a 6-hour stale marker and `publish_hold` alert, and commits it to the same repository with `[skip ci]`.
- **Distribution.** Added a multi-stage `Dockerfile` (static binary, `with_utls`, no browser) and `docker.yml` workflow publishing multi-arch images to GHCR (`linux/amd64`, `linux/arm64`, `linux/arm/v7`); the release job now also builds `linux/arm64`, `linux/armv7`, `darwin/amd64` and `darwin/arm64`.
- **Ops extras.** Added `deploy/grafana-dashboard.json` for the Prometheus scrape endpoint, `GET /proxy.pac` on the export listener (`export.pac_proxy`, derived from `server.listen` when empty), `country`/`asn` filters on the export snapshot query, and optional `export.token` gating of export requests.
- **VMess protocol.** Added VMess AEAD dialing via `sing-vmess` (raw TCP/WebSocket, TLS/plaintext, `auto`/`aes-128-gcm`/`chacha20-poly1305`/`none`, optional `alterId`), `vmess://` base64 JSON share-link parsing/rendering, VMess outbounds in Xray/sing-box/Clash subscriptions, and VMess in the stable slice and Clash/Xray/sing-box exports (with ws transport fields); `grpc`/`xhttp` remain rejected, and an in-process TLS VMess echo test covers the dialer.
- **VLESS/Trojan WebSocket transport.** Share links, Xray/sing-box/Clash subscriptions and proxy lines now accept `type=ws` with `path`/`host`: the URL round-trip preserves the fields, the dialer performs the HTTP/1.1 WebSocket upgrade over TLS/plain TCP, and VLESS Vision is rejected over ws. `grpc`/`xhttp` remain rejected.
- **Export rate limit.** `export.rate_limit_per_min` caps export requests per client IP per fixed minute window (0 disables; 429 + `Retry-After`, counter `export_rate_limited_total`).
- **SOCKS5 session pinning.** With RFC 1929 auth enabled, the username is used as a sticky session key (`u=<username>`), so connections sharing a configured user keep one pinned upstream across connection churn.
- **Supply-chain and fuzzing.** Added nightly fuzzing for subscription parsing and extractor passes (spys/XOR, `document.write`, base64), a CodeQL workflow, a coverage summary step in CI, and build-provenance attestations for release artifacts.
- **Repository hygiene.** Removed the unused `util` package and the `docs/ARCH.md` stub, moved the operator runbook to `docs/OPS.md`, and added `SECURITY.md`, `CONTRIBUTING.md`, issue/PR templates, Dependabot config and `third_party/README.md` with the fork sync policy.

### Fixed

- **Candidate pool persistence.** Pool lines now serialize every protocol field through the same Candidate-to-Proxy converter used by checks: Shadowsocks, Hysteria2, TUIC and VLESS fingerprint survive compaction. The compaction loop recovers from panics inside its iteration and repairs the in-flight state so one bad rewrite cannot stop compaction or deadlock shutdown.
- **JS string builtins.** `substr(start, length)` uses length semantics, `slice` supports negative indices, and integer expressions accept a leading sign.
- **Subscription sniffing.** A YAML document claims parsing only when a `proxies` list is actually present, so prose containing the word falls through to regex extraction.
- **Collector dedup.** The recently-seen gate keys on the full candidate identity, credentials included; a credentialed proxy on a seen host:port is no longer suppressed.
- **Request body retries.** A request with a body retries only when `GetBody` can re-arm it, matching net/http closing the body on every failed attempt.
- **CONNECT idle teardown.** An idle tunnel now stops the client-to-tunnel leg too, and the TUIC dialer closes a late stream that arrives after its context expired.
- **Admin CSRF and config redaction.** Same-origin checks compare authority including the port (scheme defaults 80/443), and `/api/config` redacts `chain_proxy`.
- **Watchdogs.** The revalidation-doubt watchdog reads real per-minute deltas (the baseline advanced before the check), and `empty_queue` re-arms after an alert.
- **SOCKS5 bind and replay.** The SOCKS5 listener binds synchronously so a bind failure is fatal before startup completes, and the browser fallback runs pages concurrently without installing Playwright from the fetch path.
- **Content tests and caches.** Content probes return as soon as every test failed instead of burning the budget, and transport-cache eviction counts only the entry it removed.
- **Config defaults warnings.** `pick_fresh_window` compares effective values so an omitted `revalidate_interval` still warns, and an invalid `logging.format` logs the value it rejected.
- **Probe cleanup.** GeoIP readers are closed when the content-test file fails to load, and the collector drops the dead rotation window and keeps the cycle cap only as a safety net.
- **Hot reload without data races.** Config reload builds a new snapshot and publishes it atomically to the checker, collector and admin; workers read an immutable snapshot instead of sharing fields mutated in place.
- **Shutdown joins background cycles.** The collector, seed revalidation, save/stats/reprobe/revalidate/smoke loops, admin and export goroutines are tracked by a WaitGroup and awaited after the drain and worker stop, before the final queue save, pool close and protocol-client shutdown.
- **Timeout classification.** `isTimeoutErr` uses `errors.As`, so wrapped timeout errors are recognized; documentation corrected for front sharing, `Waste` body, `chain_proxy` redaction and TLS ALPN.
- **Admin listener shutdown.** `mixedListener.Close` aborts connections parked in the first-byte sniff, so a silent client cannot delay admin server shutdown by the 5s sniff window.
- **Collector response handling.** Direct and via-proxy fetches share one response-processing helper (validators, fingerprint, extraction, unchanged-content checks); stale comments and the `tests_file` default note were corrected.
- **Extractor stages.** The monolithic `extract` walk is split into named passes (share links, credentialed forms, scheme, bare IPv4, IPv6, spys, site patterns) over a shared `extractRun` state with identical gates and candidate-cap semantics.
- **Orphan temp sweep.** The debug proxy list writes through the shared `.debug-*.tmp` pattern, so the startup sweep finds its orphans regardless of the configured filename; the sweep doc now lists every pattern it covers.
- **Stats loop watchdogs.** `statsLoop` is split into a `statsState` with per-watchdog methods (queue shrink, zero-yield sources, dial failures, revalidation doubt, probe outage, empty queue) over the same minute baseline; `evalAtob` accepts base64url; self-signed certificate serial errors are returned; stale doc comments were corrected.
- **Admin sites editor.** `handleSites` is split into GET/POST/DELETE handlers sharing one JSON body decoder and target list; DELETE now combines `url` and `urls[]` the same way POST does. Backup write failures for `sites.txt` are logged instead of ignored.
- **Fetch telemetry and service wiring.** `recordFetchKind` takes a named `fetchOutcome` struct instead of eleven positional arguments; `runService` is split into logging setup, orphan sweep, drain/stop and start phases.
- **Serving and admin hardening.** Evictions go through one helper counting only an actual `Bucket.Remove`; a SOCKS5 relay error closes both legs so the peer unblocks; the SOCKS5 listener closes on context cancellation; `security=tls` with a REALITY `pbk` is rejected; `logTail.last(0)` returns an empty list and failed log-file opens are reported to the write-failure counter; the admin rate-limit map has a hard cap and the stats recorder re-arms after a panic.
- **Dialer state and misc.** Failed dial attempts inside `DialContext` are recorded in the per-request tried set (serialized), a chain_proxy init failure is logged, loop-known bypass honors `chain_proxy`, `Seed` notifies subscribers of inserted proxies, the startup subscribe/seed race is closed, the browser timeout leaks the wedged page instead of racing Close, SOCKS5 uses a single total handshake deadline, TUIC reuses `encoding/hex`, Shadowsocks padding is 1..256 with one-pass chunk assembly, `cli` drops a dead branch, and stale comments/NOERR notes are fixed.
- **Admin accept pump and UDP upstreams.** `mixedListener` sniffs connections concurrently off the accept loop, so one silent client no longer stalls the admin listener for 5s during shutdown; SOCKS5 UDP upstream selection honors `serve_countries` and the tunnel dials through `chain_proxy` when configured.

### Changed

- **Module path and entrypoint.** Renamed the module from `protator` to `github.com/hzcht/protator`, moved the binary entrypoint to `cmd/protator/main.go`, and moved the Windows operator scripts to `scripts/`; `go install github.com/hzcht/protator/cmd/protator@latest` now works. CI, Docker, deploy and documentation paths were updated.
- **README landing.** Added badges, a data-flow diagram, a table of contents, a Limitations table, bash quickstart blocks and a responsible-use section; links updated for `docs/OPS.md`.
- **Self-IP probe services.** `ip-api.com` was dropped from `checker.self_ip_urls` (45 req/min free tier answered 502/EOF under the checker rate) and replaced with `icanhazip.com`. A self-IP URL failing three consecutive races is cooled down for two minutes; a success resets the streak.
- **Collector cycle interval** default `cycle_sleep` went from 25m to 10m: a cycle drains in 2-4 minutes and the checker then sat idle for ~20 minutes.

## [0.3.2] - 2026-12-28

### Fixed

- **Attempt clock vs candidate budget.** Exhausting one attempt's
  `total_timeout` no longer skips the rest of `probe_order`; only a drained
  candidate deadline breaks the loop. `fullCheck` rejects a non-positive
  budget, `e2eProbe` clips its socket deadline to the attempt clock, and a
  recovered panic in `confirmExitIP` fails the check instead of passing.
- **Gate-hold alert on sync failures.** `protator-gate-sync.py` counts fetch,
  validation and install failures towards the hold clock, validates corrupt
  state timestamps, writes hold state atomically, and contains malformed
  webhook URLs without echoing them.
- **Backup script diagnostics.** `backup.sh` validates `PROTATOR_BACKUP_KEEP`,
  cleans a temp archive on interruption, reports a failed install and guards a
  leading dash in the config basename.

### Added

- **Finer check-duration buckets.** `check_duration_*` and
  `check_pass_duration_*` split the 60-230s bucket at 90s and 120s
  (`le_90s`, `le_120s`) so the effect of the whole-attempt clock fix on the
  slow tail stays visible.

## [0.3.1] - 2026-12-27

### Added

- **Load-smoke and gate-hold alerts.** `deploy/load-smoke.sh` posts a
  `load_smoke` (`critical`) webhook event when any front misses PASS, and
  `deploy/gate/protator-gate-sync.py` posts one `gate_hold` (`warning`) event
  per hold episode after `PROTATOR_HOLD_ALERT_SECONDS` (default 600s); both use
  the existing `{kind,severity,message,time}` payload and stay log-only when
  no URL is configured.
- **Prometheus scrape example.** `deploy/prometheus.yml` shows a token-file
  scrape job for `/api/metrics?format=prometheus`; `main/OPS.md` lists the
  useful series and a curl alternative.
- **State backup.** `deploy/backup.sh` with `protator-backup.{service,timer}`
  snapshots `proxy.lst`, `good_proxies.last`, `proven.idx`, `sites.idx`,
  `candidates.lst` and `config.toml` into a mode-600 daily archive (keeps 7)
  and optionally rsyncs it to `PROTATOR_BACKUP_REMOTE`; restore procedure is
  in `main/OPS.md`.
- **Periodic load smoke.** `deploy/protator-load-smoke.timer` runs
  `deploy/load-smoke.sh` every 12h (a light `servertest/stress.sh` pass, 200
  requests per front) and appends one PASS/FAIL summary line per front to
  `data/load-smoke.log`.

### Changed

- **SLO intake trickle and low water.** `collector.proven_low_water` default
  is 220 (was 150) and `collector.plain_intake_trickle_percent` (15) admits a
  deterministic share of plain candidates while the latch is paused below high
  water, so long pauses between low and high water no longer starve the serving
  tier; at/above high water plain intake stays fully paused.
- **QUIC client cache idle.** Hysteria2/TUIC clients stay cached for 20 minutes
  (was 30 seconds), covering the 15-minute revalidation cadence and cutting
  repeated handshakes.
- **Zero-yield probe.** `collector_zero_yield_sources` counts only sources that
  are due now; parked and backed-off sources drop out of the gauge and log
  until their next due time.

### Fixed

- **Whole-attempt check clock.** `fullCheck` stages (`ip`, TLS honesty, leak,
  e2e, confirm/content) now clip their timeouts to one attempt deadline instead
  of restarting the full attempt budget from a fresh context; a multi-stage
  pass can no longer outlive `check_budget`/`total_timeout` (the tail that
  landed 17.8% of passes in the 60-230s bucket under `check_budget=90s`).

### Removed

- **Unwired ACME manager and configuration.** `proxy/acme.go` and the
  `server.acme_enabled`/`acme_email`/`acme_dir`/`acme_ca_server` keys were
  removed: the manager had no callers and could not complete a TLS-ALPN-01
  order (no `acmeIdentifier` extension, CSR key discarded), while the 0.2.1
  entry advertised it as active.

## [0.3.0] - 2026-12-23

### Added

- **Source hygiene.** `collector.site_not_found_exclude_after` (3) excludes
  repeated 404/410 sources after 3 failures instead of waiting for the generic
  threshold; `collector.site_zero_yield_park_cycles` (6) parks sources that
  have never emitted a single candidate for `site_park_duration`;
  `collector.low_yield_candidates_per_site` (100) caps per-cycle candidates
  from low-yield sources so dead lists stop feeding thousands of checks.
- **Serving self-smoke.** `server.smoke_interval` (6h) sends two requests
  through each local HTTP/HTTPS/SOCKS5 front using `server.smoke_url` (default
  `http://checkip.amazonaws.com/`, `"off"` disables), keeping serving-path
  metrics fresh on quiet deployments.
- **Pass-duration metrics.** `check_pass_duration_*` counters split successful
  checks into the same duration buckets as all checks, so `check_budget`/stage
  timeout tuning can distinguish slow passes from slow failures.
- **JSON log format.** `logging.format` ("text" default, "json") emits one
  JSON object per line with ts, level, component, msg fields to the per-category
  files and stderr, for shipping to Loki/ELK/Datadog. Text format is unchanged.
- **Hot-reload config.** `POST /api/config/reload` re-reads the config file and
  applies hot-reloadable fields (SLO water marks, exploration quota,
  failure-kind park/exclude, check budget, alert webhook, export refresh)
  without restarting listeners. Listener/TLS/auth/admin/logging changes
  are reported as skipped and require a restart.
- **Prometheus metrics with labels.** `GET /api/metrics?format=prometheus`
  emits labeled families (`protator_client_requests_total{front=...}`,
  `protator_check_failures_total{stage=...}`,
  `protator_dial_failures_by_class_total{class=...}`), serving-latency
  histograms (`protator_serve_dial_seconds`, `protator_serve_ttfb_seconds`),
  and `protator_*` gauges alongside the flat counters.
- **CLI actions.** `protator -status`, `-sources`, `-reload` act on a running
  instance via its admin API (config resolves `admin_listen` and
  `admin_token`; `-admin-url`/`-token` override).
- **Richer 24h history.** The stats ring now also records `queue_proven`,
  `served_ok_per_min` and `reval_dropped_per_min`, plotted on the admin
  dashboard chart.
- **Per-client-IP serving limit.** `server.client_rate_limit_per_min`
  (0 = off) caps requests/sessions per client IP on the HTTP, HTTPS and SOCKS5
  fronts in a fixed one-minute window; rejections return 429 and count in
  `front_rate_limited_total`.
- **SOCKS5 UDP ASSOCIATE.** The SOCKS5 front now answers UDP ASSOCIATE
  (RFC 1928), relaying datagrams through a live SOCKS5 upstream and applying
  `server.deny_destinations` per datagram; without a SOCKS5 upstream the
  association is refused with `0x07`.
- **Source quality history.** `SiteStat.History` keeps an hourly ring of live
  yield samples (up to 48 hours) persisted in `sites.idx` and exposed as
  `history` in `/api/sources`.
- **Export format converters.** `format=clash` returns a Clash/Mihomo
  `proxies:` YAML fragment, `format=xray` returns `{"outbounds":[...]}` Xray
  JSON (hysteria2/tuic skipped), and `format=v2rayn` returns a base64
  subscription of share links.
- **Geo-aware routing.** `server.serve_countries` restricts serving picks to
  proxies whose GeoIP exit country is in the allowlist; empty disables the
  filter, unmatched queues fail with a dedicated error, and the list is hot
  reloadable via `/api/config/reload`.
- **Proxy chaining.** `server.chain_proxy` tunnels every serving-path
  connection to the selected pool proxy through a fixed http/https/socks5
  upstream (`client -> protator -> chain_proxy -> pool proxy -> target`).

### Changed

- **Revalidation demote default.** `storage.demote_after_fails` defaults to 3
  instead of 2; two strikes dropped ~20% of the checked pool per pass on
  flaky nights.

### Fixed

- **False captcha classification.** Captcha/blocked detection now runs only on
  HTML responses, so proxy/config lists served as `text/plain` that mention
  "captcha" or hostnames like "hcaptcha.com" are no longer parked for 24h.
- **False `save_stale` health beat.** The save loop refreshes the save beat on
  clean ticks too, so a quiet queue between collector cycles is no longer
  reported as a stuck saver; a failing dirty save still turns stale.
- **Gate-sync holds the last active config.** When the stable export is
  transiently empty (protator restart), gate-sync keeps the last active gate
  config and reports `state=hold` instead of switching to fail-closed;
  fail-closed still applies when there is no prior active config.

## [0.2.0] - 2026-12-21

### Added

- **SLO intake controller.** `collector.proven_low_water` (150) and
  `proven_high_water` (350) gate plain candidate intake on the proven count
  with hysteresis. At/above high water plain candidates are archived to the
  candidate pool (`collector_intake_deferred_total`) while encrypted protocols
  keep flowing for the stable slice; intake resumes at/below low water.
- **Failure-kind source policy.** Fetch failures are classified (`not_found`,
  `captcha`, `blocked`, `rate_limited`, `network`, `other`): 404/410 parks a
  source for `site_park_duration` (24h) at once, captcha/blocked after
  `site_max_fails`, network errors back off exponentially from `site_cooldown`,
  429 honors `Retry-After`; `site_exclude_after` (5) consecutive failures
  exclude a source for `site_exclude_duration` (168h, auto-revived, never
  removed from `sites.txt`). `SiteStat` persists `fail_kind` and
  `excluded_until`; `/api/sources` exposes both.
- **Exploration-quota source selection.** `collector.source_explore_percent`
  (15) reserves cycle slots for exploration (never-fetched/unproven) sources
  and fills the rest in due-urgency order (priority breaks ties) with backfill.
- **Low-priority re-probing.** `PoolReprobeLoop` runs only between the proven
  low/high-water marks and while the candidate channel is below a quarter of
  its capacity, taking ~10% of measured check throughput.
- **Hot-focused revalidation.** Periodic revalidation refreshes the whole hot
  tail plus the oldest `storage.revalidate_cold_per_pass` (256) cold entries
  instead of the entire live queue.

### Fixed

- **Bounded plain intake on resume.** `Collector.emit` re-checks the SLO latch
  while emitting a source's list and archives plain candidates to the pool
  once the checker channel holds 1/8 of its capacity, instead of blocking a
  full cycle behind a full channel.
- **Revalidation protects the serving tier.** The pass budget goes to the hot
  tail before the cold rotation, and a successful serving dial inside
  `pick_fresh_window` counts as proof of life, so recently-served proxies no
  longer age out between checks.
- **Source policy input fixes.** Proxy-fault attempts no longer charge their
  status kind or `Retry-After` to the target source; 503 counts as
  rate-limited and a retried 304 as not-modified; due selection keeps urgency
  order so ranked sources do not starve; excluded sources are not counted as
  successful fetches.
- **Legacy source state migration.** `sites.idx` version 2 rows with a failure
  streak and no failure kind load with the streak reset, keeping cooldown and
  next-due timestamps.

## [0.2.0-rc.1] - 2026-12-20

### Added

- **Build identity in `-version` and `/health`.** `protatorVersion` is the
  hand-maintained semver (`internal/app/version.go`); commit, date and dirty
  flag come from `debug.ReadBuildInfo`. `/health` exposes `version`, `commit`,
  `build_date` and `dirty`.
- **CI release pipeline on `v*` tags.** The `release` job runs after
  `test-race`, `quality` and `build-windows`, fails when the tag differs from
  `protatorVersion` or the CHANGELOG section is missing, builds `linux/amd64`
  and `windows/amd64` with `with_utls`, writes `SHA256SUMS` and publishes the
  GitHub release. Hyphenated tags publish as prereleases.
- **TLS honesty breakdown.** `check_tls_inconclusive_dial_total`,
  `check_tls_inconclusive_timeout_total` and `check_tls_handshake_failed_total`
  split the inconclusive probes by cause; the verdict is unchanged.
- **Per-source scheduling and content fingerprints.** `collector.state_file`
  (`data/sites.idx`) persists ETag/Last-Modified, body SHA-256, candidate-set
  hash, unchanged streak, quality window, `NextDue` and the extractor
  fingerprint (algorithm version plus ordered `regexp.txt` lines) each cycle
  through `writeFileAtomicTo`. A matching body hash skips `Extract`; a changed
  extractor fingerprint resets validators and makes every source due now.
- **Due-only cycles and backoff.** `Collector.Run` walks due sources only
  (never-fetched first, then longest overdue), capped at `max_sites_per_cycle`;
  a forced wake is a priority-ordered pass. Unchanged sources back off
  2x/4x/8x up to 6h, changed ones stay at `cycle_sleep`. Counters:
  `collector_sites_unchanged_total`, `collector_sites_skipped_not_due_total`.
- **Recent-quality bands.** Productive proven > exploration > low-yield proven >
  failing > cooling. Fresh emissions open a 2h trial (a 200-candidate zero-live
  burst ends it early), low-yield proven poll 4x rarer, a live pass recovers
  immediately. `SiteRegistry.SetProbeOutage` freezes demotions during a probe
  outage and treats the outage span as neutral time.
- **Extraction is bounded.** 20k unique candidates per page (deterministic
  first-N) and per-pass match caps keep a generated page from allocating
  hundreds of MB before `max_candidates_per_site` sampling; candidate-set
  fingerprints cover the kept prefix, `BodyHash` the full body. `ExtractCached`
  was removed because its candidate strings pinned whole page bodies (~300 MB
  live heap in pprof).
- **The first cycle waits for startup seeds.** `RevalidateSeeded` closes a done
  channel and `startCollector` waits up to 35 s, so a cold fresh flood cannot
  starve seeds and leave the stable gate fail-closed after a restart.
- **Restored proofs reach the hot tail.** `/ready` works right after a warm
  restart; startup seeds prioritize encrypted proven proxies; a dedup
  revalidation folds the new proof (okTotal, latency, slow/TLS-honesty
  evidence) onto the resident entry.
- **Vendored goproxy CONNECT patch.** `./third_party/goproxy` replays bytes
  pipelined with CONNECT (a TLS `ClientHello`) via `bufferedClientReader` and
  forwards half-close methods.
- **Stable export slice.** `[export].stable_size` (12) and `?stable=1`:
  encrypted schemas only, at least two successful proofs, no revalidation or
  serving failure streak, non-slow, non-forged TLS, fresh within 30 min,
  TLS-required for VLESS/Trojan. Ranked by proof count, latency, freshness, TLS
  honesty and key. `format=singbox` (needs `stable=1`) emits sing-box outbounds
  with deterministic `pt-<10 hex>` tags; empty slices serialize as `[]`.
- **Home-gate consumer.** `deploy/gate/`: `protator-gate-sync.py` (systemd
  timer, every 2 min) polls the loopback export, validates the stable list and
  renders a dedicated sing-box config with its own VLESS inbound (`8444`) and a
  fail-closed `block` when no stable tunnels exist. Installs atomically and
  restarts `protator-gate.service` only on change. Needs `AF_NETLINK` and
  `CAP_NET_ADMIN`/`CAP_NET_RAW`.
- **Probe-outage watchdog.** `probe_outage` (critical) after 15 min and at least
  5000 checks with no pass, one `probe_recovered` info on the first pass,
  counted in `probe_outages_total`. Idle minutes are not silence.
- **Certificate-expiry watchdog.** One `cert_expiry` warning entering the
  30-day window and one critical at expiry, counted in `cert_alerts_total`. A
  broken configured pair only makes expiry unknown.
- **Fresh vs re-probe counters.** `fresh_checks_*` (collector intake, startup
  seeds) and `reprobe_checks_*` (persisted re-probes) sum to `checks_total`; the
  `queue:` line prints `fresh/s` and `reprobe/s`.
- **Service wiring tests.** `Run` delegates to `runService(ctx, procCancel,
  cfg)`; `wiring_test.go` drives the full start (pipeline, worker, three
  fronts, token gate, WebSocket, shutdown, export, save loop, beats,
  `-version`/`-check`) and the `checkConfig` failure modes. `internal/app`
  coverage 62.6% → 80.7%.
- **Two extractor row shapes.** `<td class='fpl-ip'>ip<span
  class='fpl-port'>:port</span>` (free-proxy-list family) and Markdown
  `|ip|port|` rows; `regexp.txt` 62 → 64.
- **VLESS REALITY and Vision.** REALITY runs TLS 1.3 over
  `metacubex/utls` (X25519, HKDF-SHA256 `REALITY`, AES-GCM session ID,
  Ed25519 `HMAC-SHA512` certificate check). The data plane uses
  `sagernet/sing-vmess/vless`; Vision needs `-tags with_utls`. Invalid
  UUID/flow/pbk/sid/fp/type/security combinations are rejected during
  extraction; `spider` bytes are no longer appended.
- **TUIC v5.** `tuic://` links are parsed, validated, served and persisted
  (`proxy/tuic.go`, `proxy/tuic_dial.go`) over `sagernet/sing-quic/tuic`:
  `version=5`, `sni`, `alpn`, `insecure`, `congestion_control`,
  `udp_relay_mode`, `zero_rtt`, `heartbeat`. UDP relay is not exposed, TCP
  pre-dial is skipped, export accepts `schema=tuic`.
- **Hysteria2.** `hy2://` and `hysteria2://` over `apernet/hysteria/core/v2`:
  `auth`, `sni`/`peer`, `insecure`, no-auth servers, per-stream TCP targets.
  Salamander, port hopping, `pinSHA256` and UDP relay are rejected; TCP
  pre-dial is skipped for UDP-only servers; export accepts `schema=hy2`.
- **Shadowsocks.** `ss://` over the TCP dial path (`proxy/shadowsocks.go`):
  2017 AEAD (`aes-128-gcm`, `aes-256-gcm`, `chacha20-ietf-poly1305`) and SIP022
  (`2022-blake3-*`), SIP002 and legacy base64 forms. `rc4-md5`, stream ciphers,
  `plugin=` and unknown methods are rejected at extraction. Method and password
  join the identity; export accepts `schema=ss`.
- **Credential funnel counters.** `credentialed_emitted_total`,
  `credential_checks_total`, `credential_checks_passed_total` and
  `credentialed_pooled_total` follow a credential through extraction, check and
  pool without rendering it. `fail_closed_would_reject_total` shadows lenient
  picks that `serve_require_proven` would reject; `via_proxy_schema_skipped_total`
  counts schemas filtered before a retry is spent.
- **Watchdog webhooks (`[alerts]`).** `webhook_url`, `webhook_cooldown` (15m)
  and `webhook_timeout` (5s) turn the watchdogs into JSON POSTs with a per-kind
  cooldown. The URL is redacted in `/api/config` and never logged;
  `webhook_sends_total`/`webhook_failures_total` expose delivery.
- **Admin rate limit.** `server.admin_rate_per_minute` (60) on mutating methods
  after the token check, `RemoteAddr` only, 64 KiB body cap, 429 with
  `Retry-After`, counted in `admin_rate_limited_total`.
- **Export schema filter.** `GET /?schema=socks5|http|https|socks4|vless|trojan|ss|hy2|tuic`
  filters the snapshot before `count`; unknown values get 400. The list stays a
  stale-by-design random sample and credentials ride `Proxy.URL()`.
- **Admin certificate visibility.** `/health` reports `not_after`, `days_left`,
  `expiring_soon` and `expired` for the admin TLS pair. No hot reload.
- **Fuzz targets.** `proxy/fuzz_test.go` seeds `ParseProxyLine`,
  `splitCredentialColumns` and the trojan/vless share-link parsers with hostile
  inputs.
- **CI coverage.** Ubuntu re-runs CONNECT/SOCKS5/pool/transport tests with
  `-count=2 -race`; Windows also runs `go test ./... -count=1`.
- **Audit ledger split.** `problems.md` keeps §0, §3, §8 and the live §32
  ledger; passes 0–31 are in `problems-archive.md`. `proxy/store.go` split into
  readers and `store_write.go`.
- **Validation death counters.** Every failed check charges one
  `check_fail_<stage>_total` (predial/ip/leak/e2e/content/connect/budget) and
  every fresh check one `check_duration_<band>_total`; the TCP pre-dial is timed
  separately (`check_tcp_dials_total`, `check_tcp_ns_total`,
  `check_tcp_timeouts_total`). The stage survives through an `errors.Is`-
  transparent wrapper. Rechecks stay in `reval_checked_total` and out of the
  histogram.
- **Check deadline.** `checker.check_budget` (60 s) starts at the first pre-dial
  and covers every stage (`0` disables). One TCP pre-dial per host:port instead
  of one per protocol; `attemptBudget` clamps each attempt to the remaining
  time; `Revalidate` shares the budget. Shipped `total_timeout` 230 s → 60 s.
- **Serve-grade gate.** `checker.proven_latency_max` (0 = off) marks a
  slow-validating entry (`Proxy.MarkCheckSlow`) and `freshnessRank` demotes it
  out of the hot fresh tier. Real traffic still outranks the flag; `/ready` and
  the proven tier are untouched.
- **Mid-cycle collector progress.** `collector_site_dones_total` counts per-site
  completions inside a cycle; `collector_emit_blocked_total` and
  `collector_emit_wait_ns_total` count emit backpressure. The beat is stamped
  from progress, not from a finished cycle.
- **Exit TLS honesty probe.** After a pass the checker opens one TLS handshake
  through the exit to `checker.tls_probe_host` (default `api.ipify.org:443`,
  `"off"` disables) and verifies the chain against system roots. Evidence only:
  `check_tls_honest_total`, `_forged_total`, `_inconclusive_total`, and
  `Proxy.TLSHonestyRank` (+1/0/−1) breaks freshness ties in `betterPick`.
  Nothing is dropped; only `x509.UnknownAuthorityError` and
  `x509.HostnameError` count as forged.
- **Serving-path latency bands.** `serve_dial_*` and `serve_ttfb_*`
  (`DurationBands`: ≤100 ms, ≤500 ms, ≤1 s, ≤3 s, ≤10 s, >10 s),
  `serve_attempts_1_total` … `serve_attempts_4plus_total`, and
  `serve_queue_waits_total`/`serve_queue_wait_ns_total`.
- **Queue trend watchdog.** An hour of one-minute samples in a fixed 61-entry
  ring; one line an hour when `queue_live` lost ≥25% against an hour ago from a
  base of ≥200, with the `checks_passed`/`reval_dropped` deltas.
  `queue_shrink_warnings_total` counts the shouts.
- **Audit trail cap.** `good_proxies.last` rotates at
  `storage.good_file_max_lines` (50000) to its newest half; startup reads only
  the newest `revalidate_seed_max` lines through a ring buffer;
  `good_rotations_total` counts rotations.
- **Zero-yield sources are visible.** `collector_zero_yield_sources` (gauge)
  counts sources with at least `collector.site_zero_yield_cycles` fetches, no
  lifetime output and no cooldown; up to five URLs are logged every 10 min.
- **Seeds cannot starve fresh collection.** A seed that cannot enter the
  checker channel within one pacing interval is skipped
  (`reval_seed_skipped_total`) and re-checked by the periodic pass.
- **Serving-only proof survives a restart.** `data/proven.idx` stores the newer
  of `lastCheck` and `lastOK`, so audit-seeded entries that went green on real
  traffic come back proven.
- **Two-strike revalidation.** `storage.demote_after_fails` (default 2; `1`
  restores removal) drops an entry only after N consecutive failures, and a
  cancelled pass is not a verdict. Retained failures show as
  `reval_doubt_total`.
- **Warm-tier restart.** Records up to two `pick_fresh_window`s old are applied:
  inside one window proven, between one and two stamped but unproven (first in
  the stale-first pass). A warm tier larger than one window of revalidation
  capacity is reported at startup.
- **Warm restart of the proven tier.** `storage.proven_file`
  (`data/proven.idx`) carries last-validation and last-serve stamps, latency
  EMA, source and geo per `Key()`, written with the queue snapshot. Entries
  older than `pick_fresh_window` are skipped; an unreadable file is a slow
  start, never fatal.
- **Serve funnel and dial failure classes.** `dial_ok_total`,
  `tunnels_established_total`, `first_byte_ok_total`, `served_ok_total`; every
  failed dial lands in exactly one of
  `dial_fail_{timeout,refused,tls,reset,other}_total`; `evictions_total` splits
  into `evictions_dial_total` and `evictions_serve_total`.
- **Sticky exit IP per client.** `serve_pin_by = "client"` keys the pin by
  client host (source port dropped) instead of the TCP connection; `"conn"`
  stays the default. An unknown value is logged and falls back.
- **Session header alias.** `X-Proxy-Session` joins `X-Sticky-Session`, both
  are stripped with the other `X-Proxy-*` headers, and a named session now
  outranks the connection key (it used to be read, stripped and never used).
  CONNECT requests carry it too.
- **Pin metrics.** `pin_hits_total`, `pin_remaps_total`, `pin_evictions_total`,
  `pin_expired_total`.
- **Export listener (`[export]`).** Read-only `127.0.0.1:8899`:
  `GET /?count=N&format=txt|json` returns a random proven-tier sample rebuilt
  every `export.refresh_minutes`; `export.list_size` caps the count. No token,
  loopback by default, loud warning on a non-loopback bind.
  `export_requests_total`, `export_proxies_served_total` and
  `export_list_rebuilds_total` stay out of `requests_total`.
- **Credentialed extraction.** `scheme://user:pass@ip:port` and bare
  `user:pass@ip:port` tokens are read and blanked out of the anonymous passes;
  socks4 userinfo is dropped. `host:port:user:pass` columns yield both the
  anonymous and the credentialed candidate.
- **`ParseProxyLine` accepts `host:port:user:pass`.** No scheme, no `@`, dotted
  host, numeric port, `SplitN(4)` keeps colons inside the password. The
  extractor's column suffix is stricter (bounded fields, one ASCII letter, no
  URL-significant bytes).
- **GitHub Actions CI.** Linux runs `go test ./... -race -count=1`; Windows
  mirrors the local gate (`build`, `vet`, `gofumpt -l main internal proxy
  util`).
- **Tests for the untested loops.** `RevalidateMany`/`RevalidateNow`,
  `PoolReprobeLoop`, `Collector.Run` panic recovery and the admin WebSocket
  token gate. Coverage: proxy 69.8% → 73.1%, main 49.3% → 50.0%.
- **Forward-front access control.** `server.proxy_auth` (Basic, RFC 1929) and
  `server.require_proxy_auth` (refuses a non-loopback open listener);
  `server.deny_destinations` refuses tunnel targets by IP/CIDR and `localhost`,
  defaulting to private/bogon ranges. Rejects are counted as
  `front_auth_failures_total` and `destination_denied_total`.
- **Subscription import and static upstreams.** `ParseSubscription` reads
  Xray/V2Ray JSON (single config or an array), sing-box JSON and Clash
  JSON/YAML `proxies:` lists, converting VLESS (TLS/REALITY), Trojan,
  Shadowsocks, Hysteria2 and TUIC outbounds. `collector.static_links_file`
  re-reads a local link/subscription file each cycle as `static://<path>`.
- **Deployment artifacts.** `deploy/protator.service` (hardened unit, writes
  limited to `data/` and `config/`) and `deploy/deploy.sh` (`with_utls` build,
  atomic replace, `-check`, restart, optional `/ready` wait).
- **Log sampling and reval-doubt alert.** Revalidate `suspect`/`dropped` lines
  are capped at 5/min each with a suppressed-count summary; a `reval_doubt`
  watchdog alerts on two minutes of rising doubt with zero drops.
- **Opt-in live protocol tests.** `proxy/live_links_test.go`
  (`PROTATOR_LIVE_LINKS`) runs VLESS+TLS/Vision, REALITY, Trojan, Shadowsocks,
  Hysteria2 and TUIC through extraction, URL round trip, the serving transport
  and the full checker against a sing-box harness on `go-srv` (ports
  19443–19448).
- **gofumpt in CI.** The Windows job installs `gofumpt@v0.12.0` and checks
  `main internal proxy util`.
- **Opt-in live VLESS test.** `proxy/vless_live_test.go`
  (`PROTATOR_LIVE_VLESS_SUB`) drives every profile through extraction, URL
  round trip, the serving transport over HTTPS and the full checker against a
  real VLESS server; no credential is printed.
- **QUIC client-cache telemetry.** `protocol_client_hits_total`,
  `protocol_client_misses_total`, `protocol_clients_active`,
  `protocol_client_evictions_total`, `protocol_client_invalidations_total`.

### Security

- **Forward fronts default to loopback.** `fillDefaults` defaults
  `server.listen`, `server.listen_https` and `socks5.listen` to `127.0.0.1`,
  and the shipped `config/config.toml` sets `server.require_proxy_auth = true`:
  an unauthenticated non-loopback bind is a startup error. Serving other hosts
  takes an explicit `0.0.0.0` bind plus `server.proxy_auth`.
- **`/api/config` no longer publishes `server.proxy_auth` credentials.** The
  redactor only matched `token`/`password`/`secret`/`key_file`/`webhook_url`, so
  the forward-front `user:pass` list was rendered in plaintext on the
  token-gated endpoint. `auth` is now a redacted field family (boolean knobs
  such as `require_proxy_auth` stay visible) and empty credential fields render
  as `""`.
- **Proxy credentials no longer reach the logs.** `Proxy.LogURL()` renders
  `scheme://***@host:port` and every log call site uses it. `URL()` is
  unchanged: the queue file, export list and admin downloads still carry the
  credentials.
- **`data/instance_err.log` is rotated on start.** `main/rotate-log.ps1` moves
  it to `.1` past `-MaxErrLogMB` (32) and keeps `-KeepErrLogs` (2) generations;
  `start.ps1` calls it before launching.

### Fixed

- **Collector rotation window respects `max_sites_per_cycle`.** `rotateWindow`
  appended the whole tail past the head, so cycles fetched 60–632 sources
  instead of the configured 60; one such cycle emitted 87.8k candidates (14.6%
  of a day). The tail is capped at `n` before wrapping.
- **`config/sites.txt` cleaned.** 622 unique sources: 28 `#[…]` suffixes
  stripped, 55 exact duplicates removed, two comma-suffixed URLs fixed, two dead
  tool-syntax entries dropped. A diagnostic over all 622 against the 64 shipped
  patterns gave 553 healthy, 515 with candidates, 59 non-2xx and 10 errors.
- **31 more sources.** Every URL was checked for duplicates, encoding and yield;
  the list is now 653 unique sources and all 31 new entries produced candidates
  (30–9985 each). The per-source health table still reflects the 622-source run.
- **A plain string list behind `"proxies"` no longer swallows a body.**
  `{"proxies":["1.2.3.4:8080", …]}` was treated as a Clash profile with zero
  entries, so `ParseSubscription` returned `([], true)` and the regex extractor
  never ran. A list with no object entries now falls through.
- **Share links with an empty path (`host:port/?…`) are parsed.** A trailing `/`
  before the query broke `net.SplitHostPort` for valid `trojan://`/`vless://`
  links and dropped whole subscriptions (AzadNet, Mosifree, ripaojiedian). One
  trailing slash on the authority is trimmed; ws/grpc/xhttp rejections are
  unchanged.
- **A broken stderr mirror no longer loses file-log lines.** The sink wrote
  stderr first and returned on its error, dropping the same line from the
  rotated category file. The file is written first, the mirror is best effort.
- **VLESS wire compatibility.** Request field order corrected (addons before
  command, port before address) and the REALITY token copied into
  `hello.Raw[39:71]`; the old header was unparsable by Xray and the token never
  reached the wire.
- **Vision framing and splice.** The hand-written state machine kept framing
  after `commandPaddingEnd` and could not handle `commandPaddingDirect`;
  `sing-vmess` replaces it.
- **Hysteria2/TUIC connection reuse.** Cached QUIC clients are shared across
  streams and released on shutdown, half-close is forwarded, Hysteria2 DNS
  honours the dial context, and the UDP factory tracks every socket.
- **Vendored Hysteria2 core.** `third_party/hysteria` pins v2.14.0 with the
  advisory length limits; the root `go.mod` replaces the module so
  `govulncheck` audits the built source and no longer flags `GO-2026-5288`.
- **Credentialed plain proxies survived the queue save.** `AppendURL` omitted
  userinfo for `http`/`https`/`socks5`, so a restart resurrected them anonymous
  and collapsed two credentials on one host:port. `URL()` now builds through
  `AppendURL`.
- **`#remarks` fragments no longer poison link parsing.** `ParseProxyLine` kept
  the fragment on VLESS/Trojan query parameters (`type=tcp#home-phone-1` became
  an unknown transport) and on plain lines (bad port). It is stripped after the
  userinfo split; a raw `#` inside a Trojan password survives.
- **Toolchain and advisory bump.** `toolchain go1.27.5`, `golang.org/x/net
  v0.64.0` and `golang.org/x/crypto v0.60.0`; clears `GO-2026-7037` …
  `GO-2026-7052`.
- **QUIC streams no longer lose the last TLS record.** TUIC/Hysteria2 can
  return final bytes and `io.EOF` in one `Read`, which `crypto/tls` treated as a
  plain error, so HTTPS hung while plain HTTP worked. `eofDataConn` delays EOF
  to the next `Read` and forwards `CloseWrite`.
- **The binary warns when it starts in a subdirectory of a git checkout.**
  `warnNestedLayout` catches the old `main/` layout before the relative
  `config/`/`data/` paths resolve there. The stale duplicate was archived to
  `.opencode/backup/main-stale-2026-11-30/`.
- **CI's `build-windows` job was red from its first run.** It failed only on the
  gofmt gate: a Windows checkout with `core.autocrlf=true` arrives CRLF while
  `gofmt` prints LF, so all 106 Go files looked unformatted. `.gitattributes`
  pins `* text=auto eol=lf`, and the step prints offending files instead of
  swallowing them.
- **`servertest/stress.ps1` measured the exit's certificates.** The `http`
  branch alone lacked `-k`, so with ~90% of free exits forging leaves it
  reported `success 0/60` while the app counted `served_ok +60`. All three
  fronts pass `-k`.
- **The collector could freeze for hours inside the extractor (P0).**
  `findAtQuadTokens` charged class-run tails (`[^>]*`, `\s*`) nothing at plan
  time, so on a page sparse in quads every IPv4 token got the rest of the body
  as its window: one 8 MB page ran a single `Extract` for ~10 h at 95% of a
  core, blocking `cycle` in `wg.Wait` with no log line and no counter. Each
  pattern now gets one body's worth of window and falls back to `FindAll`,
  capping the path at 2× the legacy pass.
- **Scheme userinfo without `:`.** `https://user@1.2.3.4:8080` stays the
  anonymous socket with its scheme instead of becoming a Basic credential with
  an empty password.
- **The bare credential form's ambiguity is documented.** The userinfo class can
  absorb a preceding hyphenated word (`contact-user:pass@…`); a left boundary
  would truncate legitimate usernames, so the form stays best-effort and
  validation rejects wrong ones.
- **The checker's probe branch carried no credential.** Both branches now share
  `proxyForCandidate`: bare `user:pass@ip:port` and `host:port:user:pass`
  candidates were built anonymous, so an auth-requiring proxy failed validation
  and a lax one entered the queue with the wrong identity. The credential is
  part of the frozen identity for http/https/socks5 and dropped for socks4.

### Changed

- **Admin token gate deduplicated.** `tokenFromRequest` and `tokenMatches`
  (`crypto/subtle`) replace two copies of the extraction and a hand-rolled
  compare.
- **TCP pre-dial timeout 34 s → 8 s.** The soak spent 1.23M dial-seconds in
  73 min (65,024 dials, 53.6% timeouts) and 75% of failed checks died there; a
  live SYN completes well under a second, so 8 s keeps reachable exits and frees
  ~200 of 600 worker slots.
- **Pool re-probe batch 20000/1000 → 250.** Re-probes took 25% of the check
  budget for 0.36% yield against 4.6% for fresh checks.
- **Release discipline.** `docs/DEVELOPER.md` states entry criteria (green CI on
  the tagged commit, 24h rc soak for collector/checker/serve/storage changes, no
  open P0/P1, check and stress smoke, exact CHANGELOG shape), the rc and hotfix
  rules and the cutting steps. CI rejects duplicate `### Type` subsections;
  `deploy.sh` refuses a dirty tree (`ALLOW_DIRTY=1`), prints the installed
  `-version` and fails when it does not report HEAD.
- **Bucket wait paths stop allocating a timer per poll.** `Random` and
  `PickHealthy` share one caller-owned `time.Timer` (`waitQueue`, 500 ms tick).
- **Extractor gates.** Each pattern's parse is analyzed at startup
  (`needsIPv4`), so a quad-less body runs none of the 59 IPv4 site patterns; the
  cred and scheme passes gained cheap filters (`@` plus a digit, ASCII-case
  `http`/`socks`), and scheme regexes use explicit ASCII case classes instead of
  Unicode `(?i)`.
- **`config/regexp.txt` deduplicated.** The universal bare pass already covered
  the removed `\b(ip:port)\b` line, the ditatompel pattern duplicated
  proxy-list.org's, and the CSV separator became `(?:\A|[,;\r\n])`.
- **Code documented.** One `doc.go` per package; doc comments on `Duration`'s
  TOML round-trip, the atomic writer, `noiseWriter`, the mixed admin listener,
  `ProxyMeta` accessors and the health counters; `util` marked Deprecated.

### Performance

- **Admin live-table deltas.** `admin.js` keeps a `url → <tr>` Map and renders a
  page through one `DocumentFragment`: a 1000-row delta costs one lookup and one
  reflow instead of `O(N×M)` selector scans and 1000 appends.
- **CONNECT replies in one pass.** `readCONNECTResponse` resumes the header
  search three bytes back instead of rescanning the buffer after every read.
- **Extraction: 241 → ~130 ms on the 130 KB fixture (1.0 MB/s); a quad-less
  junk page 165 → 2.65 ms.** IP-leading patterns are probed at quad offsets
  inside a parse-derived window instead of full-body scans (~9 → ~0.5–0.9 ms
  each). `TestSiteAnchoredPathMatchesFindAll` pins identical matches, spans and
  order; `FuzzAnchoredMatchesFindAll` covers arbitrary bodies.
- **Repeat fetches skip extraction.** The collector compares the body SHA-256
  with the stored `BodyHash` before `Extract`. `Extract` now returns owned
  strings, so a queued `Proxy` cannot pin its source page.
- **First fetch: 105 → 81 ms on the fixture.** SOCKS/HTTP scheme patterns split
  into literal-prefix branches, and a structural required-literal gate skips
  patterns whose literal (`port=`) is absent. Pattern count 59 → 62,
  contract-tested by `TestExtractGatesNeverDropMatches`.
- **Admin WebSocket tick: 1.3 ms / 1024 allocs → ~0.75 ms / 122 allocs.**
  `applyDirtyWS` reuses the tracked map key as the row URL.
- **`URLLen` renders through `AppendURL`** into a stack buffer instead of
  duplicating the schema dispatch (~72 vs ~43 ns, 0 allocs), so the save's
  length and bytes cannot disagree.
- **Extractor pre-gates.** `containsFoldASCII` seeds with `IndexByte`, the
  share-link passes skip bodies without `://`, the spys pass skips without
  ASCII-case `document.write`, and `hasIPv4Token` skips dotless bodies.
  `BenchmarkExtractPage`: real page 165 → 140 ms, junk page 5.4 → 1.5 ms.
- **`Proxy.URL()` builds through `AppendURL`.** A 1000-row WebSocket tick drops
  from 1.8 ms / 4878 allocs to 1.3 ms / 1024.
- **One lowercase pass per fetch.** The captcha check and `jsHint` share
  `lowerBody`.

### Documentation

- **`[Unreleased]` deduplicated.** Two `### Added` and two `### Fixed` blocks
  were merged per type; a CI step keeps it that way.
- **The stability pass is documented where it lives.** `docs/REGEX.md` gains the
  anchored path's window budget and fallback; `docs/DEVELOPER.md` gains a
  "Reading the validation funnel" how-to and a pitfall row for launching
  `start.ps1` through a pipe; `main/OPS.md` gains §5.6
  «`collector_stale: true`, а `queue_live` не падает» with the pprof recipe.
- **ARCHITECTURE re-synced.** The page shell `/` and `/static/*` are public by
  design and mutating methods pass `requireSameOrigin`; the route table gained
  `/static/admin.css` and `/static/admin.js`; the loop table no longer
  hardcodes `pool_retry_batch`; the config Default column is the shipped
  `config.toml`; §9.5 covers the three credential shapes.
- **README re-synced.** `name@host:port` stays anonymous; the shipped
  `config.toml` values are tuned and `fillDefaults` only fills missing keys;
  "New in v2" became "Highlights".
- **DEVELOPER re-synced.** Coverage baseline refreshed, §2 tree refreshed, §5
  points at the loop-contract tests, three pitfall rows added (key on `Key()`,
  no `time.After` in waiting loops, never feed credentialed tokens to the
  anonymous passes).
- **OPS.md re-synced.** Credentialed bullets, the Download-.txt note, a
  shame-table row about stripping `user:pass@` from queue lines, curated source
  counts.
- Comment mojibake (`вЂ¦`/`вЂ”`) fixed in `proxy/model.go` and
  `proxy/model_proto.go`.

## [0.1.0] - 2026-11-09

### Fixed

- **`Batch` and `RevalidateSeeded` silently dropped proxy credentials.** Both
  minted `Candidate`s without the userinfo, so a credentialed proxy entered
  validation as anonymous and failed. Both now use the shared
  `candidateFromProxy` converter.
- **Data race in the CONNECT tunnel (`serveConnectStream`)**, caught under heavy
  CONNECT volume: the forwarder appended early client bytes into the replay
  buffer while the main body read `replay.Len()`. The main body now consults a
  pre-spawn length snapshot plus an atomic counter.
- **Self-deadlock in the log sink.** A failing `logging.dir` made `file()` call
  `log.Printf` while holding its own mutex, blocking every logger in the
  process. The failure is reported to stderr once and file logging stops.
- **Queue-save data loss on a failed load.** The latch that refuses to overwrite
  an unreadable queue file was one global flag, cleared by a successful read of
  a *different* file. It is keyed by path now.
- **Admin WS notifier and stats recorder ran on un-recovered goroutines.** One
  panic in the delta rendering would kill the process; it is recovered per
  broadcast.
- **Collector via-proxy retries are no longer burned on unusable schemas.**
  trojan/vless/socks4 picks are skipped without spending a retry slot or
  charging a fault, with one aggregated log note.
- **VLESS spider frame written with no deadline** after the handshake cleared
  the deadlines, so a stopped-reading proxy leaked a goroutine forever.
- **The admin live-page cap was check-then-act** (`wsMaxClients`); the decision
  runs under the hub lock.
- **`loopbackAddr("::1")` returned false**, producing a false admin-exposure
  warning for a loopback-only listener.
- **`revalidate_seed_max = 0` meant "no cap"**, contradicting its documented
  "(0 = 5000)" contract and un-throttling the 65k seed dump. The default is
  enforced at the use site.
- **`compactLoop` gained `RecoverPanic`; `firstByteConn` passes `CloseWrite`
  through** like `proxyConn`.
- **The dialer loop-set no longer double-counts proxies added during startup**
  (membership keyed by proxy key instead of an addr refcount).
- **An oversized single-entry queue save no longer writes an empty file** (the
  forced-keep clamp is honoured by the render loop).
- Config comment: `/` and `/static/*` are open without a token by design.

### Documentation

- **AGENTS.md**: the working-directory gotcha told the truth (`-config` defaults
  to `config/config.toml`); `main/config/` exposed as a gitignored stale
  duplicate; layout gained `main/logging.go`, `proxy/transport.go` and
  `proxy/sticky.go`; a documentation map and the new conventions (`keyCache`,
  retries multiply, half-close is opt-in, `requests_total` is a sum of three
  fronts, fail-closed serving, bench-number discipline).
- **README**: the admin page has five tabs, trojan and fail-closed serving added
  to the feature list, validation mentions the trojan handshake.
- **ARCHITECTURE**: route table gained `/api/proxies/drop` and `/api/shutdown`;
  config reference gained `serve_require_proven`, `serve_sniff_timeout`,
  `revalidate_seed_rate` and `revalidate_seed_max`; component table gained
  `ProxyTransport` and `PinPool`; §9.4 documents trojan share links.
- **DEVELOPER**: `main/config.toml` → `config/config.toml`; the pitfall row that
  said to `cd main` was backwards and now explains the `main/config/` trap; the
  `SetVLESS` snippet compiles again; the admin UI section describes real files
  in `adminweb/`; a **Race detector via WSL** section added (OracleLinux_7_9,
  go1.27.3, zero data races).
- **OPS.md** (RU): the "fails from repo root" warning corrected (root is the one
  reliable place, `main/config/` stale-copy trap spelled out); "300 воркеров"
  matched to the actual 600.
- **REGEX**: trojan/vless share links moved to supported, with the honest
  history of both protocols; authenticated-HTTP and `ss`/`vmess` bullets state
  why.

### Fixed — critical

- **The checker pipeline never started.** `stopWorkers` was `defer`red inside
  `buildPipeline`, so it ran when that function returned: all 600 workers exited
  at startup, `emit` wedged on a full channel and the queue was never
  replenished. Worker lifecycle moved to the shutdown path
  (`internal/app/workers.go`).
- **600 idle workers spun at 100% CPU.** `RunCheckLoop`'s `select` had a
  `default:`, so a worker with an empty channel re-ran validation on a
  zero-value candidate forever (1492% of a core over 150 ms in the regression
  test). The select blocks now.
- **`LiveListPage` cost 146k allocations and ~15 ms per request.** The sort
  comparator called `p.Key()` on ties, which builds a URL, so a 70k queue made a
  million `fmt.Sprintf` calls. Ties keep queue order (stable sort); 15 → 2.4 ms.
- **`SaveBucketAtomic` allocated a string per entry twice.** The size pass
  rendered every URL and the write pass rendered them again (~70 MB garbage per
  save). The size pass uses `URLLen`, only the surviving tail is rendered
  through `AppendURL`: 250k allocations → 13.
- **Queue save kept the wrong tail.** An oversized queue was truncated from the
  head, re-seeding the stalest entries and dropping the freshest. It keeps the
  newest now, like the candidate pool at its cap, and logs the trim.
- **`/ready` reported healthy for an unproven queue.** It returned 200 on
  `bucket.Len() > 0`; it now uses `Bucket.ProvenCount` and returns a
  machine-readable reason on 503.
- **VLESS handshake could index past its buffer.** Fixed-size arithmetic
  double-counted a byte, and a 256-byte SOCKS5 domain address reached past the
  array. The check is on the destination host.
- **Deadline bugs on the tunnel paths.** h12.io/socks left a write deadline on
  socks5 connections, the VLESS handshake armed a 10 s write deadline on a
  long-lived tunnel, and the SOCKS5 reply raced the 120 s dial budget. Each now
  bounds only what needs bounding.
- **The candidate pool rewrite stalled every checker worker.** `compactLocked`
  held the mutex across a multi-megabyte write plus fsync, and the pool sits at
  its cap in production. Compaction snapshots under the lock, writes outside it,
  then flushes what was appended meanwhile (`compacting`/`pending`).
- **Panic safety.** `RecoverPanic`/`GuardedSend` are deferred in every bare
  goroutine (checker workers and sub-probes, collector fetches, SOCKS5 sessions,
  relay legs, the WebSocket writer, the SOCKS reaper); panics are counted in
  `proxy.Stats`.
- **Worker capacity no longer decays silently.** A worker that exits is
  restarted by its supervisor and the restart is counted; a closed candidate
  channel is the one exit that is not restarted.
- **Silent persistence failures are loud.** The good-proxy audit, candidate
  pool, collector transport cache and via-proxy fetcher now log write, flush,
  open and close errors.
- **`/ready` lost its Content-Type on 503** (set after `WriteHeader`), and
  several admin responses shipped sniffed content types.
  `httptest.ResponseRecorder` cannot reproduce that.
- **Site telemetry stopped at the registry cap.** `statLocked` returned a
  scratch `&SiteStat` that was never stored, so every counter and the cooldown
  were no-ops for untracked sources. It returns `nil` and callers handle it.
- **Site-rotation jitter froze for unproven sources**, because the sentinel was
  `Priority == 0` and scoring wrote `Priority` back into the registry.
- **Transports were cached by URL instead of key**, letting one address hold two
  transports and their sockets. The cache is capped (1000) with eviction that
  closes idle connections, and transports carry real
  `MaxIdleConns`/`IdleConnTimeout`.

### Added

- **Credentialed proxies end to end.** `user:pass@host:port` validates and
  connects for `http`/`https` (Basic in the CONNECT handshake), `socks5`
  (RFC 1929), `trojan` and `vless`. Userinfo is stored raw percent-encoded
  (`ProxyMeta.proxyAuth`, never re-encoded) and joins the identity: the same
  host:port with different credentials is two entries. Socks4 has no auth.
- **`proxy/stats.go`.** Process-wide counters for serving, checker, collector,
  revalidation and panics. `/api/metrics` exposes values, per-second rates and
  gauges, with `?format=text` for Prometheus; the one-minute `queue:` line
  prints the same rates.
- **Heartbeats.** `/health` reports the last collector cycle, revalidation pass
  and successful queue save with a staleness verdict.
- **Log tail in the admin page.**
  `/api/logs?category=collector|checker|serve|system&limit=N` from a
  300-line-per-category ring in `fileLogSink`.
- **`/api/config`.** Reflection-driven effective config with `*token*` and
  `*key_file*` redacted.
- **Admin token.** `server.admin_token` gates every endpoint except `/health`
  and `/ready` (Bearer header or `?token=`); a non-loopback listener without
  one logs a loud warning.
- **pprof on the admin port** (`/debug/pprof/...`, behind the token).
- **Operator actions.** *Retest shown* (up to 500 proxies), per-proxy retest,
  per-source *retry now* (`POST /api/sources/cooldown`), *Collect now*
  (`POST /api/collector/wake`), and a 24h canvas history.
- **Whole-body base64 extraction.** An all-base64 body (padded or unpadded) is
  decoded and run through the full pipeline with a noise guard; 8 MB cap.
- **New patterns.** `?ip=…&port=…` query APIs, unquoted CSV exports,
  Clash/QuanX/Surge `server:`/`port:` blocks, `data-proxy-ip`/`data-proxy-port`,
  `"proxy":"ip:port"`.
- **New sources.** API-style endpoints (proxyscrape v2/v3,
  proxy-list.download, openproxylist, geonode, openproxy.space, proxylist.icu,
  pubproxy, multiproxy), Telegram mirrors and more raw GitHub lists.
- **Benchmarks** for the six hot paths: pick, proven-pool rebuild, live page,
  queue save, pool add at cap, pin set at cap.
- **Tests** for idle-worker no-spin, supervisor restart, LRU eviction, expiry
  sweep, pool compaction under rotation, `URLLen`, base64 extraction, metrics
  rates, log tail, config redaction and the wake/cooldown endpoints.

### Changed

- **Shutdown order.** Drain listeners → stop validation workers → save the queue
  → close the pool → close good-proxy writers → drop the collector transport
  cache.
- **Listeners.** Bind synchronously (bind failures stay fatal), then serve in
  the background with a runtime-error loop that logs instead of calling
  `log.Fatalf`. The HTTPS front sets `NextProtos` explicitly.
- **Admin layout split by concern**: `adminhealth.go` (health/ready/metrics/
  logs/config/token), `adminlive.go` (rows, paging, exporters), `adminws.go`
  (the WebSocket hub); four nearly identical mutexes became three scoped ones
  plus a hub.
- **`liveRow` rendering single-sourced** through `newLiveRow` for the HTTP list,
  the CSV/JSONL exports and the WebSocket delta; the CSV header is a constant
  next to the struct.
- **WebSocket deltas** no longer repeat the 24h history and are skipped when no
  client is connected; the initial state message is the only one carrying it.
- **WebSocket deltas are incremental (P3).** The hub tracks at most
  `jsonRowCap` (1000) rows and re-renders just those; the subscriber runs
  alloc-free on the mutation path, adds join incrementally, and an add burst
  larger than one render or a 60 s interval forces a full heal.
- **`proxy/pick.go` owns the serving-path policy** (proof tiers, `rankPick`,
  `betterPick`); `bucket.go` is the queue itself.
- **Admin assets are real files** in `internal/app/adminweb/`, `//go:embed`-ed.
- **`RunCheckLoop` reports an `ExitReason`** (stopped / channel closed / panic
  streak) so the supervisor can tell a restartable exit from a permanent one.
- **Pool re-probe and revalidation policies** live in `proxy/poolloop.go` and
  `proxy/revalidate.go`; `internal/app/loops.go` stays wiring.
- **Docs**: new `docs/REGEX.md`, plus README, DEVELOPER and ARCHITECTURE
  updates.
- **Six largest files split by concern** (pure moves): `bucket.go` 865 → 606 +
  `bucket_live.go`; `extract.go` 864 → 380 + four `extract_*.go`;
  `collector.go` 850 → 444 + `collect_fetch.go`; `checker.go` 811 → 400 +
  `checker_probe.go`; `model.go` 795 → 478 + `model_proto.go`; `adminapi.go`
  745 → 293 + `admin_sources.go` + `adminproxies.go`. No non-test file is over
  704 lines.
- **One atomic writer.** `writeFileAtomic`, `SaveBucketAtomic` and the
  debug-proxies writer are render callbacks over
  `writeFileAtomicTo(path, pattern, render)`; the debug-proxies temp gained
  fsync and a sweepable name.
- **Extractor test fixtures single-sourced** in `proxy/fixtures_test.go`
  (`liveExtractor` takes `testing.TB`).
- Dead-code scan: nothing unreferenced. `util.RandInt` stays as the legacy stub
  `AGENTS.md` pins.

### Performance

Measured on the standing benchmark suite (`data/perf/bench_baseline.txt` →
`bench_after.txt`, same box and flags); `problems-archive.md` §14 has the
production-scale reading.

- **A pick is 3–4× cheaper.** `rankPick` only pays the URL→index lookup for the
  `freshPool` snapshot (`verifyLive`), and `skip` is consulted only when
  non-empty. 3.9 → 1.3–1.5 µs at queue=1000, 9.4 → 2.3–2.6 µs at 70k, 0 allocs.
  `TestPickerRefusesRemovedProvenEntries` fails if the flag is flipped.
- **`LiveListPage` 1.75× faster.** Package-level comparators, a 40 → 32 byte
  row and `slices.SortFunc` instead of `sort.Slice`: 4.07–4.37 → 2.27–2.35 ms
  at 70k, 16 → 12 allocs, same order and tie-breaks.
- **`Extract` skips passes that cannot match.** IPv4-leading site patterns are
  skipped on a body without a dotted quad, and the universal passes are gated on
  one pre-scan (`hasIPv4Token`, `://`, `[`, case-folded `trojan://`/`vless://`).
  Same-session A/B: a quad-less body 410 → 190 ms, a real page unchanged
  (263 → 269 ms, inside ±20% noise). A literal-prefix gate was measured at 1 ms
  of 185 ms saved and removed. `TestExtractGatesNeverDropMatches` runs every
  pattern over eight body shapes.
- **The `freshPool` rebuild no longer holds the read lock for an O(queue)
  scan.** The pointer copy runs under the lock, the rank outside; a scratch
  buffer owned by `freshMu` keeps it allocation-flat. At 70k, `-benchtime 1s`:
  649 → 775 µs — the ~20% rebuild CPU is the price, and a scratchless first cut
  (1062 µs / 669 KB) was rejected on its own numbers.

### Known gaps (next)

- `/api/logs` is a tail, not a search; an incident older than 300 lines needs
  the rotated file.
- Alerting beyond the dying-pool watchdog (`statsLoop`: >50% dial failures for
  two consecutive minutes) is still a human reading `/api/metrics`.
