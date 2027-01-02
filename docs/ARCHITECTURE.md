# Architecture

The entrypoint is `cmd/protator/main.go`, which calls `internal/app.Run`. Service wiring and listeners live in `internal/app/`; all proxy logic lives in `proxy/`.

## 1. System overview

```mermaid
flowchart TB
    SITES["config/sites.txt + static_links_file"]
    COLLECTOR["COLLECTOR<br/>fetch direct / via proxy / browser<br/>extract + subscriptions"]
    CAND["candidates channel<br/>(buffered, blocking send)"]
    CHECKER["CHECKER (N workers)<br/>pre-dial → IP/leak/e2e/content<br/>GeoIP"]
    BUCKET[("BUCKET<br/>live queue + tiers<br/>per-proxy health<br/>per-source counts")]
    DISK[("data/proxy.lst + data/proven.idx<br/>atomic save each minute")]
    POOL[("data/candidates.lst<br/>re-probed every 3m")]

    HTTP["HTTP :8888"]
    HTTPS["HTTPS :8443"]
    SOCKS["SOCKS5 :1080"]
    ADMIN["admin :9090<br/>UI + API + /ws"]
    EXPORT["export :8899"]
    CLIENTS["clients"]

    SITES --> COLLECTOR --> CAND --> CHECKER --> BUCKET
    BUCKET <--> DISK
    CAND -->|failed| POOL
    POOL -->|re-probe| CAND
    BUCKET --> HTTP & HTTPS & SOCKS --> CLIENTS
    REVAL["revalidator<br/>stale-first every 15m"] <--> BUCKET
    BUCKET --> ADMIN
    COLLECTOR -->|telemetry| ADMIN
    BUCKET --> EXPORT
    SITES <-->|edit| ADMIN
```

The collector tags candidates with their source URL. `SiteRegistry` (`proxy/sitestats.go`) tracks per-source yield, the recent-quality window, an hourly quality-history ring (up to 48 samples, exposed as `history` in `/api/sources`), content fingerprints, failure kind and streak, park/exclusion state, next-due schedule, and the extractor fingerprint; all of it is persisted atomically to `data/sites.idx`. `Run` selects due sources through `SelectDue`. An exploration quota (`source_explore_percent`) is reserved for never-fetched or unproven sources, while the rest keep the due urgency order (most overdue first, with registry priority breaking ties), capped at `max_sites_per_cycle`. A forced wake bypasses the schedule and takes the priority-ordered head. A body whose SHA-256 matches the stored fingerprint short-circuits before extraction.

## 2. Serving path

All three fronts route through the shared `ForwardDialer`. The plain-HTTP and HTTPS fronts wrap it in goproxy and the failover `ProxyTransport`; SOCKS5 dials `ForwardDialer` directly.

```mermaid
flowchart TB
    REQ["client request (HTTP / CONNECT / SOCKS5)"]
    PICK["PickHealthy<br/>tier + rank"]
    DIAL["dialProxy via upstream"]
    OK["connected<br/>MarkServeOK"]
    FAIL["failed<br/>MarkServeFail"]
    EVICT{"streak >= serve_max_fails?"}
    DROP["evict"]
    RETRY{"attempts left?"}
    RESP["stream to client"]

    REQ --> PICK --> DIAL
    DIAL -->|ok| OK --> RESP
    DIAL -->|err| FAIL --> EVICT
    EVICT -->|yes| DROP --> RETRY
    EVICT -->|no| RETRY
    RETRY -->|yes, new proxy| PICK
    RETRY -->|no| RESP
```

- Each request selects a fresh upstream; `NewTransport` keeps `DisableKeepAlives: true`. Dial retries are safe because no request bytes have been sent.
- CONNECT tunnels are supervised by `serve_connect_probe`: after the upstream answers 200, the far target must produce a byte; otherwise, the tunnel is re-established through another proxy with the client's early bytes replayed.
- Plain HTTP requests are supervised by `serve_response_probe`: the first response byte must arrive within the window; the deadline is cleared once data arrives. SOCKS5 tunnels are not given this deadline.
- `server.deny_destinations` is checked by `ForwardDialer` before picking: plain HTTP and CONNECT return 403, and SOCKS5 replies `0x02`; `destination_denied_total` counts refusals.
- For front auth (`server.proxy_auth`), HTTP/HTTPS use `Proxy-Authorization: Basic` and SOCKS5 uses RFC 1929. `Proxy-Authorization` is removed before goproxy runs; failures increment `front_auth_failures_total`.

### 2.1 Picker tiers

`PickHealthy` samples by proof strength:

1. `hot` — curated tail: recently served or freshly validated, bounded by `hotMax`.
2. Proven pool (`freshPool`) — entries with proof of life newer than `pick_fresh_window` (a fresh validation or a successful serving dial inside the window); rebuilt at most every 2 s.
3. Whole queue — fallback when the preferred tiers have nothing usable.

Within a tier, entries are ranked by proof freshness, consecutive failures, latency EMA, and in-flight load. An entry with latency 0 (never measured) loses to any measured entry. `pick_fresh_window` must exceed `storage.revalidate_interval`; `fillDefaults` warns otherwise.

With `serve_pin_by = "conn"`, a pin is kept per client TCP connection; with `"client"`, it is kept per client host. `X-Sticky-Session` and `X-Proxy-Session` pin across connections. Both control headers are stripped before forwarding.

### 2.2 Serve funnel counters

| Stage | Counter |
|---|---|
| dial accepted | `dial_ok_total` |
| CONNECT established | `tunnels_established_total` |
| first byte from target | `first_byte_ok_total` |
| answered the client | `served_ok_total` |

Failed dials increment `dial_failures_total` and one class: `dial_fail_timeout_total`, `dial_fail_refused_total`, `dial_fail_tls_total`, `dial_fail_reset_total`, `dial_fail_other_total`. Evictions split into `evictions_dial_total` and `evictions_serve_total`; revalidation removals are `reval_dropped_total`, absorbed strikes are `reval_doubt_total`.

`probe_outages_total` counts probe-outage verdicts: long runs of checks with no pass in which the probe path (DNS, egress, `check_url`), rather than the candidates, is suspect. It raises the `probe_outage` alert.

`cert_alerts_total` counts certificate-expiry alert transitions (warning on entering the 30-day window `proxy.CertWarnDays`, critical once expired). The same levels are logged once per transition and sent through the `cert_expiry` webhook alert; `/health` exposes the leaf's `days_left`/`expired`.

Latency histograms are `serve_dial_le_*`/`serve_dial_gt_10s` (until upstream connection) and `serve_ttfb_le_*`/`serve_ttfb_gt_10s` (plain HTTP request start to response headers, including failover). The `serve_attempts_1..4plus` buckets group successful dials by attempts consumed. `serve_queue_waits_total` and `serve_queue_wait_ns_total` count waits for a non-empty queue.

## 3. Validation

```mermaid
flowchart TB
    C["candidate"]
    PORT{"port valid?<br/>not bogon?"}
    PRE["TCP pre-dial once per candidate<br/>(skipped for hy2/tuic)"]
    SCHEMA{"explicit schema?"}
    PROBE["probe_order attempts<br/>(each ≤ total_timeout)"]
    ANON["self-IP race"]
    CONTENT["content tests race"]
    CONN{"needs CONNECT?"}
    GEO["GeoIP lookup"]
    GOOD["MarkAlive → bucket"]

    C --> PORT -->|no| REJ["reject"]
    PORT -->|yes| PRE -->|fail| REJ
    PRE -->|ok| SCHEMA
    SCHEMA -->|no| PROBE --> ANON
    SCHEMA -->|yes| ANON
    ANON -->|error / transparent| REJ
    ANON -->|ok| CONTENT -->|fail| REJ
    CONTENT -->|ok| CONN
    CONN -->|missing evidence| REJ
    CONN -->|ok| GEO --> GOOD
```

- `check_budget` is the whole-candidate ceiling, and `total_timeout` is the ceiling for each protocol attempt. Every stage inside an attempt is clipped to what remains of that attempt's clock.
- Sub-requests share one keep-alive transport bound to that proxy.
- `require_stable_exit` re-probes the exit IP; `e2e_probe` dials through the serving path; `tls_probe_host` checks the chain the exit presents (evidence only, never a verdict).

### 3.0 Validation funnel counters

| Question | Counters |
|---|---|
| where it failed | `check_fail_predial_total`, `check_fail_ip_total`, `check_fail_leak_total`, `check_fail_e2e_total`, `check_fail_content_total`, `check_fail_connect_total` (one per failure; includes revalidations) |
| budget exhausted | `check_fail_budget_total` |
| TLS honesty evidence | `check_tls_honest_total`, `check_tls_forged_total`, `check_tls_inconclusive_total`; breakdown `check_tls_inconclusive_dial_total`, `check_tls_inconclusive_timeout_total`, `check_tls_handshake_failed_total` |
| fresh check duration | `check_duration_le_1s_total`, `_le_5s_`, `_le_15s_`, `_le_60s_`, `_le_90s_`, `_le_120s_`, `_le_230s_`, `_gt_230s_` |
| passing check duration | `check_pass_duration_le_1s_total`, `_le_5s_`, `_le_15s_`, `_le_60s_`, `_le_90s_`, `_le_120s_`, `_le_230s_`, `_gt_230s_` (successful checks only; same buckets) |
| TCP pre-dial cost | `check_tcp_dials_total`, `check_tcp_ns_total`, `check_tcp_timeouts_total` |
| revalidation throughput | `reval_checked_total` (duration histogram excludes revalidations) |
| fresh vs pool re-probe | `fresh_checks_total`/`fresh_checks_passed_total`, `reprobe_checks_total`/`reprobe_checks_passed_total`; the two total counters sum to `checks_total` (re-probe is a transient `Candidate` marker set by `emitPoolBatch`, never persisted in the pool line) |

### 3.1 VLESS

`dialVLESS` uses uTLS with the requested fingerprint. With `pbk` it performs the REALITY handshake (X25519 + HKDF-SHA256 + AES-GCM session ID + Ed25519 certificate authentication). `sing-vmess` handles the VLESS header, response, and `xtls-rprx-vision` framing (Vision requires `-tags with_utls`). On success, the checker stamps `SetVLESS(...)`, `SetVLESSFP`, `SetTransport`, `SetGeoIP`. `type=ws` performs an HTTP/1.1 WebSocket upgrade (`path`/`host`) over the TLS/uTLS connection before the VLESS stream; Vision (`flow`) is rejected over ws. Invalid UUID/flow/pbk/sid/fp combinations are rejected by `validateVLESSParams` at extraction and persistence.

### 3.1a VMess

`dialVMess` uses the root package of `github.com/sagernet/sing-vmess` for the VMess AEAD header and stream (`auto`, `aes-128-gcm`, `chacha20-poly1305`, `none`, optional `alterId`). Transport is raw TCP or WebSocket (`type=ws`, path/host) over TLS or plaintext. Share links use the standard `vmess://<base64(json)>` v2rayN format; Xray/sing-box/Clash `vmess` outbounds convert to the same candidates. `grpc`/`xhttp` are rejected.

### 3.2 Shadowsocks

`proxy/shadowsocks.go` implements TCP Shadowsocks directly (no plugin, no UDP). It supports AEAD 2017 (`aes-128-gcm`, `aes-256-gcm`, `chacha20-ietf-poly1305`) and SIP022 (`2022-blake3-*`). Plugins, `rc4-md5`, stream ciphers, and unknown methods are rejected at extraction. Shadowsocks carries the target in its own header, so `needsConnect` is false; TCP pre-dial still runs.

### 3.3 Hysteria2

`proxy/hysteria2.go` uses `github.com/apernet/hysteria/core/v2`. The `hy2`/`hysteria2` schemes skip TCP pre-dial and perform UDP/QUIC with HTTP/3 authentication. Options are optional auth/`auth`, `sni`/`peer`, `insecure`, and no-auth servers. Salamander, port hopping, `pinSHA256`, and UDP relay are rejected at extraction. `dialHysteria2` opens ordinary TCP target streams; the client is cached per proxy key and wrapped in `eofDataConn`.

### 3.4 TUIC v5

`proxy/tuic.go` and `proxy/tuic_dial.go` use `github.com/sagernet/sing-quic/tuic`. `version=5`, UUID, and password are required; UDP/QUIC with TLS keying-material exporter authentication opens TCP target streams. Supported metadata are `sni`, `alpn`, `insecure`, `congestion_control` (`cubic`, `new_reno`, `bbr`), `udp_relay_mode`, `zero_rtt`, and `heartbeat`. UDP relay is not exposed. TCP pre-dial is skipped; the client is shared per proxy key, wrapped in `eofDataConn`, and reports `protocol_client_*` cache counters.

## 4. Components

| Component | Files | Role |
|---|---|---|
| Entrypoint | `cmd/protator/main.go`, `internal/app/proxy.go` | `main` calls `app.Run`, which handles flags, config load/check, pipeline startup, the worker supervisor, and shutdown. |
| ForwardDialer | `proxy/upstream.go`, `upstream_conn.go`, `upstream_serve.go` | Picks an upstream, dials with failover, and feeds health feedback. The `loop` set avoids self-loops. Supervises CONNECT and relays; `eofDataConn` normalizes QUIC EOF-with-data. |
| ProxyTransport | `proxy/transport.go` | Handles plain-HTTP request failover, body rewind, and interstitial/block-page detection within `serve_sniff_timeout`. |
| Sticky sessions | `proxy/sticky.go` | `PinPool` with TTL and reverse index; remaps pins when a proxy dies; exposes `pin_*` counters. |
| Dials | `proxy/dial.go` | `proxyDialerFor`/`dialProxy` cover CONNECT for http/https (Basic auth), socks4/5, VLESS, Trojan, Shadowsocks, Hysteria2, and TUIC. Each protocol dialer handles timeout/context and returns `net.Conn`. |
| Protocol clients | `proxy/clientcache.go`, `protocolclients.go`, `hysteria2.go`, `tuic_dial.go` | Shared QUIC clients per proxy key with a refcount, a 20m idle timer (covering revalidation cadence), and shutdown drain. |
| Bucket | `proxy/bucket.go`, `bucket_live.go`, `pick.go` | Live queue deduplicated by full URL, with a hot tail and proven pool, `Subscribe` change notifications, tiered pick policy, and admin scopes `hot`/`served`/`checked`/`all`. |
| Checker | `proxy/checker.go`, `checker_probe.go`, `checkstage.go` | Validation decisions, per-candidate budget, probes (IP, leak, e2e, content, TLS honesty), and stage/error counters. |
| Collector | `proxy/collector.go`, `collect_fetch.go`, `source_fingerprint.go` | Runs the fetch pipeline (direct → via proxy → browser), conditional GET, body/candidate-set fingerprints (credentials and protocol options included), pre-extraction body-hash short-circuit, due/backoff scheduling, probe-outage freeze, extractor call, blocking emit, and `static_links_file` refresh. |
| Extractor | `proxy/extract*.go`, `jswrite.go` | Universal IP:port/share-link patterns, `regexp.txt` passes, gates, and an anchored fast path; `maxExtractCandidates` (20k) deterministically bounds the unique candidates/matches from one page; `ownCandidateStrings` detaches candidates from page-body substrings; `fingerprint()` hashes the algorithm version plus patterns so changed extraction invalidates persisted source fingerprints. |
| Subscription import | `proxy/subscription.go` | Parses Xray/V2Ray JSON, sing-box JSON, and Clash JSON/YAML into validated `Candidate`s; used by `Extract` and static files. |
| Proxy model | `proxy/model*.go` | `Proxy` (atomic health fields), `Candidate`, `ParseProxyLine`, the single renderer `URL`/`URLLen`/`AppendURL`, and `ProxyMeta` protocol/credential accessors. |
| Storage | `proxy/store.go`, `store_write.go`, `provenidx.go` | Implements reads (`LoadSites`, `ReadQueue`, `LoadRegexLines`, tail reader), writes (`SaveSiteList`, `SaveBucketAtomic`, `AppendGood`, debug proxies), the single atomic writer `writeFileAtomicTo`, and the warm-tier sidecar. |
| Candidate pool | `proxy/pool.go` | Failed candidates with `\t<source>` attribution; rotates at the cap; provides `Batch`/`Good` and async compaction. |
| Site telemetry | `proxy/sitestats.go` | Per-source yield, failures, and cooldown; recent-quality window and bands (productive > exploration > low-yield > failing > cooling); fingerprints; extractor fingerprint and next-due schedule; atomic `data/sites.idx` load/save; bounded tracked URLs. |
| SOCKS5 front | `proxy/socks5_server.go` | RFC 1928 CONNECT + UDP ASSOCIATE server (UDP relayed through a live SOCKS5 upstream, `proxy/socks5_udp.go`), with optional RFC 1929 auth, per-session pinning, and a volume-aware health verdict. |
| Front auth/ACL | `proxy/frontauth.go` | `proxy_auth` parsing and constant-time comparison, a Basic header parser, a `deny_destinations` parser/matcher, and a loopback check. |
| TLS | `proxy/tlsutil.go` | Loads a cert/key pair or generates an ephemeral self-signed certificate; provides a certificate expiry accessor. |
| Admin | `internal/app/admin*.go`, `adminweb/` | Mixed HTTP/HTTPS listener, routes, UI, JSON API, WebSocket, rate limiting, body cap, and pprof. |
| Export | `internal/app/export.go`, `export_stable.go` | Read-only proven-list snapshot service; builds the curated stable slice and the sing-box outbound renderer. |
| Publication | `deploy/publish_proxies.py`, `protator-publish.service`, `protator-publish.timer` | Standalone external script (not part of the binary): 10-minute admin-API snapshot of quality anonymous public-source proxies (`http`/`https`/`socks4`/`socks5`, `host:port`, no credentials) at the root of the orphan `proxies` branch of the same repo (master keeps only the `protator-proxies/README.md` stub), with a 6h stale marker and `publish_hold` alert. |
| Home gate sync | `deploy/gate/protator-gate-sync.py`, `protator-gate*.service`, `protator-gate-sync.timer` | Isolated consumer on a systemd timer (`OnBootSec=30s`, `OnUnitActiveSec=2min`). It polls the stable sing-box export, validates and renders a dedicated fail-closed sing-box config (restarting only on change, with rollback on failed restart), and regenerates a separate subscription; the main sing-box/Xray/subscription is untouched. |
| Loops/alerts | `internal/app/loops.go`, `smoke.go`, `alerts.go`, `beats.go` | Save and stats loops, periodic serving self-smoke, watchdogs (`empty_queue`, `dial_failures`, `queue_shrink`, `zero_yield`, `reval_doubt`, `probe_outage`, `cert_expiry`), webhook delivery, heartbeats, and exposure warnings. |
| Logging | `internal/app/logging.go`, `logfiles.go` | Noise filter, per-category rotating file sinks, and a stderr mirror. |
| Browser | `proxy/browser.go` | Lazy Playwright fallback (`use_browser`, off by default). |
| Config | `proxy/config.go`, `config_defaults.go` | TOML structs, load/validation, per-section defaults, and `LoadTests`. |

## 5. Data lifecycle

- Collection deduplicates emitted candidates for 10 minutes (`seenRecently`) and tags each with its source URL.
- Validated proxies enter the bucket and `good_proxies.last`. When dirty, `proxy.lst` is rewritten atomically together with `proven.idx` (proof of life, latency, source, country, ASN); `proxy.lst` lines carry an optional `\t<source>` suffix so source attribution (per-source counters, publication eligibility) survives a restart.
- On restart, `ReadQueue` seeds the queue. `ApplyProvenIndex` restores proof inside two freshness windows (older records are restored unstamped) and promotes still-fresh proofs into the hot tail so `/ready` is true immediately. The old queue is revalidated stale-first while the first collection cycle runs.
- Startup seeds are paced by `revalidate_seed_rate`; the first collection cycle waits up to 35 s for the seed feeder (`startCollector` barrier) so that a cold fresh flood cannot fill `candidate_channel` ahead of revalidation. The seed order prioritizes encrypted protocols with an existing proof (the stable slice's candidates). If the candidate channel remains full for one pacing interval, a seed is skipped (`reval_seed_skipped_total`).
- A successful revalidation of an existing resident folds the new proof onto it (`okTotal`, latency, slow-check/TLS-honesty evidence) instead of only refreshing `lastCheck`.
- Proxies leave through failed revalidation (after `demote_after_fails` consecutive failures), a serving failure streak (`serve_max_fails`), or capacity eviction (`max_proxies`).
- Failed candidates go to `candidates.lst` with source attribution; `PoolReprobeLoop` re-emits up to `pool_retry_batch` every `pool_retry_interval` with non-blocking backpressure. Re-probing is the lowest-priority consumer: it runs only while the proven count is between `proven_low_water` and `proven_high_water`, only below a quarter of `channel_size` (the top 75% is reserved for fresh candidates), and takes ~10% of measured check throughput.
- SLO intake controller: `Collector.emit` checks `Bucket.ProvenCount()` with hysteresis (`proven_low_water`/`proven_high_water`), re-checking the latch while a site's candidate list is emitted. At or above the high water mark, plain candidates are archived to the candidate pool instead of being sent to the checker (`collector_intake_deferred_total`); encrypted candidates (`vless`, `trojan`, `ss`, `hy2`, `tuic`) keep flowing for the stable export/gate. While the latch is paused and the proven count is below the high water mark, a deterministic `plain_intake_trickle_percent` share of plain candidates still passes, so a long pause between low and high water does not starve the serving tier; at or above high water, the pause is total for plain candidates except the dedicated `publish_intake_percent` (default 5%) share of anonymous plain candidates from public HTTP(S) sources, which keeps the public list feed alive. Plain candidates are also archived once the shared checker channel holds 1/8 of `channel_size`, so a resumed cycle never blocks on a full channel. Intake resumes at or below low water.
- `good_proxies.last` rotates atomically to its newest half at `storage.good_file_max_lines`; the startup seed reads only the newest `revalidate_seed_max` lines.
- Failure kinds drive scheduling. A 404/410 parks the source for `site_park_duration` immediately; captcha/blocked answers park for the same duration after `site_max_fails` consecutive failures; network errors back off exponentially from `site_cooldown`, capped at `site_park_duration`; 429 honors `Retry-After`. The failure streak survives cooldown expiry and resets only on a successful fetch. At `site_exclude_after` consecutive failures, the source is excluded for `site_exclude_duration` (skipped even on a forced wake, automatically revived on expiry, and never removed from `sites.txt`; an admin retry-now clears it). A cooling source on a forced wake still makes one cheap direct attempt, and 304/unchanged counts as healthy. A dead URL (404/410) is excluded after `site_not_found_exclude_after` consecutive failures rather than waiting for the generic threshold. Captcha/blocked classification applies only to HTML responses; text/plain, JSON, and YAML subscriptions that merely contain words like "captcha" are not parked.
- Changed sources poll at `cycle_sleep`, while unchanged ones back off by 2x/4x/8x, capped at 6h; low-yield proven sources poll 4x less often. A source with fresh candidates stays in the exploration band while a 2h trial runs (a zero-live burst of 200 candidates after 30m ends the trial early); a live pass recovers it immediately.
- While the checker reports `probe_outage`, quality demotion is frozen; on recovery, the outage span is added back to the trial/live/window timestamps.
- `data/sites.idx` holds validators, fingerprints, stats, `NextDue`, and the extractor fingerprint (algorithm version + ordered `regexp.txt` lines), saved atomically each cycle via `writeFileAtomicTo` (`tmpPatternSiteStats`). On load, a missing or different extractor fingerprint clears ETag/Last-Modified and body/candidate fingerprints, resets the unchanged streak, and makes sources due now while keeping quality/lifetime telemetry, forcing one full re-fetch and re-extract. Version-2 state files migrate on load: a legacy failure streak with no failure kind is reset (the old counter decayed on cooldown expiry and predates the park/exclude policy), while cooldown and next-due timestamps are kept.
- Sources that fetch but emit nothing and are currently due (not cooling, not parked) are reported by the stats loop after `collector.site_zero_yield_cycles` fetches (`collector_zero_yield_sources`) and parked for `site_park_duration` after `site_zero_yield_park_cycles` fetches; parked sources drop out of probing until they are due again. Low-yield sources are additionally capped to `low_yield_candidates_per_site` candidates per cycle.

## 6. Admin surface

`server.admin_listen` (default `127.0.0.1:9090`) serves HTTP and HTTPS on the same port; `mixedListener` inspects the first byte (`0x16` = TLS). `server.admin_token` gates every route except `/health`, `/ready`, `/`, and `/static/*` (via a Bearer header or `?token=`). Mutating methods also pass `requireSameOrigin`, which rejects cross-site `Sec-Fetch-Site`/`Origin`; mutating endpoints pass `limitMutating` (64 KiB body cap, per-IP fixed window `admin_rate_per_minute`). The client IP is taken from `RemoteAddr` only.

| Route | Purpose |
|---|---|
| `GET /` | Admin UI: Live proxies, Sources, 24h history, sites.txt, Logs |
| `GET /static/admin.css`, `/static/admin.js` | Embedded assets (no live data) |
| `GET /health` | Build identity (`version`, `commit`, `build_date`, `dirty`), counters, loop heartbeats, gauges, admin TLS certificate state |
| `GET /ready` | 200 while proven proxies exist (`Bucket.ProvenCount`), else 503 |
| `GET /api/sources` | Per-source telemetry, including hourly quality `history` |
| `GET /api/proxies?scope=hot\|served\|checked\|all` | Lists rows; supports `format=text\|csv\|jsonl` plus `country` and `asn` filters |
| `GET/POST/DELETE /api/sites` | Read/edit `sites.txt` (atomic write, `.bak`, empty list refused) |
| `POST /api/proxies/revalidate` | Force revalidation: `{"urls":[...],"keys":[...]}` |
| `POST /api/proxies/drop` | Remove proxies from the queue |
| `POST /api/sources/cooldown` | Clear a source's cooldown |
| `POST /api/collector/wake` | Force a collector cycle |
| `POST /api/shutdown` | Graceful stop (drain, save, flush) |
| `GET /api/metrics` | Counters, rates, gauges; `?format=text` flat Prometheus lines; `?format=prometheus` labeled families (per-front requests, check failure stages, dial failure classes) + histograms (`serve_dial_seconds`, `serve_ttfb_seconds`) + `protator_*` gauges; scrape example in `deploy/prometheus.yml` |
| `GET /api/logs?category=...&limit=...&q=...&level=warn\|error` | In-memory log tail (`collector`/`checker`/`serve`/`system`) with case-insensitive text and keyword severity filters (bounded to the tail; `level` other than `warn`/`warning`/`error` is 400) |
| `GET /api/config` | Effective config with secrets redacted |
| `GET /api/stats/history` | 24h ring (1440 samples): queue live/hot/proven, pool candidates, rates (requests, checks, dial failures, served_ok, reval dropped) |
| `GET /ws` | WebSocket state/delta messages (`state` on connect, `delta` on changes), coalesced ≤1/s with 60 s heals |
| `/debug/pprof/...` | Profiles (token-gated) |

The scopes are: `hot` for what the picker samples, `served` for entries that carried real traffic in the window, `checked` for entries validated in the window, and `all` for the entire queue, including unproven entries.

### CLI actions

The binary doubles as a small admin client for a running instance. It reads the config to resolve `admin_listen` and `server.admin_token` (overridable with `-admin-url` / `-token`):

```bash
protator -config config/config.toml -status    # /health + /ready summary
protator -config config/config.toml -sources   # per-source telemetry table
protator -config config/config.toml -reload    # POST /api/config/reload
```

## 7. Background loops

| Loop | File | Interval | Purpose |
|---|---|---|---|
| `saveLoop` | `internal/app/loops.go` | `storage.save_interval` (1m) | Atomic `proxy.lst` + `proven.idx` rewrite while dirty |
| `statsLoop` | `internal/app/loops.go` | 1m | Writes the queue stats line and rates (checks, passes, fresh vs re-probe). Watchdogs: empty queue (2 min → wake collector), dial-failure ratio, 25% hourly shrink, zero-yield sources, revalidation doubt with flat drops, probe outage (15 min of checks with no pass; also freezes source-quality demotion via `SiteRegistry.SetProbeOutage`), certificate expiry (warning at 30 days, critical at expiry, one alert per level), `private_quota` (once per month when the private serving budget is exhausted), `private_check_quota` (once per month when the private check budget is exhausted; also saves the quota state every minute), and export TLS expiry (`export_cert_expiry`, warning 30 days / critical at expiry, one alert per level) |
| `PoolReprobeLoop` | `proxy/poolloop.go` | `collector.pool_retry_interval` (3m) | Non-blocking re-probe of up to `pool_retry_batch` pool candidates, only inside the SLO band and the channel's bottom quarter |
| `RevalidateLoop` | `proxy/revalidate.go` | `storage.revalidate_interval` (15m) | Hot-focused pass: the pass budget goes to every hot entry first, then to cold entries up to `revalidate_max_per_pass` (capped by `revalidate_cold_per_pass`); skips recently served entries. Ordering is adaptive: effective age is time since last successful check weighted by predicted hazard (Beta-smoothed lifetime survival rate from ok/fail totals, check strikes, serving failure streak, slow check, young proxy), so suspect entries are re-checked before older healthy ones while the whole queue still rotates |
| `smokeLoop` | `internal/app/smoke.go` | `server.smoke_interval` (6h) | Sends two real requests through each local HTTP/HTTPS/SOCKS5 front (`server.smoke_url`; `"off"` disables) to keep serving-path metrics fresh |
| stats recorder | `internal/app/adminapi.go` | 1m | 1440-sample history ring for graphs and WS state |
| beat tracker | `internal/app/beats.go` | 5s | Records the last progress timestamp per subsystem |
| WS notifier | `internal/app/adminws.go` | 1s tick | Sends coalesced deltas; skipped when no clients are connected |
| export refresh | `internal/app/export.go` | `export.refresh_minutes` (5m) | Rebuilds the proven-tier random sample and the curated stable slice for the list service |
| gate sync | `deploy/gate/protator-gate-sync.timer` | `OnUnitActiveSec=2min` (30s after boot) | Fetches `?stable=1&format=singbox` from the loopback export, validates and renders `/etc/protator-gate/config.json` and `/var/www/sub/protator.json`; restarts only on config change, and backs up/rolls back on failure |
| load smoke | `deploy/protator-load-smoke.timer` | `OnUnitActiveSec=12h` (10m after boot) | Runs `deploy/load-smoke.sh` (a light `servertest/stress.sh` pass, 200 requests per front), appends one summary line per front to `data/load-smoke.log`, and posts a `load_smoke` webhook alert on any FAIL |
| state backup | `deploy/protator-backup.timer` | `OnCalendar=daily` (persistent) | Runs `deploy/backup.sh`: tars `data/{proxy.lst,good_proxies.last,proven.idx,sites.idx,candidates.lst,private.lst,private_quota.json}` (existing files only) + `config.toml` into a mode-600 archive in `PROTATOR_BACKUP_DIR` (keeps `PROTATOR_BACKUP_KEEP`=7) and optionally rsyncs it to `PROTATOR_BACKUP_REMOTE` |

## 8. Candidate pool

The format is `host:port` or `scheme://host:port`, optionally followed by `\t<source-url>`. Lines without a suffix load with an empty source. `Good()` matches by proxy key regardless of suffix.

Capacity is `collector.max_candidates` (and `storage.max_bytes`). At the cap, the oldest line is evicted to make room for new failures; the file is append-only while rotating and is rewritten from memory every 8192 evictions (and on load if oversized) using a temporary file, fsync, and rename. On load, an oversized file is trimmed to its newest tail.

## 9. VLESS / REALITY / Trojan details

### 9.1 VLESS handshake packet (client → server)

```
version (1) = 0
uuid (16 bytes)
addon_len (1) = 0, or the protobuf flow=xtls-rprx-vision
addons (addon_len bytes)
command (1) = 1 (TCP connect)
port (2 bytes, big endian)
address: type(1) + data (IPv4=1/4B, Domain=2/len+name, IPv6=3/16B)
```

Field order matches Xray: addons before command, port before address. The data plane (header, response, Vision padding/direct) is handled by `github.com/sagernet/sing-vmess/vless`; Vision requires `-tags with_utls` with the `metacubex/utls` connection.

### 9.2 REALITY handshake

1. uTLS builds a TLS 1.3 ClientHello with an X25519 key share.
2. Shared secret = X25519(client key-share private, server `pbk`).
3. `auth_key = HKDF-SHA256(shared, salt=ClientHello.random[:20], info="REALITY", len=32)`.
4. Replace the 32-byte `legacy_session_id` with `version(4) + Unix seconds BE(4) + sid(1..8 bytes zero padded)` sealed with AES-GCM (nonce `ClientHello.random[20:32]`, AAD = ClientHello with cleared session ID). The ciphertext is written to both `hello.SessionId` and `hello.Raw[39:71]` (uTLS sends `Raw`).
5. Server verifies token/sid/time/SNI and completes TLS 1.3; client verifies the REALITY certificate `HMAC-SHA512(auth_key, ed25519_public_key)`.
6. VLESS response and `xtls-rprx-vision` are handled by `sing-vmess`. `spider`/`spiderX` is preserved but not sent on the stream.
7. `sid` is hexadecimal binary (0..8 bytes). Without `with_utls`, `flow=xtls-rprx-vision` is rejected by the dialer.

### 9.3 uTLS fingerprinting

The dialer uses `github.com/metacubex/utls` with `HelloChrome_Auto` as the default (`fp=chrome`; `firefox`, `safari`, `edge`, `ios`, `android`, `360`, `qq`, `random`, and `randomized` are supported). `security=none` skips uTLS/REALITY and runs the same handshake on raw TCP.

### 9.4 Trojan

`parseTrojanURL` accepts raw TCP (`type=tcp` or absent) and WebSocket (`type=ws` with `path`/`host`); `grpc`/`xhttp` and `reality` are rejected. The password is kept in URL form so `#`/`@` round-trip; the token is blanked from the text so the same `host:port` is not emitted anonymously. `security=tls` (default) dials TLS with SNI-or-host and `InsecureSkipVerify`; `none` is plaintext. The handshake carries SHA224(password). Credentials are part of proxy identity everywhere.

### 9.5 Plain-scheme credentials

The accepted shapes are `scheme://user:pass@host:port`, bare `user:pass@host:port`, and the column form `host:port:user:pass`. The scheme and bare forms require `:` in userinfo: `scheme://name@host:port` keeps the socket anonymous, while bare `name@ip:port` is skipped as an email/contact. The column form requires no scheme and no `@`: one dotted host, one numeric port, and further colons stay in the password.

`ParseProxyLine` stores userinfo raw (percent-encoding preserved) in `ProxyMeta.proxyAuth`; `Key()`, `URL()`, `URLLen()` include it. The dialer sends Basic `Proxy-Authorization` for CONNECT or RFC 1929 for SOCKS5. SOCKS4 ignores auth (the protocol has none).

## 10. GeoIP

- Optional `checker.geoip_db_path` (GeoIP2-City.mmdb) and `geoip_asn_db_path` (ASN database).
- On successful validation, country and ASN are attached to the proxy.
- Admin filters accept `/api/proxies?country=US&asn=AS12345`; export rows include country and ASN.

## 11. Configuration reference

The defaults below are the shipped `config/config.toml` values. Keys commented out in the shipped file (`admin_token`, `proven_latency_max`, `geoip_db_path`, `geoip_asn_db_path`) are unset there and run with the off/empty value shown; `fillDefaults` in `proxy/config_defaults.go` only fills keys the file omits.

### `[server]`

| Key | Default | Description |
|---|---|---|
| `listen` / `listen_https` | `127.0.0.1:8888` / `127.0.0.1:8443` | HTTP/HTTPS forward listeners |
| `tls_cert_file` / `tls_key_file` | `""` / `""` | TLS front cert/key pair; must be set together, otherwise an ephemeral self-signed certificate is generated at startup |
| `read_timeout` / `write_timeout` / `idle_timeout` | `60s` / `120s` / `90s` | Client-side HTTP server timeouts (0 disables them) |
| `keep_alives` | true | HTTP keep-alives on the forward fronts |
| `verbose` | false | goproxy verbose logging |
| `proxy_auth` | `[]` | `user:pass` entries for all forward fronts (HTTP Basic / SOCKS5 RFC 1929) |
| `require_proxy_auth` | true | Refuses a non-loopback open forward listener |
| `deny_destinations` | private/bogon CIDRs | Literal-IP/`localhost` target ACL; an explicit `[]` disables it |
| `block_connect` | host regex list | CONNECT host:port regexes rejected outright |
| `waste_hosts` | 4 hosts | Hosts answered locally with a `200 text/plain` body reading `Waste` |
| `block_url_suffixes` | `.gif`, `.jpg`, `.svg`, `.woff`, `.ttf` | URL path suffixes answered with the same empty body |
| `max_proxies` | 2,000,000 | Live queue cap |
| `dial_timeout` | `5s` | Upstream TCP dial timeout |
| `tls_handshake_timeout` | `8s` | Upstream TLS handshake timeout |
| `response_header_timeout` | `10s` | Upstream response-header timeout |
| `max_idle_conns` / `idle_conn_timeout` | 128 / `90s` | Idle-pool limits on the forward dialer's transport; inert on the serving path while `DisableKeepAlives` is on (checker and collector build their own transports) |
| `serve_retries` | 3 | Failover attempts |
| `serve_max_fails` | 3 | Consecutive failures before eviction |
| `pick_probes` | 8 | Rejection-sampling probes per pick |
| `pick_serve_window` | 90s | Serving proof window |
| `pick_fresh_window` | 20m | Proof window for a fresh validation or successful serving dial (must exceed revalidate interval) |
| `serve_total_timeout` | 25s | Per-request budget |
| `serve_connect_probe` | 3s | CONNECT first-byte deadline |
| `serve_response_probe` | 3s | Plain HTTP first-byte deadline |
| `serve_block_detect` | true | Interstitial/block-page detection on 200 text/html responses |
| `serve_block_max_bytes` | 16384 | Max body bytes read by the block-page sniff |
| `serve_sniff_timeout` | 3s | Block-page body sniff budget |
| `serve_require_proven` | false | Fail-closed serving using proven tiers |
| `serve_countries` | `[]` | Geo-aware routing: serves only proxies whose GeoIP exit country is in this ISO alpha-2 allowlist; proxies without a country are skipped while the list is set (`ErrNoAllowedProxy` when none match). Hot-reloadable. |
| `serve_asns` | `[]` | Geo-aware routing by exit ASN (`AS12345`, bare numbers accepted); combined with `serve_countries` (AND), proxies without an ASN are skipped while set. Hot-reloadable. |
| `chain_proxy` | `""` | Proxy chaining: tunnels serving connections to the pool proxy through this fixed http/https/socks5 proxy (`client -> protator -> chain_proxy -> pool proxy -> target`). May embed credentials, so it is redacted in `/api/config`; UDP upstreams (hy2/tuic) and socks4 pool proxies are not chained |
| `serve_pin_by` | `conn` | Stickiness key: `conn` or `client` |
| `serve_pin_ttl` / `serve_pin_max` | `10m` / 100000 | Pin TTL and table cap |
| `shutdown_timeout` | `10s` | Graceful-shutdown drain budget (in-flight requests and checker workers). Background loops are awaited before the queue save and pool flush run |
| `admin_listen` | `127.0.0.1:9090` | Admin listener (empty disables) |
| `admin_token` | `""` | Bearer/query token for admin routes except `/`, `/static/*`, `/health`, `/ready` |
| `admin_rate_per_minute` | 60 | Mutating-request budget per client IP |
| `client_rate_limit_per_min` | 0 (off) | Per-client-IP limit on serving requests/sessions, applied independently by each of the HTTP, HTTPS, and SOCKS5 fronts (each keeps its own 1-minute window); rejections are counted in `front_rate_limited_total` |
| `smoke_interval` | `6h` | Periodic self-smoke through the local HTTP/HTTPS/SOCKS5 fronts (2 requests each); 0 also uses the default |
| `smoke_url` | `http://checkip.amazonaws.com/` | Target URL for the self-smoke; `"off"` disables the loop |
| `POST /api/config/reload` | — | Hot-reloads SLO water marks, exploration quota, failure-kind park/exclude, check budget, alert webhook, export refresh, and the `serve_countries`/`serve_asns` allowlists without restart. Applied by copy-on-write: a new config snapshot is built, published atomically to the checker/collector/admin, and readers keep the previous immutable snapshot until the swap. Listener/TLS/auth/admin/logging/chain changes require a restart. |

### `[socks5]`

| Key | Default | Description |
|---|---|---|
| `enabled` | true | Enable SOCKS5 front |
| `listen` | `127.0.0.1:1080` | SOCKS5 listener |
| `dial_timeout` | 120s | Tunnel dial budget |
| `idle_timeout` | 5m | Idle relay deadline |

The SOCKS5 front supports CONNECT and UDP ASSOCIATE (RFC 1928). UDP datagrams are relayed through a randomly chosen live SOCKS5 upstream from the queue (other schemas cannot relay UDP); when no SOCKS5 upstream is available, the association is refused with `0x07`. Per-datagram destinations are checked against `server.deny_destinations`.

### `[checker]`

| Key | Default | Description |
|---|---|---|
| `workers` | 600 | Parallel validation workers |
| `channel_size` | 10,000 | Candidate channel buffer |
| `self_ip_urls` | 2 HTTP + 1 HTTPS | Exit-IP probes: two HTTP services (`checkip.amazonaws.com`, `icanhazip.com`) race for the anonymity verdict; the HTTPS service proves CONNECT tunnelling. A URL failing 3 races in a row is cooled down for 2 minutes |
| `tests_file` | `""` (shipped config: `config/checkers.toml`) | Content test templates; empty disables content tests |
| `tcp_timeout` | 8s | TCP pre-dial timeout (one per candidate; skipped for hy2/tuic) |
| `connect_timeout` | 30s | Proxy/TLS connect timeout |
| `tls_handshake_timeout` | 30s | TLS handshake timeout for checker probe transports |
| `response_timeout` | 60s | HTTP response timeout |
| `total_timeout` | 60s | Per-attempt ceiling |
| `check_budget` | 90s | Whole-candidate ceiling (0 disables) |
| `probe_order` | `["http","socks5","socks4","https"]` | Protocol probe order for schema-less candidates |
| `leak_probe_urls` | 2 HTTPS echo endpoints | Header-echo endpoints for transparent-leak detection (empty = off) |
| `require_stable_exit` | true | Reject rotating exit IPs |
| `e2e_probe` | true | Serving-path tunnel probe |
| `tls_probe_host` | `api.ipify.org:443` | Exit-honesty TLS target (`off` disables); evidence only |
| `proven_latency_max` | 0 (off) | Marks slow validations so the picker can demote them |
| `geoip_db_path` | `""` | MaxMind City database (country) |
| `geoip_asn_db_path` | `""` | MaxMind ASN database (`AS12345 Provider`) |
| `dataset_file` | `""` | Opt-in JSONL per-check outcome log (ts/port/schema/entry_asn/entry_country/exit_asn/exit_country/`/24` or `/48` prefix/hashed source/ok/stage/latency/reprobe/`shadow_p`; no credentials, full hosts or raw sources — entry geo is recorded for failures too, exit geo only on success); rotates at 64 MiB to `.1` |
| `shadow_scoring` | false | Opt-in online logistic-regression shadow predictor of check success (FNV-hashed schema/port/reprobe/source hash/prefix/host features, SGD). Never ranks candidates, never touches the serving path; records `shadow_p` in the dataset and `shadow_predictions_total`/`shadow_brier_milli_total`. Weights are in-memory only and reset at restart. Promotion requires the Brier skill score > 0 separately on **first-seen** candidates and on **reprobes**: on revalidation-heavy chronological slices most rows revisit known hosts, so aggregate Brier overstates generalization |

### `[collector]`

| Key | Default | Description |
|---|---|---|
| `sites_file` | `config/sites.txt` | Source list |
| `regex_file` | `config/regexp.txt` | Extraction regexes |
| `state_file` | `data/sites.idx` | Per-source validators, fingerprints, extractor fingerprint, recent-quality window and next-due schedule |
| `fetch_workers` | 10 | Parallel source fetches |
| `fetch_retries` | 5 | Via-proxy retries on failure |
| `http_timeout` | 45s | Fetch timeout |
| `page_timeout` | 30s | Playwright page timeout (`use_browser`) |
| `cycle_sleep` | 10m | Delay between cycles; base source poll interval |
| `site_cooldown` | 30m | Base cooldown after `site_max_fails` consecutive failures; also the base of network exponential backoff and the fallback for rate-limited answers without `Retry-After` |
| `site_max_fails` | 3 | Consecutive fetch failures before captcha/blocked answers are parked and network failures start exponential backoff |
| `site_park_duration` | 24h | Park duration for 404/410 immediately and for captcha/blocked after `site_max_fails`; also the cap for exponential backoff |
| `site_exclude_after` | 5 | Consecutive failed fetches before the source is excluded from scheduling |
| `site_not_found_exclude_after` | 3 | Consecutive 404/410 failures before exclusion (short-circuits the generic threshold) |
| `site_zero_yield_park_cycles` | 6 | Fetches with zero lifetime candidates before the source is parked for `site_park_duration` |
| `low_yield_candidates_per_site` | 100 | Per-cycle candidate cap for sources in the low-yield band, used instead of `max_candidates_per_site` |
| `site_exclude_duration` | 168h | Exclusion window (auto-revived on expiry; manual retry-now clears it) |
| `proven_low_water` | 220 | SLO intake resumes plain candidates at or below this many proven proxies |
| `proven_high_water` | 350 | SLO intake pauses bulk plain candidates at or above this many proven proxies (encrypted candidates continue) |
| `plain_intake_trickle_percent` | 15 | Share of plain candidates still admitted while pinned in the paused band below high water; 0 disables trickle (`fillDefaults` uses 15; 100 disables the pause below high) |
| `publish_intake_percent` | 5 | Share of anonymous plain candidates from public HTTP(S) sources admitted even while the SLO latch is saturated; keeps the public list feed alive without credential/private leakage (negative disables) |
| `max_sites_per_cycle` | 60 | Cap on the selected due sources per cycle (0 = all due) |
| `source_explore_percent` | 15 | Share of cycle slots reserved for exploration (never-fetched/unproven) sources |
| `max_candidates_per_site` | 1000 | Cap per source per cycle |
| `max_candidates` | 200000 | Persisted candidate-pool cap (oldest evicted first) |
| `pool_retry_batch` | 250 | Pool re-probe batch size |
| `pool_retry_interval` | 3m | Pool re-probe interval |
| `site_zero_yield_cycles` | 3 | Fetches before a zero-yield source is reported |
| `use_browser` | false | Playwright fallback |
| `browser_headless` | true | Run the Playwright browser in headless mode |
| `static_links_file` | `""` | Local links/subscription file loaded as `static://<path>` |

### `[storage]`

| Key | Default | Description |
|---|---|---|
| `queue_file` | `data/proxy.lst` | Live queue |
| `good_file` | `data/good_proxies.last` | Audit of accepted proxies |
| `good_file_max_lines` | 50000 | Audit cap; rotates to the newest half, and the seed reads the tail |
| `proven_file` | `data/proven.idx` | Warm-tier sidecar |
| `candidates_file` | `data/candidates.lst` | Failed-candidate pool |
| `debug_proxies_file` | `data/debug_proxies.txt` | Last validated proxies |
| `debug_proxies_max` | 50 | Lines kept in `debug_proxies.txt` |
| `save_interval` | 1m | Queue save interval |
| `revalidate_interval` | 15m | Revalidation interval |
| `revalidate_workers` | 200 | Parallel revalidation workers |
| `revalidate_fresh_servers` | 15m | Skips recently served entries |
| `revalidate_max_per_pass` | 30000 | Revalidation pass budget |
| `revalidate_cold_per_pass` | 256 | Cap on non-hot (cold queue) entries re-checked per periodic pass; hot entries are always refreshed first |
| `demote_after_fails` | 3 | Consecutive failed revalidations before removal |
| `revalidate_seed_rate` | 200/s | Startup seed pacing |
| `revalidate_seed_max` | 5000 | Startup re-check cap |
| `max_bytes` | 268435456 | Queue file byte budget |

### `[logging]`

| Key | Default | Description |
|---|---|---|
| `dir` | `data/logs` | Per-category logs (`collector`/`checker`/`serve`/`system`) |
| `max_bytes` | 33,554,432 | Rotation threshold per file |
| `keep` | 5 | Rotated generations kept |
| `format` | `"text"` | Line format: `"text"` (stdlog-compatible) or `"json"` (one JSON object per line with ts, level, component, msg) |

### Publication script

Publication is intentionally external: `deploy/publish_proxies.py` (run by `protator-publish.timer` every 10 minutes) reads the admin API, keeps credential-free `http`/`https`/`socks4`/`socks5` rows whose `source` is listed in `collector.sites_file` (never `static://`, `PUBLISH_EXCLUDE_SOURCES`, or unattributed rows) with proof inside 30 minutes, `ok_total >= PUBLISH_MIN_OK` (default 1), zero serving failure streaks and `latency_ms <= PUBLISH_MAX_LATENCY_MS` (default 10000, up to `PUBLISH_MAX_PER_SCHEMA`=500 per schema), writes `data/publish/protator-proxies/` (per-protocol files, `all.txt`, `fast.txt` with ≥2 checks and latency ≤ 2 s, `proxies.json` metadata without sources, `badge.json` shields endpoint, `README.md`, `stats.json`, `LICENSE`), and commits the snapshot to the root of the orphan branch `LIST_BRANCH` (default `proxies`) of `LIST_REPO_SLUG` (default `hzcht/protator`) with `GITHUB_TOKEN` from `/etc/protator/publish.env` (`LIST_FOLDER` can nest files; the branch is created orphan on first run and `master` keeps only the `protator-proxies/README.md` stub); the commit carries `[skip ci]`. After 6 hours without fresh entries the README/stats are marked stale and one `publish_hold` alert is sent. The app config has no publication section.

### `[alerts]`

| Key | Default | Description |
|---|---|---|
| `webhook_url` | `""` | Optional endpoint for watchdog events (`{kind,severity,message,time}`); redacted in `/api/config`; the load-smoke script posts `load_smoke` to it too, and gate-sync uses `PROTATOR_ALERT_WEBHOOK` for `gate_hold` |
| `webhook_cooldown` | `15m` | Minimum interval per event kind |
| `webhook_timeout` | `5s` | Single POST timeout |

### `[private]`

| Key | Default | Description |
|---|---|---|
| `enabled` | false | Load operator-owned (private/paid) proxies from `file` as source `private://<path>` |
| `file` | `config/private.txt` | Share links / subscription document (same formats as `static_links_file`); missing file is ignored |
| `list_file` | `data/private.lst` | Persisted URL list of private entries so the class survives restart without changing the queue format |
| `mode` | `"fallback"` | `fallback` (private while public proven below `min_public_proven`, back at `resume_public_proven`) or `priority` |
| `min_public_proven` | 40 | Fallback switch-on threshold (public proven count) |
| `resume_public_proven` | 80 | Fallback switch-back threshold (hysteresis) |
| `monthly_serve_quota` | 0 | Monthly serving dial attempt budget for private proxies (UTC calendar month; 0 = unlimited). Exhaustion excludes private entries from picks (public fallback) and emits one `private_quota` alert per month; gauge `private_quota_exhausted` |
| `monthly_check_quota` | 0 | Independent monthly validation/revalidation budget for private proxies (UTC calendar month; 0 = unlimited). Exhaustion pauses private checks without dropping entries or affecting serving, emits one `private_check_quota` alert; gauge `private_quota_checks_exhausted`. Shared counters: `private_checks_total`, `private_checks_passed_total`, `private_served_total` vs `public_served_total`, `private_quota_blocked_total` |
| `quota_file` | `data/private_quota.json` | Persisted monthly quota usage (JSON, atomic write, rolled over at UTC month boundary) |

Private candidates bypass the SLO plain-intake pause, are protected from `max_proxies` capacity eviction, and the class is sticky by proxy key: the same URL from a public source keeps the private flag. `exportService.rebuild`/`stableSample` and the publication allowlist skip private entries; picker masks keep them out of public picks while fallback is inactive.

### Environment overrides

For containers, `internal/app/envconfig.go` layers a narrow env set over the loaded TOML before `-check` and startup: `PROTATOR_HTTP_LISTEN`, `PROTATOR_HTTPS_LISTEN`, `PROTATOR_SOCKS5_LISTEN`, `PROTATOR_ADMIN_LISTEN`, `PROTATOR_EXPORT_LISTEN`, `PROTATOR_PROXY_AUTH` (comma-separated `user:pass`), `PROTATOR_ADMIN_TOKEN`, `PROTATOR_GEOIP_DB`, `PROTATOR_GEOIP_ASN_DB`. Everything else remains file-only.

### `[export]`

| Key | Default | Description |
|---|---|---|
| `enabled` | true | List distribution service |
| `listen` | `127.0.0.1:8899` | Read-only endpoint |
| `refresh_minutes` | 5 | Snapshot rebuild interval |
| `list_size` | 1000 | Sample size / max per request |
| `stable_size` | 12 | Curated stable slice size (`?stable=1`) |
| `pac_proxy` | `""` | Forward proxy `host:port` advertised by `GET /proxy.pac`; empty derives it from `server.listen`, replacing a wildcard host with the request `Host` name only when `export.token` is not set (a protected wildcard listener requires an explicit `pac_proxy`) |
| `token` | `""` | Bearer/`?token=` token required on every export request (list and PAC); redacted from `/api/config`; empty keeps the endpoint open |
| `rate_limit_per_min` | 0 | Per-IP fixed-minute request cap on the export listener (0 = unlimited; 429 + `Retry-After`, counter `export_rate_limited_total`) |
| `cors_origins` | `[]` | Explicit origin allowlist for browser consumers; empty = no CORS headers, `*` is not a wildcard; matching origins get `Access-Control-Allow-Origin`/`Vary: Origin`, preflight `OPTIONS` answers 204 |

`GET /?schema=http|https|socks4|socks5|vless|trojan|ss|hy2|hysteria2|tuic` (`hysteria2` is an alias for `hy2`) filters the snapshot before `count`; unknown values return 400. `country=<ISO>` and `asn=<substring>` apply the same GeoIP filters as the admin list. The snapshot is rebuilt every `refresh_minutes`.

`?stable=1` selects the curated stable slice (`export.stable_size`): encrypted schemas only (`vless`, `trojan`, `ss`, `vmess`, `hy2`, `tuic`), at least two successful proofs (`ok_total >= 2`), zero revalidation strikes and zero serving failures, not slow, not forged TLS (`tls_honesty_rank >= 0`), fresh within 30 minutes, TLS required for VLESS/Trojan/VMess, and no `vmess` `none`/`zero` cipher or `insecure` Hysteria2/TUIC. Rows are ranked by successful-proof count, then latency, freshness, TLS honesty, and key.

`GET /proxy.pac` is a small proxy auto-config script (`function FindProxyForURL(url, host)`) returning `PROXY <pac_proxy>; DIRECT`; an unsafe/invalid `pac_proxy` is ignored and falls back to `server.listen` or `127.0.0.1:8888`. When `export.token` is set, requests without a matching Bearer header or `token` query get 401 (constant-time compare).

`format=txt|json|singbox|clash|xray|v2rayn` — `txt` (default) is one proxy URL per line, and `json` returns `{url,schema,host,port}` rows. `format=singbox` requires `stable=1` and returns sing-box outbound objects; `format=clash` returns a Clash/Mihomo `proxies:` YAML fragment (usable directly as a proxy-provider payload); `format=xray` returns `{"outbounds":[...]}` Xray-core JSON (Hysteria2/TUIC skipped); `format=v2rayn` returns a base64 newline subscription of share links. All formats carry credentials; keep the listener loopback-only. An empty stable slice returns `[]`.

List responses support `HEAD`, gzip (`Accept-Encoding: gzip`, ETag of the compressed representation), conditional requests (`ETag`/`If-None-Match` and `Last-Modified`/`If-Modified-Since` → `304`, `Cache-Control: no-cache`) and subscription metadata headers: `profile-update-interval` (refresh period in hours, minimum 1), base64 `profile-title` (`Protator`), and `Content-Disposition` with the format and stable flag in the filename. `Vary: Accept-Encoding` is always set.

The `deploy/gate/` consumer runs from `protator-gate-sync.timer` (30 s after boot, then every 2 min). It fetches the stable sing-box export (optionally from a remote HTTPS export with `PROTATOR_EXPORT_URL`, `PROTATOR_EXPORT_TOKEN` and `PROTATOR_EXPORT_CA`; the export listener enables TLS when `export.tls_cert_file` and `export.tls_key_file` are both set), validates and renders `/etc/protator-gate/config.json` and `/var/www/sub/protator.json`, runs `sing-box check`, and replaces them atomically (with `config.json.bak`). It restarts `protator-gate.service` only when the rendered config changed, and rolls back on restart failure. A fetch/validation failure leaves the previous config in place. When the stable slice is empty and the previous gate config was active, the script holds it (`state=hold`) and, once the hold lasts past `PROTATOR_HOLD_ALERT_SECONDS` (default 600s), posts one `gate_hold` webhook alert per episode to `PROTATOR_ALERT_WEBHOOK` (a TLS verification failure uses the distinct `gate_tls` kind with CA/certificate guidance); the hold clock resets as soon as the state leaves hold. The app cert watchdog also monitors the export TLS pair and alerts under `export_cert_expiry`.

The gate config is a snapshot between sync runs, so a newly eligible tunnel appears after the next export rebuild (`refresh_minutes`, default 5m) plus a timer tick. With no stable tunnels, the final outbound is `block` (fail closed), while private/RU direct rules stay intact.

## 12. Runtime files

| File | Purpose |
|---|---|
| `data/proxy.lst` | Live queue (atomic rewrite when dirty) |
| `data/good_proxies.last` | Accepted-proxy audit (capped, rotated) |
| `data/proven.idx` | Warm-tier sidecar (key, stamps, latency EMA, source, geo) |
| `data/candidates.lst` | Failed-candidate pool |
| `data/sites.idx` | Per-source validators, fingerprints, extractor fingerprint, quality window and next-due schedule |
| `config/sites.txt` | Source list (admin-editable, reloaded each cycle) |
| `config/sites.txt.bak` | Previous `sites.txt` version |
| `config/regexp.txt` | Extraction regexes |
| `config/checkers.toml` | Content test templates |
| `config/config.toml` | Main configuration |
| `data/logs/*.log`, `*.log.1..5` | Per-category rotating logs |
| `data/debug_proxies.txt` | Last N validated proxies |
| `data/publish/protator-proxies/` | Anonymous publication snapshot written by `deploy/publish_proxies.py` |

Subscription/source formats are documented in `docs/REGEX.md`, operational procedures in `docs/OPS.md`, and contributor workflow in `docs/DEVELOPER.md`.
