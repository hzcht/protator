# Changelog

All notable changes to this project are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
Tagged releases get their own heading with the tag's date; everything not in
a tag lives in `## [Unreleased]`, because an unmarked change is a change
nobody can find.

## [Unreleased]

## [0.2.0-rc.1] - 2026-12-20

### Added

- **Build identity in `-version` and `/health`.** `protatorVersion` stays the
  single hand-maintained semver (`internal/app/version.go`); commit, build
  date and dirty flag come from the VCS metadata Go embeds
  (`runtime/debug.ReadBuildInfo`). `-version` prints `X.Y.Z (commit, date[,
  dirty])` and `/health` exposes `version`, `commit`, `build_date`, `dirty`,
  so a soak log or an operator can match a deployed binary to a commit.
  `TestParseBuildID`, `TestFormatVersion`, `TestVersionFields`.
- **CI release pipeline on `v*` tags.** `ci.yml` now triggers on tags and adds
  a `release` job (after `test-race`, `quality`, `build-windows`) that fails
  when the tag differs from `protatorVersion` or the matching CHANGELOG section
  is missing, builds `linux/amd64` and `windows/amd64` with `-tags with_utls`,
  writes `SHA256SUMS` and publishes the GitHub release from the CHANGELOG
  section.
- **TLS honesty inconclusive breakdown.** `check_tls_inconclusive_dial_total`,
  `check_tls_inconclusive_timeout_total` and `check_tls_handshake_failed_total`
  split the 42% inconclusive probes by cause (tunnel never opened, handshake
  deadline, reset/EOF/bad record) without changing the verdict.
  `TestTLSHonestyProbeInconclusiveReasons`.
- **Per-source scheduling, content fingerprints and recent-quality scoring.**
  `collector.state_file` (default `data/sites.idx`) persists per-source
  ETag/Last-Modified validators, body SHA-256, order-independent
  candidate-set hash (credentials and protocol options included via
  `Candidate.key()`), unchanged streak, recent-quality window, `NextDue` and
  the extractor fingerprint (algorithm version + ordered `regexp.txt` lines)
  atomically each cycle through `writeFileAtomicTo` (`tmpPatternSiteStats`,
  registered with `SweepOrphanTMP`); a missing file starts cold. A matching
  stored body SHA-256 short-circuits before `Extract` (no candidate
  allocation); a changed extractor fingerprint clears stored validators and
  body/candidate fingerprints, resets the unchanged streak and makes sources
  due now while keeping quality telemetry. The pre-existing `ExtractCached`
  body memo was removed because its cloned `Candidate` strings were
  substrings into whole page bodies (pprof: ~300 MB live heap pinned).
  `Collector.Run` now walks only due sources (never-fetched first, then
  longest overdue), caps at `max_sites_per_cycle`, and treats a forced wake
  as an unscheduled priority-ordered pass. Changed or 304/identical
  candidates are skipped before emit (304 counts as healthy); unchanged
  sources back off 2x/4x/8x base interval capped at 6h, while changed
  sources stay at `cycle_sleep`. Recent-quality bands rank productive
  proven > exploration > low-yield proven > failing > cooling: fresh
  emissions open a 2h trial (a 200-candidate zero-live burst after 30m ends
  it early), low-yield proven sources poll 4x rarer, and a live pass
  recovers immediately. `SiteRegistry.SetProbeOutage` is wired to the
  stats-loop `probe_outage`/`probe_recovered` verdicts so a probe outage
  freezes demotions and recovery discounts the outage span as neutral
  time. Cooling sources are skipped by the schedule until cooldown expiry
  (a forced wake still gives one cheap direct attempt). New metrics:
  `collector_sites_unchanged_total`, `collector_sites_skipped_not_due_total`.
  Extraction is bounded by `maxExtractCandidates` (20k unique candidates per
  page, deterministic first-N) and match slices are capped per pass, so a
  huge generated page cannot allocate hundreds of MB before
  `max_candidates_per_site` sampling; candidate-set fingerprints cover the
  kept prefix while `BodyHash` still covers the full body. The first
  collection cycle waits up to 35 s for startup seed revalidation
  (`RevalidateSeeded` closes a done channel; `startCollector` barrier), so
  cold fresh floods no longer starve seeds and leave the stable gate
  fail-closed after a restart. `github.com/elazarl/goproxy` is replaced by
  `./third_party/goproxy` with a local `ConnectHijack` patch that replays
  bytes pipelined with CONNECT (e.g. TLS `ClientHello`) via
  `bufferedClientReader` and forwards half-close methods; pinned by
  `TestFrontTunnelsPipelinedConnectPayload`,
  `TestExtractCandidatesCappedDeterministically`,
  `TestRevalidateSeededClosesDone`, `TestWaitStartupSeeds`,
  `TestBucketDedupFoldsValidationProof` and
  `TestRevalidateSeededPrioritizesEncryptedProvenSeeds`. Restored fresh
  proofs are promoted into the hot tail (`/ready` works immediately after a
  warm restart), startup seeds prioritize encrypted proven proxies, and a
  successful dedup revalidation now folds the new proof onto the resident
  (`okTotal`, latency, slow/TLS-honesty evidence) — previously
  `stampCheck` only moved `lastCheck`, so a restored one-proof proxy never
  reached the stable slice's two-proof threshold via startup seeds.
  Tests: `TestCandidateSetHashOrderIndependent`,
  `TestCollectorSkipsUnchangedBodyAndCandidateSet`,
  `TestCollectorUnchangedBodySkipsExtraction`,
  `TestExtractorFingerprintChanges`,
  `TestCollectorRecordsExtractorFingerprint`,
  `TestCollector304IsHealthyAndBacksOff`,
  `TestSiteRegistryPersistsFingerprintsAndSchedule`,
  `TestSiteRegistryExtractorChangeInvalidatesFingerprints`,
  `TestSiteRegistryDueBackoffAndOrder`, `TestSiteRegistryQualityBands`,
  `TestSiteRegistryTrialExpiryAndLiveRecovery`,
  `TestSiteRegistryDeadBurstDemotesEarlyAndLiveRecovers`,
  `TestSiteRegistryProbeOutageFreezesDemotion`,
  `TestCollectorRunSchedulesAndWakeForces`.
- **Stable export and isolated home-gate subscription.** `[export]` gains
  `stable_size` (default 12) and the `?stable=1` slice: encrypted schemas
  only (`vless`, `trojan`, `ss`, `hy2`, `tuic`), at least two successful
  proofs, zero revalidation/serving failure streaks, non-slow, non-forged TLS,
  fresh within 30 minutes, and TLS-required for VLESS/Trojan (no `NoTLS`, no
  insecure Hysteria2/TUIC). Rows are ranked by proof count, latency, freshness,
  TLS honesty and key. `format=singbox` (requires `stable=1`) returns
  sing-box outbound objects with deterministic `pt-<10 hex>` tags (including
  decoded Trojan passwords and TUIC heartbeat/ALPN); `stable=1` also composes
  with `format=txt|json` and `schema=`. Empty slices serialize as `[]`.
  `deploy/gate/` adds the isolated home-gate consumer: `protator-gate-sync.py`
  (run by `protator-gate-sync.timer` 30 s after boot and every 2 min) polls
  loopback export, validates the stable list, renders a dedicated
  sing-box config with its own VLESS inbound (`8444`) and fail-closed final
  `block` when no stable tunnels exist, runs `sing-box check`, atomically
  installs, restarts `protator-gate.service` only on change, and regenerates
  the separate `protator.json` subscription profiles (`protator-<name>`).
  The export snapshot itself rebuilds every `export.refresh_minutes` (default
  5 min), so tunnels refresh automatically rather than being hard-coded.
  The main sing-box config, Xray/provider refresh and main subscription are
  read-only/untouched. The gate unit needs `AF_NETLINK` and
  `CAP_NET_ADMIN`/`CAP_NET_RAW` for sing-box network initialization; the host
  `vpn-agent` `vpnctl` set also drops blocked sources on TCP 8444.
  Tests: `TestExportStableFilterAndRank`,
  `TestExportStableHandlerSingBox`, `TestExportStableEmpty`,
  `TestSingBoxOutboundDecodesTrojanPassword`, config default checks.
- **Probe-outage watchdog.** The stats loop now raises `probe_outage`
  (critical) when 15 minutes and at least 5000 checks have passed since the
  last pass: checks keep running and nothing passes, which points at the
  probe path (DNS, egress, `check_url`), not at every candidate in the pool.
  It alerts once per outage, sends one `probe_recovered` info on the first
  pass, and counts verdicts in `probe_outages_total`. Idle minutes (no checks
  started) are not silence, so an empty queue cannot look like a broken
  probe. `TestProbeGuard` / `TestProbeGuardWindow` pin the state machine.
- **Certificate-expiry watchdog.** The stats loop now checks the listener
  certificate (`proxy.LoadOrCreateTLS`/`proxy.CertNotAfter`) every minute:
  entering the 30-day window (`proxy.CertWarnDays`) logs and webhooks one
  `cert_expiry` warning, actual expiry one `cert_expiry` critical, and an
  already-announced level stays quiet. A broken configured pair only makes the
  expiry unknown (the listener startup already reports it). Transitions are
  counted in `cert_alerts_total`; `/health` already exposes the leaf's
  `days_left`/`expired`, and `-check` rejects an expired pair. Pure
  `certGuard` state machine; `TestCertGuard`/`TestCertAlertWebhook`/
  `TestCertExpiryFromConfig` pin it.
- **Fresh vs pool re-probe validation counters.** `checks_total` is now split
  into `fresh_checks_total`/`fresh_checks_passed_total` (collector intake and
  startup seeds) and `reprobe_checks_total`/`reprobe_checks_passed_total`
  (persisted-candidate re-probes); the two total counters sum to
  `checks_total`. The re-probe mark is a transient `Candidate` field set by
  `emitPoolBatch`, never persisted in the pool line (`TestCandidateReprobeNotPersisted`),
  and the `queue:` log line prints `fresh/s` and `reprobe/s` alongside
  `checks/s`. `TestCheckOriginCounters` covers failure and success on both
  paths.
- **Service wiring integration tests.** `Run` now delegates the daemon body to
  `runService(ctx, procCancel, cfg)`, letting tests drive the full wiring on a
  cancellable context with temp files and loopback ports.
  `internal/app/wiring_test.go` covers `checkConfig` failure modes (missing
  files, malformed checkers, unusable log dir, missing GeoIP, TLS expiry and
  warnings), the full service start (pipeline, supervised worker, HTTP/HTTPS/
  SOCKS fronts, admin token gate, WebSocket state, graceful shutdown), the
  export listener, save loop, beat tracker and CLI `-version`/`-check`.
  `internal/app` statement coverage rose from 62.6% to 80.7%.
- **Extractor patterns for two row shapes the shipped config missed.**
  `<td class='fpl-ip'>ip<span class='fpl-port'>:port</span></td>` (the
  free-proxy-list.net / sslproxies.org / socks-proxy.net / us-proxy.org
  table: the port sits inside a span in the address cell) and Markdown
  `|ip|port|` table rows (gitee.com README dumps, literal pipes). The bare
  `ip:port` pass cannot cross a tag or a pipe, so these needed shipped
  patterns; `config/regexp.txt` grows 62→64.
  `TestExtractFPLEmbeddedPortSpan` / `TestExtractMarkdownPipeTable` pin both.

- **VLESS REALITY + VLESS-Vision.** REALITY uses `github.com/metacubex/utls`
  TLS 1.3: X25519 key share, HKDF-SHA256 `REALITY`, AES-GCM session ID and
  Ed25519 `HMAC-SHA512` certificate verification. The data plane (request
  header, response, `xtls-rprx-vision` padding, `commandPaddingDirect` and
  direct splice) now uses `github.com/sagernet/sing-vmess/vless`; build Vision
  with `-tags with_utls`. The header order is Xray's (addons before command,
  port before address). Invalid UUID/flow/pbk/sid/fp/type/security
  combinations are rejected during extraction. Raw `spider` bytes are no
  longer appended.
- **TUIC v5 support.** `tuic://uuid:password@host:port` share links are parsed,
  validated, served and persisted end to end (`proxy/tuic.go`,
  `proxy/tuic_dial.go`) using `github.com/sagernet/sing-quic/tuic`.
  UDP/QUIC + TLS keying-material authentication, `version=5`, `sni`, `alpn`,
  `insecure`, `congestion_control=cubic|new_reno|bbr`, `udp_relay_mode`,
  `zero_rtt`, and `heartbeat` are supported for ordinary TCP targets; UDP relay
  is not exposed. Canonical `tuic://` persistence round-trips all metadata,
  credentials join identity, and checker TCP pre-dial is skipped. Export
  accepts `schema=tuic`. Unit, fuzz, cancellation, concurrent stress, and
  local real TUIC v5 server end-to-end tests cover it. Real `Argh94`
  `Tuic.txt` validation: 8/9 parse; one malformed source link is rejected.
- **Hysteria2 support.** `hy2://` and `hysteria2://` share links are parsed,
  validated, served and persisted end to end (`proxy/hysteria2.go`) using
  `github.com/apernet/hysteria/core/v2`. Supports UDP/QUIC + HTTP/3 auth,
  `auth`, `sni`/`peer`, `insecure`, no-auth servers, and per-stream TCP
  targets. Salamander obfuscation, port hopping, `pinSHA256`, and UDP relay
  are rejected. The checker skips TCP pre-dial for UDP-only Hysteria2 servers;
  export accepts `schema=hy2`. Unit, checker, concurrent stress, and local
  end-to-end tests (raw TCP, HTTP transport, checker) cover it.
- **Shadowsocks support.** `ss://` share links are parsed, validated, served
  and persisted end to end. Both the 2017 AEAD methods (`aes-128-gcm`,
  `aes-256-gcm`, `chacha20-ietf-poly1305`) and SIP022
  (`2022-blake3-aes-128-gcm`, `2022-blake3-aes-256-gcm`,
  `2022-blake3-chacha20-poly1305`) run over the existing TCP dial path
  (`proxy/shadowsocks.go`). SIP002 and legacy whole-URL base64 forms are
  accepted; `rc4-md5`, stream ciphers, non-empty `plugin=` queries and unknown
  methods are rejected at extraction instead of burning checks. Method and
  password join the proxy identity, so different keys on one host:port are
  distinct entries. The export filter accepts `schema=ss`; tests pin both
  stream formats against a local server.
- **The review backlog is closed.** Credentialed-candidate funnel counters
  (`credentialed_emitted_total`, `credential_checks_total`,
  `credential_checks_passed_total`, `credentialed_pooled_total`) follow a
  credential from extraction through check and pool without ever rendering a
  secret; a shadow `fail_closed_would_reject_total` counts lenient picks that
  would have failed with `serve_require_proven = true` (no serving behaviour
  changed, `/ready` is still proven-only); `via_proxy_schema_skipped_total`
  counts unusable schemas filtered out **before** a collector retry is spent.
- **Watchdog webhooks (`[alerts]`).** `webhook_url`, `webhook_cooldown` (15m)
  and `webhook_timeout` (5s) turn the four stats-loop watchdogs into JSON POSTs
  with a per-kind cooldown. The URL is redacted in `/api/config` and never
  logged; `webhook_sends_total` / `webhook_failures_total` expose delivery.
- **Admin mutations are rate-limited.** `server.admin_rate_per_minute` (60)
  applies to POST/PUT/PATCH/DELETE after the token check, uses `RemoteAddr`
  only (spoofable `X-Forwarded-For` ignored), caps bodies at 64 KiB, and counts
  rejections in `admin_rate_limited_total` with a 429 + `Retry-After`.
- **Export schema filter.** `GET /?schema=socks5` (also http/https/socks4/vless/
  trojan/ss) filters the snapshot before `count`; unknown values get 400. The
  served list remains a stale-by-design random sample and credentials still
  ride `Proxy.URL()`.
- **Certificate visibility.** `/health` now reports the admin TLS certificate
  (`not_after`, `days_left`, `expiring_soon`, `expired`) from the existing
  `proxy.CertNotAfter` helper; HTTPS-front expiry was already logged at startup.
  No hot reload — replace the key pair and restart.
- **Parser fuzz targets.** `proxy/fuzz_test.go` seeds `ParseProxyLine`,
  `splitCredentialColumns` and the trojan/vless share-link parsers with hostile
  inputs; invariants reject cleanly or return a usable endpoint and stable key.
- **CI coverage.** Ubuntu re-runs the CONNECT/SOCKS5/pool/transport tests with
  `-count=2 -race`; Windows now also runs `go test ./... -count=1`.
- **Audit log hygiene.** `problems.md` now carries only §0 (verification),
  §3 (invariants), §8 (verified-not-bugs) and a live §32 status ledger; the
  full 0–31 history (including both sections numbered 23) is in
  `problems-archive.md`. Closed findings stay closed unless new evidence
  appears. `proxy/store.go` split into readers and
  `proxy/store_write.go` atomic writers.

- **Where a validation died is now a counter.** Every failed `Checker.Check`
  charges exactly one `check_fail_<stage>_total` (predial / ip / leak / e2e /
  content / connect / budget) and every fresh check one
  `check_duration_<band>_total` bucket (<1/≤5/≤15/≤60/≤230/>230 s); the TCP
  pre-dial is timed separately (`check_tcp_dials_total`,
  `check_tcp_ns_total`, `check_tcp_timeouts_total`). Errors carry their stage
  through an `errors.Is`-transparent wrapper, so logs are unchanged. Rechecks
  keep their own throughput counter (`reval_checked_total`) and are excluded
  from the duration histogram.
- **A check has a deadline (`checker.check_budget`, default 60 s).** The
  candidate's clock starts at the first pre-dial and every stage shares it;
  `0` disables it. A candidate now pays for **one** TCP pre-dial per host:port
  instead of one per protocol in `probe_order`, and `attemptBudget` clamps
  each attempt to `min(total_timeout, remaining)`. `Revalidate` runs under the
  same budget. The shipped `total_timeout` dropped 230 s → 60 s to match the
  measured cost. Deaths at the deadline show up as `check_fail_budget_total`.
- **Serve-grade gate (`checker.proven_latency_max`, default 0 = off).** A
  validation whose IP stage took longer than the knob is marked on the entry
  (`Proxy.MarkCheckSlow`) and `freshnessRank` demotes it out of the hot fresh
  tier — a check that cannot answer inside the serving budget must not look
  like proof. Real traffic proof still outranks the flag; `/ready` and the
  proven tier are untouched because the flag only reorders freshness.
- **The collector's progress is observable mid-cycle.**
  `collector_site_dones_total` counts per-site completions inside `cycle`,
  `collector_emit_blocked_total` / `collector_emit_wait_ns_total` count
  backpressure in `emit`, and the collector beat is stamped from that
  progress instead of from a finished cycle — a cycle that never ends used to
  look identical to a collector that was merely slow.
- **Exit honesty is measured, not assumed.** ~90% of free exits terminate TLS
  themselves and answer with a leaf carrying the right CN over a chain no
  verifier accepts (`issuer O="None, LLC"`), so every certificate-verifying
  client fails on them while we keep serving them — the checker's own probes
  run with `InsecureSkipVerify` by design. After a pass, the checker now opens
  one TLS handshake through the exit to `checker.tls_probe_host` (default
  `api.ipify.org:443`, `"off"` disables) and verifies the presented chain
  against the system roots. The verdict is evidence, never a check result:
  `check_tls_honest_total` / `check_tls_forged_total` /
  `check_tls_inconclusive_total` count it, `Proxy.TLSHonestyRank` carries it
  (+1 honest / 0 unknown / −1 forged), and `betterPick` prefers it when
  freshness ties — an unknown entry outranks a forged one, an honest one
  outranks both. Nothing is dropped: a forging exit still serves plain HTTP
  and keeps its place in the rotation. Only `x509.UnknownAuthorityError` and
  `x509.HostnameError` count as "forged" — clock skew or a missing system root
  store must not sentence the pool.
- **The serving path has a clock.** The funnel counters say *where* a request
  failed; `serve_dial_*` and `serve_ttfb_*` (`DurationBands`: ≤100 ms, ≤500 ms,
  ≤1 s, ≤3 s, ≤10 s, >10 s) say where the time goes when nothing fails — time
  until the upstream connection is established (the whole TTFB on the
  CONNECT/SOCKS5 fronts, most of it on plain HTTP) and, for plain HTTP, request
  start to response headers including retries and block-page failover.
  `serve_attempts_1_total` … `serve_attempts_4plus_total` bucket each
  successful dial call by how many of `serve_retries` it burned, and
  `serve_queue_waits_total` / `serve_queue_wait_ns_total` count requests that
  found the queue empty (once per request, not per 500 ms poll) and the time
  they spent blocked — the one delay that is not the exit's fault.
- **The queue has a trend watchdog.** `statsLoop` keeps an hour of
  once-a-minute samples (a fixed 61-entry ring, no growth with uptime) and logs
  one line an hour when `queue_live` lost ≥25% against its size an hour ago
  from a base of ≥200, together with the `checks_passed` / `reval_dropped`
  deltas that explain the loss; `queue_shrink_warnings_total` counts the
  shouts. The empty-queue alarm only fires at zero — which is why a 4000 → 1325
  slide over four and a half hours went unnoticed.

- **The audit trail is capped and its seed is bounded** — `good_proxies.last`
  grew with every validated proxy (20 MB / 500k lines on the author's box) and
  startup loaded all of it into memory just to keep the tail. It now rotates
  itself at `storage.good_file_max_lines` (default 50000), atomically to its
  newest half, and the startup seed reads only the newest
  `revalidate_seed_max` lines through a ring buffer. Rotation count is exposed
  as `good_rotations_total`; the bounded read makes even a pre-cap file
  harmless to RSS.
- **Silent zero-yield sources are visible** — a source that keeps fetching
  successfully but emits no candidates never cools down and never scores, so
  nothing used to mention it. The one-minute stats loop now counts sources with
  at least `collector.site_zero_yield_cycles` fetches, zero lifetime output and
  no cooldown (`collector_zero_yield_sources`, a gauge) and logs up to five
  URLs at most every ten minutes. Fetch order and cooldown are deliberately
  untouched.
- **No seed dump can starve fresh collection** — startup queue seeds are still
  paced by `revalidate_seed_rate`, but a seed that cannot enter the checker
  channel within one pacing interval is now skipped instead of blocking. The
  periodic pass re-checks it later; the collector's blocking `emit` keeps the
  channel for new candidates, which are the only way the pool grows. Skips are
  visible as `reval_seed_skipped_total`.
- **Serving-only proof survives a restart** — `data/proven.idx` used to be
  written only from validation stamps, so audit-seeded entries that went green
  on real client traffic (no check stamp in this process) came back cold after
  every restart. The sidecar now stores the newest of `lastCheck` and `lastOK`,
  which is exactly what `freshnessRank` counts as proof.
- **Two-strike revalidation (`storage.demote_after_fails`)** — a failed
  revalidation used to remove the entry outright, so one throttled test server
  or one bad minute on our uplink silently deleted healthy proxies. An entry is
  now demoted only after N consecutive failures (default 2, `1` restores the old
  behaviour); a cancelled pass is never a verdict at all. The retained failure is
  visible as `reval_doubt_total` — doubt with a flat `reval_dropped_total` means
  the checks are flaky, not the pool.
- **Warm-tier restart covers aging entries and warns about capacity** — records
  up to two `pick_fresh_window`s old are applied: inside the window they come
  back proven, between one and two windows they come back stamped but unproven,
  which puts them first in the stale-first revalidation pass instead of behind
  the unstamped bulk. Startup also reports a warm tier larger than one window of
  revalidation capacity (`revalidate_max_per_pass` × passes), which would decay
  no matter how healthy it was at restart.
- **Warm restart of the proven tier (`storage.proven_file`)** — `proxy.lst`
  stores URLs only, so every restart used to come up with zero proven entries:
  `/ready` reported an empty pool and requests went out through the unverified
  bulk until revalidation churned its way back. A sidecar (`data/proven.idx`,
  written with the same snapshot as the queue) now carries last-validation and
  last-serve stamps, latency EMA, source and geo per entry, keyed by `Key()`.
  Entries older than `pick_fresh_window` are skipped, so a stale file cannot
  make the pool look healthy; an unreadable file is a slow start, never fatal.
- **Serve funnel and dial failure classes** — the serving path now counts each
  stage separately (`dial_ok_total`, `tunnels_established_total`,
  `first_byte_ok_total`, `served_ok_total`), so a shrinking pool can be read as
  "unreachable" versus "answers and serves nothing" without grepping logs.
  Every failed dial also lands in exactly one class (`dial_fail_timeout_total`,
  `dial_fail_refused_total`, `dial_fail_tls_total`, `dial_fail_reset_total`,
  `dial_fail_other_total`), and `evictions_total` splits into
  `evictions_dial_total` / `evictions_serve_total`.
- **Sticky exit IP across a machine (`serve_pin_by`)** — pinning used to key
  the client TCP connection, so a browser's parallel connections could leave
  through different upstreams and there was no way to hold one exit IP for a
  whole machine: inside a CONNECT tunnel the session header cannot be sent.
  `serve_pin_by = "client"` keys the pin by the client host instead (source
  port dropped); `"conn"` stays the default. An unknown value is reported in
  the log and falls back to `"conn"` rather than silently changing behaviour.
- **Session header alias and honest precedence** — `X-Proxy-Session` is
  accepted next to `X-Sticky-Session`, both are now stripped together with
  every other `X-Proxy-*` header (one that reached the target would name the
  tool), and a named session now outranks the connection key. That last part
  is a fix, not a feature: every front sets a connection key on every request,
  so the header was read, stripped — and then never used. CONNECT requests
  carry headers too, so a script that sends the session header on CONNECT gets
  session stickiness for HTTPS as well.
- **Pin metrics** — `pin_hits_total`, `pin_remaps_total`, `pin_evictions_total`,
  `pin_expired_total` in `/api/metrics` and the Prometheus text output. Until
  now the pin table was a black box: a client reporting a changing exit IP was
  indistinguishable from a healthy pool.

- **List distribution service (`[export]`)** — one more channel for handing
  out proxies, next to the serving fronts and the admin page: a read-only
  HTTP listener (`127.0.0.1:8899` in the shipped config) that answers
  `GET /?count=N&format=txt|json` with the requested number of live proxies,
  protocol and port included (txt: `scheme://host:port` lines, same rendering
  as the admin downloads; json: `{"url","schema","host","port"}`). The served
  list is a random sample of the proven tier (served or validated inside the
  15-minute liveness window), rebuilt every `export.refresh_minutes` —
  consecutive rebuilds hand out different proxies, requests inside a window
  share one list; `export.list_size` is both the sample size and the
  per-request count cap. No token, no editing; loopback by default, loud
  startup warning on a non-loopback bind. Telemetry:
  `export_requests_total`, `export_proxies_served_total`,
  `export_list_rebuilds_total` (the new `/health` beat) — deliberately NOT in
  `requests_total`, which stays the three serving fronts.

- **Credentialed proxies are extracted, not only parsed.** The collector now
  reads `scheme://user:pass@ip:port` and bare `user:pass@ip:port` tokens and
  blanks them out of the text the anonymous passes see: the bare socket inside
  a credentialed token is the same entry, so validating the anonymous view
  spent a check to come back 407/dead. Socks4 userinfo is dropped (the protocol
  has no auth). `host:port:user:pass` column exports yield both candidates —
  the anonymous one survives stale credentials, the credentialed one has its
  own identity key.
- **`ParseProxyLine` accepts `host:port:user:pass`** (queue/API/pool input):
  no scheme, no `@`, dotted host, numeric port; `SplitN(4)` keeps any further
  colons inside the password. The extractor's column suffix is deliberately
  stricter (both fields bounded, at least one ASCII letter, no URL-significant
  bytes), so a clock (`:10:00:30`) or a second port (`:3128`) is not read as
  auth.
- **CI on GitHub Actions** (`.github/workflows/ci.yml` — there was none):
  Linux runs `go test ./... -race -count=1` (the detector needs gcc, which
  the Windows dev box lacks); Windows mirrors the local gate verbatim
  (`go build ./...`, `go vet ./...`, `gofmt -l main proxy util` must stay
  silent).
- **Tests for the previously untested loops.** `RevalidateMany`/`RevalidateNow`
  (counts, pass cap, stalest-first order, recently-served skip, cancellation,
  empty-input noop), `PoolReprobeLoop` (cancel, empty pool, channel-room cap
  with full-channel skip, non-blocking partial emit), `Collector.Run` (a
  panicking cycle is recovered and the loop keeps cycling), and the
  WebSocket admin-token gate (401 before the hijack; pass-through when no
  token is configured). Coverage: proxy 69.8% → 73.1%, main 49.3% → 50.0%;
  221 test/bench/fuzz functions.
- **Forward-front access control.** `server.proxy_auth` enables HTTP Basic
  (`Proxy-Authorization`) on the HTTP/HTTPS/CONNECT fronts and RFC 1929
  username/password on SOCKS5; `server.require_proxy_auth` refuses a
  non-loopback open listener (otherwise the daemon logs a loud exposure
  warning). `server.deny_destinations` refuses tunnel targets by literal
  IP/CIDR and `localhost`, defaulting to the private/bogon ranges; rejects are
  counted as `front_auth_failures_total` and `destination_denied_total`.
- **Subscription import and static upstreams.** `ParseSubscription`
  (`proxy/subscription.go`) reads Xray/V2Ray JSON (single config or an array of
  per-device configs like `vpn1.json`), sing-box JSON and Clash JSON/YAML
  `proxies:` lists, converting VLESS (TLS/REALITY), Trojan, Shadowsocks,
  Hysteria2 and TUIC outbounds into the normal validated candidates (unknown
  protocols/transports skipped). `collector.static_links_file` re-reads a
  local link/subscription file each cycle as source `static://<path>`.
- **Deployment artifacts.** `deploy/protator.service` (hardened systemd unit,
  writes limited to `data/` and `config/`) and `deploy/deploy.sh` (build with
  `-tags with_utls`, atomic binary replace, `-check`, unit restart, optional
  `/ready` wait).
- **Log sampling and reval-doubt alert.** Revalidate `suspect`/`dropped` lines
  are capped at 5/min each with a suppressed-count summary, so a dying pool
  no longer rotates `system.log` at 160 MB. The stats loop adds a
  `reval_doubt` watchdog: two minutes of rising doubt with zero drops alerts
  that the proven tier may be starving (problems.md §29).
- **Opt-in live protocol tests.** `proxy/live_links_test.go` (skipped unless
  `PROTATOR_LIVE_LINKS` names a link list) runs VLESS+TLS/Vision, VLESS+REALITY,
  Trojan, Shadowsocks, Hysteria2 and TUIC through extraction, URL round trip,
  the serving transport over HTTPS and the full checker against a real sing-box
  harness on `go-srv` (`/opt/proj/.live`, ports 19443–19448; see
  `docs/DEVELOPER.md` §5).
- **CI gofumpt gate over everything.** The Windows job now installs
  `gofumpt@v0.12.0` and checks `main internal proxy util`, matching the local
  gate (it used `gofmt` and skipped `internal/`).
- **Opt-in live VLESS e2e test.** `proxy/vless_live_test.go` (skipped unless
  `PROTATOR_LIVE_VLESS_SUB` points at an Xray client subscription JSON) drives
  every profile through extraction, `ParseProxyLine`/URL round trip, the
  serving transport over HTTPS and the full checker pipeline against a real
  VLESS server; no credential is ever printed.
- **QUIC client-cache telemetry.** The Hysteria2/TUIC client cache now reports
  `protocol_client_hits_total`, `protocol_client_misses_total`,
  `protocol_clients_active`, `protocol_client_evictions_total` and
  `protocol_client_invalidations_total` through `proxy.Stats`, so a
  re-handshake storm is visible instead of looking like a slow upstream.

### Security

- **Forward fronts default to loopback.** `fillDefaults` now defaults
  `server.listen`, `server.listen_https` and `socks5.listen` to `127.0.0.1`
  and the shipped `config/config.toml` sets `server.require_proxy_auth = true`:
  an unauthenticated non-loopback bind is a startup error. Serving other hosts
  takes an explicit `0.0.0.0` bind plus `server.proxy_auth`. README, OPS,
  ARCHITECTURE and DEVELOPER updated; `TestDefaultFrontListenersLoopback`.
- **`/api/config` no longer publishes `server.proxy_auth` credentials.** The
  reflection-driven redactor only matched `token`/`password`/`secret`/
  `key_file`/`webhook_url`, so the forward-front `user:pass` list was rendered
  in plaintext on the token-gated admin endpoint once auth was configured.
  `auth` is now a redacted field-name family (boolean knobs such as
  `require_proxy_auth` stay visible) and empty credential fields render as `""`
  instead of `<set>`. `TestAdminConfigRedactsAndTokenGates` /
  `TestRedactedConfigEmptySecrets` pin it.
- **Proxy credentials no longer reach the logs.** `Proxy.LogURL()` renders
  `scheme://***@host:port` and every log call site uses it (revalidate
  suspect/drop lines, collector/checker/serve debug lines). `URL()` is
  unchanged: the queue file, the export list and admin downloads still carry
  the credentials. `TestLogURLMasksCredentials` covers plain auth, VLESS UUID,
  trojan, Shadowsocks, Hysteria2 and TUIC.
- **`data/instance_err.log` is rotated on start.** The daemon mirrors every
  file-log line to stderr, so that file is a second full copy of the logs with
  no cap of its own (54 MB in 12 days). `main/rotate-log.ps1` moves it to `.1`
  past `-MaxErrLogMB` (default 32) and keeps `-KeepErrLogs` (default 2)
  generations; `start.ps1` calls it before launching.

### Fixed

- **Collector rotation window respects `max_sites_per_cycle`.** `rotateWindow`
  appended the whole tail of the ordered list whenever a cycle started past
  the head, so cycles fetched 60–632 sources instead of the configured 60; one
  such cycle emitted 87.8k candidates (14.6% of a day) and flooded the checker
  in a single burst. The tail is now capped at `n` before wrapping, so every
  cycle takes exactly one window and the rotation still covers the list.
  `TestRotateWindowCapsAndWraps` pins window size, in-window uniqueness and
  full coverage across consecutive cycles; `TestCycleFetchesConfiguredWindow`
  drives the real `cycle` HTTP path against an `httptest` server (7 sites,
  window 3) and fails on the old tail bug (4 sites fetched in cycle 2).
- **31 additional sources in `config/sites.txt`.** Every URL was checked for
  duplicates, UTF-8/BOM/CRLF and extractor yield before inclusion; the curated
  list is now 653 unique sources, and a batch extractor run over the 31 new
  entries produced candidates on 31/31 (30–9985 each). Dead, blocked, empty or
  already-present candidates were skipped; a full-network diagnostic of the
  new list was not re-run, so the 622-source per-source health table reflects
  the earlier inventory.
- **`config/sites.txt` cleaned and checked against the shipped patterns.**
  The source list now has 622 unique URLs: 28 accidental `#[…]`
  suffixes stripped, the header restored, 55 exact duplicates removed, two
  comma-suffixed URLs fixed (`ermaozi` v2ray list and `grisha-seleznev`
  sub_base64: 277 and 97 candidates) and two dead tool-syntax catalog
  entries dropped. The diagnostic run over all 622 sources against the 64
  shipped patterns gave 553 healthy, 515 with candidates (38 zero, mostly
  deliberate VMess/SSR/ws/xhttp/port-hopping rejections, index/empty/
  challenge/JS pages), 59 non-2xx and 10 errors.
- **A plain string list behind `"proxies"` is no longer swallowed as a
  subscription.** `{"proxies":["1.2.3.4:8080", …]}` (several JSON lists use
  this name for plain `ip:port` strings) was treated as a recognised Clash
  profile with zero usable entries, so `ParseSubscription` returned
  `([], true)` and the regex extractor never ran. `parseProxiesJSON` now
  rejects a list with no object entries so the body falls through;
  `TestParseSubscriptionJSONStringProxies` covers object and array forms.
- **Share links with the optional empty path (`host:port/?…`) are parsed.**
  A trailing `/` before the query made `net.SplitHostPort` fail for valid
  `trojan://` and `vless://` links, dropping whole subscriptions (AzadNet,
  Mosifree, ripaojiedian). One trailing `/` on the authority is now trimmed;
  ws/grpc/xhttp and reality-without-key rejections are unchanged.
  `TestExtractShareLinkWithEmptyPath` pins the parse; ws/grpc/xhttp
  rejection tests still hold.
- **A broken stderr mirror no longer loses file-log lines.** The sink wrote
  stderr first and returned on its error, so a closed pipe or a full disk
  behind `instance_err.log` silently dropped the same line from the rotated
  category file. The file is now written first and the stderr mirror is best
  effort; `TestFileLogSinkSurvivesStderrFailure` pins it.

- **VLESS wire compatibility.** Corrected the request field order (addons
  before the command, port before the address) and copied the REALITY token
  into `hello.Raw[39:71]`, which uTLS actually sends. The previous code wrote
  a header no Xray server could parse and left the REALITY token off the wire.
- **Vision framing and splice.** Replaced the hand-written Vision state
  machine with `sing-vmess`; the old code kept framing after
  `commandPaddingEnd` and could not handle `commandPaddingDirect`.
- **Hysteria2/TUIC connection reuse.** Cached QUIC clients are shared across
  streams and released on shutdown, half-close is forwarded when supported,
  Hysteria2 DNS honours the dial context, and the UDP factory tracks every
  socket. Tests use IPv6 loopback under WSL to avoid the kernel's malformed
  IPv4 IP_TOS cmsg.
- **Vendored Hysteria2 core.** `third_party/hysteria` pins v2.14.0 with the
  advisory length limits; the root `go.mod` replaces the upstream module so
  `govulncheck` audits the built source and no longer flags `GO-2026-5288`.
- **Credentialed plain proxies survived the queue save.** `Proxy.AppendURL`
  (what `SaveBucketAtomic` writes) omitted the userinfo for `http`, `https`
  and `socks5` proxies, so a restart resurrected them without the password
  and collapsed two credentials on one host:port into one anonymous line.
  `URL()` now builds through `AppendURL` (one renderer cannot drift), and
  `TestSaveBucketAtomicPreservesCredentials` pins the save/reload round trip.
- **`#remarks` fragments no longer poison link parsing.** `ParseProxyLine`
  kept the `#name` fragment on VLESS/Trojan query parameters (so
  `type=tcp#home-phone-1` was rejected as an unknown transport) and on plain
  lines (rejected as a bad port). The fragment is stripped after the userinfo
  split, so a raw `#` inside a Trojan password still survives.
- **Toolchain and x/net advisory bump.** `toolchain go1.27.5`,
  `golang.org/x/net v0.64.0` and `golang.org/x/crypto v0.60.0`; clears the
  `GO-2026-7037`..`GO-2026-7052` stdlib/x-net advisories on `govulncheck`.
- **QUIC streams no longer lose the last TLS record.** TUIC/Hysteria2 streams
  can return the final bytes and `io.EOF` in one `Read`; `crypto/tls` treated
  that as a plain error and dropped the payload, so HTTPS through TUIC
  failed/hung while plain HTTP worked. Both dialers now wrap the stream in
  `eofDataConn` (delays EOF to the next `Read`, forwards `CloseWrite`). Found
  by the live TUIC test; `TestEOFDataConnDelaysCoalescedEOF` pins it.

- **The binary warns when it starts in a subdirectory of a git checkout.**
  `warnNestedLayout` catches the old `main/` duplicate layout before the
  relative `config/`/`data/` paths resolve there. The stale duplicate itself
  (`main/{main.exe,config,data,instance_*.log}`) was archived under
  `.opencode/backup/main-stale-2026-11-30/`.
- **CI's `build-windows` job was red from its first run and looked like a code
  failure.** It failed on the gofmt gate alone — `go build` and `go vet` passed
  — because a Windows checkout inherits `core.autocrlf=true`, every file
  arrives CRLF, and `gofmt` always prints LF, so it reported all 106 Go files as
  unformatted. `.gitattributes` now pins `* text=auto eol=lf` (verified by
  reproducing the runner's checkout: 106 listed → 0), and the gofmt step prints
  the offending files instead of swallowing them inside `test -z`.
- **`servertest/stress.ps1` no longer measures the exit pool's certificates.**
  The `http` branch was the only one built without `-k`, so `-Front http`
  verified the *target's* chain — and with ~90% of free exits forging TLS
  leaves (same CN, issuer `O="None, LLC"`) it reported `success 0/60` while the
  app counted the same window as `served_ok +60`, `serve_failures +0`. All
  three fronts now pass `-k`, with the reason in a comment; the tunnel itself
  was always byte-clean (`-k` is 10/10, §30.7 in `problems-archive.md`).
- **The collector could freeze for hours inside the extractor (P0).**
  `findAtQuadTokens` probes the regex once per IPv4 token inside a window its
  tail plan computes; a class-run tail (`[^>]*`, `\s*`) is charged nothing at
  plan build time because its length is data, so on a page that is sparse in
  quads but short on `>` every token got the **whole rest of the body** as its
  window. That is T·N engine scans instead of the single N scan the legacy
  pass costs — one 8 MB page ran a single `Extract` for ~10 h, pegged a core
  at 95% `regexp.(*machine).match`, and blocked `cycle` in `wg.Wait` with no
  log line and no counter (`collector_stale=true`, 1 cycle in 13.6 h, checker
  starved at 0 fresh checks/s). Each pattern now gets a budget of one body's
  worth of window and falls back to the legacy `FindAll` when it runs out,
  which caps the path at 2× the pass it replaces.
  `TestFindAtQuadTokensBoundsTotalWindow` reproduces the hang (it times out
  at 60 s with the budget removed) and asserts the fallback loses no match.
- **Scheme userinfo without `:` no longer manufactures a credential.**
  `https://user@1.2.3.4:8080` now stays the anonymous socket with its scheme
  instead of becoming a Basic credential with an empty password — symmetric
  with the bare form, which already ignored `name@ip:port`.
- **The bare credential form's ambiguity is documented** (`docs/REGEX.md`):
  the userinfo class can absorb a preceding hyphenated word
  (`contact-user:pass@…`); a left boundary would truncate legitimate
  usernames, so bare credentials stay best-effort and validation rejects
  wrong ones.
- **The checker's probe branch carried no credential.** Both Check branches
  now share one constructor, `proxyForCandidate`: bare
  `user:pass@ip:port` and `host:port:user:pass` candidates (the shapes
  extraction emits) were built as anonymous proxies, so an auth-requiring
  proxy failed validation outright and a lax one entered the queue with
  the wrong identity. The credential is now part of the frozen identity
  (URL/Key) for http/https/socks5 and dropped for socks4, matching the
  extractor's socks4 rule.

### Changed

- **Admin token gate deduplicated.** `tokenFromRequest` and `tokenMatches`
  (via `crypto/subtle`) replace two copies of the extraction and a
  hand-rolled compare; `TestTokenFromRequest`, `TestTokenMatches`.
- **TCP pre-dial timeout cut from 34s to 8s.** The 2026-12-20 soak showed the
  pre-dial stage spending 1.23M dial-seconds over 73 min (65,024 dials, avg
  19 s; 34,833 timeouts, 53.6%) and 41,296 of 55,099 failed checks (75%)
  dying there — the original 34s ceiling was measured on a smaller, healthier
  source list. A live SYN completes in well under a second, so 8s keeps
  reachable exits and frees roughly 200 of 600 worker slots.
- **Pool re-probe batch tuned to measured yield.** Default and shipped
  `collector.pool_retry_batch` drop from 20000/1000 to 250: the 2026-12-20
  soak showed 12,173 re-probe checks (25% of the check budget) returning 44
  passes (0.36%) against 4.6% for fresh checks. `TestPoolRetryBatchDefault`.
- **Release discipline documented and enforced.** The release checklist in
  `docs/DEVELOPER.md` now states entry criteria (green CI on the tagged
  commit, 24h rc soak for collector/checker/serve/storage changes, no open
  P0/P1, check + stress smoke, exact CHANGELOG shape), the rc and hotfix
  rules, and the cutting steps; CI rejects duplicate `### Type` subsections in
  a release section; `deploy/deploy.sh` refuses a dirty tree unless
  `ALLOW_DIRTY=1`, prints the installed `-version` and fails when it does not
  report HEAD.
- **The bucket's waiting paths stopped allocating a fresh timer per poll.**
  The `time.After` safety polls in `Random`/`PickHealthy` now share one
  caller-owned `time.Timer` (`waitQueue`, 500 ms `emptyQueuePoll` tick) —
  no per-iteration churn on the serving path.
- **Code documented.** One `doc.go` per package (`proxy`, `main`); doc
  comments on the tricky internals (`Duration`'s TOML round-trip, the atomic
  file writer, `noiseWriter`, the mixed admin listener, `ProxyMeta`
  accessors, health counters); `util` marked Deprecated.

- **The extractor skips every pass a body cannot match.** Each pattern's
  parse is analyzed at startup (`needsIPv4`), so a quad-less body runs none
  of the 59 site patterns that require an IPv4 quad (all but the IPv6 table
  one). The cred/scheme passes gained the same cheap filters (`'@'` followed
  by a digit; ASCII-case "http"/"socks"). Scheme regexes use the same explicit
  ASCII-case grammar instead of Go's broader Unicode `(?i)`, keeping the
  filters and downstream URI dispatch consistent. All filters are one linear
  scan and provably never drop a possible match.
- **`config/regexp.txt` deduplicated and its CSV separator rewritten.** The
  universal bare pass already covers `\b(ip:port)\b` (removed), the
  ditatompel line was byte-identical to proxy-list.org's (removed), and the
  CSV separator became the single-byte class `(?:\A|[,;\r\n])` — additive
  only (a lone `\r` separator is newly tolerated).

### Performance

- **Admin live-table deltas no longer query the DOM per row.** `admin.js`
  keeps a `url → <tr>` Map and renders a full page through one
  `DocumentFragment`, so a 1000-row delta/state costs a Map lookup and one
  reflow instead of `O(N×M)` selector scans and 1000 appends.
- **CONNECT replies are parsed in one pass.** `readCONNECTResponse` resumes
  the header search three bytes back instead of rescanning the accumulated
  buffer after every read; a fragmented reply is now linear in its length.
- **Extraction on the 130 KB fixture: 241 ms → ~130 ms (1.0 MB/s); a
  quad-less junk page 165 ms → 2.65 ms.** After the gates, patterns that open
  with the IPv4 quad (`reBareV4` and the IP-leading site patterns) are probed
  at the quad offsets inside a parse-derived window instead of full-body
  scans — ~9 ms each → ~0.5–0.9 ms. The equivalence with `FindAll`
  (identical matches, spans, order) is pinned body-by-body by
  `TestSiteAnchoredPathMatchesFindAll`; the machinery and its deliberately
  refused generalizations (mid-pattern quads) live in `extract_anchor.go`
  and problems-archive.md §21. Case-folded literals reserve four UTF-8 bytes per rune,
  a probe plan is capped by its **total** window (not per step), and
  `FuzzAnchoredMatchesFindAll` adds arbitrary-body equivalence coverage.
- **Repeat fetches skip extraction without pinning page bodies.** The
  collector hashes the fetched body and compares the SHA-256 with the
  source's stored `BodyHash` before calling `Extract`; an unchanged body
  pays only the hash and skips candidate allocation entirely. The old
  `ExtractCached` memo was removed: its cached `Candidate` strings were
  substrings into the full page body, so up to 64 entries pinned up to
  ~512 MB of page memory (pprof: ~300 MB live heap on soak, RSS >1 GB).
  `Extract` also returns candidates with owned strings (`ownCandidateStrings`)
  so a validated `Proxy` in the queue cannot pin its source page through
  `Host`/credential substrings.
- **Extractor first fetch: 105 → 81 ms on the 130 KB fixture.** The SOCKS/HTTP
  scheme patterns are split into literal-prefix branches (`#33`, `#44`: the
  engine jumps to `sock`/`http` instead of scanning every byte), and a
  structural required-literal gate skips patterns whose proven literal (e.g.
  `port=`) is absent (`#51`). Pattern count 59 → 62; the gate is derived from
  the parse tree and contract-tested by `TestExtractGatesNeverDropMatches`.
- **Admin WebSocket tick: 1.3 ms / 1024 allocs → ~0.75 ms / 122 allocs.**
  `applyDirtyWS` reuses the tracked map key as the row URL (it is `p.Key()`,
  built from `p.URL()`) instead of re-rendering URL for every unchanged row.
- **`URLLen` is a single renderer again.** It renders through `AppendURL` into
  a stack buffer instead of duplicating the schema dispatch (~72 ns vs ~43 ns
  arithmetic, 0 allocs; fsync dominates a save), removing the last place the
  queue save's length and bytes could disagree.
- **Extractor pre-gates stopped scanning bodies they cannot match.**
  `containsFoldASCII` seeds candidates with `IndexByte`; the share-link passes
  skip a body without `://`; the spys pass skips unless ASCII-case
  `document.write` is present (its regexes now spell ASCII case classes so
  the gate matches their language); `hasIPv4Token` skips dotless bodies.
  `BenchmarkExtractPage` (min of three `-cpu=1` runs, same session):
  real page 165 → 140 ms, junk page 5.4 → 1.5 ms.
- **`Proxy.URL()` builds through `AppendURL`.** One renderer instead of two,
  and a 1000-row admin WebSocket tick drops from 1.8 ms / 4878 allocs to
  1.3 ms / 1024 allocs because the URL no longer goes through `Addr()` +
  `fmt.Sprintf` per row.
- **One lowercase pass per fetch.** The captcha check and `jsHint` share the
  `lowerBody` copy, so a zero-candidate page no longer lowercases its first
  128 KB twice.

### Documentation

- **`CHANGELOG.md` `[Unreleased]` deduplicated.** Two `### Added` and two
  `### Fixed` blocks were merged into one section per type (content unchanged);
  the CI `changelog sections` step keeps it that way.
- **The stability pass is documented where it lives.** `docs/REGEX.md` gains
  the anchored path's runtime window budget (why a class-run tail cannot be
  charged at plan time, and what the legacy fallback guarantees);
  `docs/DEVELOPER.md` gains a "Reading the validation funnel" how-to
  (`check_fail_*` / `check_duration_*` / `check_tcp_*`, plus how to add a
  stage) and a pitfall row for launching `start.ps1` through a pipe — the
  daemon inherits the pipe's stdout, the launcher never exits, and the
  harness's timeout kills `main.exe` along with it (observed as a process
  that vanished with no `stop.ps1` line and nothing in `instance_err.log`);
  `main/OPS.md` gains §5.6 «`collector_stale: true`, а `queue_live` не
  падает» with the pprof recipe, and the same launch warning next to the
  start command. `problems-archive.md` §30 has the measurements behind all of it.
- **Docs re-synced against the code** (post-release passes; everything
  below was verified against the source, not proofread):
  - **ARCHITECTURE** — the admin security paragraph now says what the code
    does: the page shell `/` and `/static/*` are public by design (a
    browser cannot attach a token to a subresource, and they carry no live
    data), and mutating methods pass `requireSameOrigin` with or without a
    token, closing the cross-site-POST and DNS-rebinding holes the token
    cannot cover when unset. The route table gained `/static/admin.css` +
    `/static/admin.js`; the loop table no longer hardcodes
    `pool_retry_batch` (1000 shipped, 20000 in `fillDefaults`); the
    config reference states its Default column is the shipped
    `config/config.toml`, deliberately tuned, not `fillDefaults`; §9.5
    rewritten for the three credential shapes (scheme / bare / column)
    with the `:`-required rule and the narrow `SplitN(4)` column parser.
  - **README** — the credentialed-proxies bullet records the
    mention-not-auth rule (`name@host:port` stays anonymous); the file
    table states the shipped `config.toml` values are tuned and
    `fillDefaults` only fills keys the file leaves out; the index links
    the operator manual; the stale "New in v2" heading (it predates the
    version scheme — the only tag is v0.1.0) became "Highlights".
  - **DEVELOPER** — coverage baseline refreshed (221 test/bench/fuzz
    functions; `proxy` 73.1%, `main` 50.0%, re-measured); §2 tree
    refreshed (ci.yml, both `doc.go`, OPS.md, jswrite.go, testdata/); §5
    points at the loop-contract test files and names
    `bucket_wait_test.go`; three pitfall rows (dedup/probe by `host:port`
    alone — key on `Key()`; no `time.After` in waiting loops — use the
    waitQueue timer; never feed credentialed tokens to the anonymous
    passes).
  - **OPS.md** (RU) — credentialed bullets in the universal-pattern list,
    the Download-.txt note, a shame-table row about stripping
    `user:pass@` from queue lines, and the curated source counts (290
    unique sources, 306 lines with pagination).
  - Comment mojibake (`…`/`—` stored as `вЂ¦`/`вЂ”`) fixed in
    `proxy/model.go` / `proxy/model_proto.go`.

## [0.1.0] - 2026-11-09

### Fixed

- **`Batch` and `RevalidateSeeded` silently dropped proxy credentials.**
  Both minted `Candidate`s without the userinfo, so a credentialed proxy
  entered validation as anonymous and failed (trojan/vless share links carry
  inline credentials, so they were affected through the same path). Both now
  go through the shared `candidateFromProxy` converter, which is the one
  Proxy→Candidate translation.
- **Data race in the CONNECT tunnel (`serveConnectStream`)**, caught by the
  race detector under heavy CONNECT volume: the forwarder goroutine appended
  early client bytes into the replay buffer while the main body read
  `replay.Len()`. The main body now consults a pre-spawn length snapshot plus
  an atomic counter instead of touching the buffer.
- **Self-deadlock in the log sink**: a failing `logging.dir` made `file()`
  call `log.Printf` while holding its own mutex — every logger in the process
  blocked behind it, and the "disabled" flag was never read. The failure is
  now reported straight to stderr once and file logging stops cleanly.
- **Queue-save data loss on a failed load**: the P67 latch that refuses to
  overwrite an unreadable queue file was one global flag, cleared by a
  successful read of a *different* file — a failed `proxy.lst` read followed
  by a fine `good_proxies.last` read let the save loop clobber the real
  queue. The latch is keyed by path now.
- **Admin WS notifier and stats recorder ran on un-recovered goroutines**:
  one panic in the delta rendering would kill the whole process. Recovered
  per broadcast, so the notifier survives and keeps serving.
- **Collector via-proxy retries are no longer burned on unusable schemas**
  (trojan/vless/socks4 picks are skipped without spending a retry slot or
  charging a fault, with one aggregated log note; §16 backlog item).
- **VLESS spider frame written with no deadline** after the handshake cleared
  them — a stopped-reading proxy leaked a goroutine forever.
- **The admin live-page cap was check-then-act** (`wsMaxClients`): the
  decision now runs under the hub lock.
- **`loopbackAddr("::1")` returned false**, producing a false admin-exposure
  warning for a loopback-only listener.
- **`revalidate_seed_max = 0` meant "no cap"**, contradicting its documented
  "(0 = 5000)" contract and un-throttling the 65k seed dump; the default is
  now enforced at the use site.
- **The candidate pool compaction goroutine and the first-byte conn wrapper
  hardening**: `compactLoop` gained `RecoverPanic`; `firstByteConn` passes
  `CloseWrite` through like `proxyConn` (latent, keeps the wrapper-chain
  contract).
- **The dialer loop-set no longer double-counts proxies added during
  startup** (membership keyed by proxy key instead of an addr refcount, so a
  phantom count could make the dialer bypass an address forever).
- **An oversized single-entry queue save no longer writes an empty file**
  (the forced-keep clamp is honored by the render loop).
- Config comment: `/` and `/static/*` are open without a token by design.

### Documentation

- Docs re-synced against HEAD after the audit/optimization passes
  (`problems-archive.md` §12–§15). Everything below was verified against the code,
  not proofread:
  - **AGENTS.md**: working-directory gotcha told the truth (`-config` defaults
    to `config/config.toml`; the old "fails to load config from root" claim was
    backwards); `main/config/` exposed as a gitignored stale duplicate that
    makes `go run` from `main/` *accidentally* pass on this box;
    `main/logging.go`, `proxy/transport.go` and `proxy/sticky.go` added to the
    layout; the duplicated `logfiles.go` bullet removed; a documentation map
    (which doc to update when behavior changes) added; new conventions:
    construction sites must fill `Proxy.keyCache`, retries multiply across
    dial/request layers, half-close (`CloseWrite`) is opt-in per
    `net.Conn` wrapper, `requests_total` is a Snapshot-time sum of the three
    front counters (a fourth front must join the sum), `serve_require_proven`
    fail-closed mode, and bench-number discipline (1–2s benchtime, ±20% box
    noise).
  - **README**: admin page is five tabs (missing **Logs** tab, drop, Shutdown),
    trojan and fail-closed serving added to the feature list, validation step
    mentions the trojan handshake.
  - **ARCHITECTURE**: route table gained `/api/proxies/drop` and
    `/api/shutdown`; page description five tabs; config reference gained
    `serve_require_proven` / `serve_sniff_timeout` / `revalidate_seed_rate` /
    `revalidate_seed_max` (verified: consumed at `main/proxy.go`); component
    table gained `ProxyTransport` and `PinPool` rows and the trojan dial;
    §9.4 documents trojan share links; `probe_order` diagram wording reflects
    that trojan/vless always carry an explicit schema.
  - **DEVELOPER**: `main/config.toml` → `config/config.toml`; the pitfall row
    told to `cd main` was exactly backwards (and now explains the
    `main/config/` trap); the `SetVLESS` test snippet now compiles (7 args)
    and trojan got the symmetric mention; admin UI section describes real
    files in `adminweb/` (the "string constants" wording predates the
    `go:embed` change) and its numbered list lost a duplicated step; a
    **Race detector via WSL** section added — the full `go test -race ./...`
    now runs on OracleLinux_7_9 (WSL1) with go1.27.3 and passes with zero
    data-race reports, so the old "does not work here, don't try" invariant
    is retired (AGENTS.md points there).
  - **OPS.md** (RU): the "fails from repo root" warning corrected (root is the
    one reliable place; `main/config/` stale-copy trap spelled out) and the
    accidental "300 воркеров" prose matched the actual 600.
  - **REGEX**: trojan/vless share links moved to supported (table row +
    "Missing on purpose" rewritten with the honest history of both protocols);
    authenticated-HTTP and `ss`/`vmess` bullets stay, stating precisely why.

### Fixed — critical

- **The checker pipeline never started.** The `stopWorkers` close was
  `defer`red inside `buildPipeline`, so it ran when that function *returned*
  — before a single client request was served. All 600 workers exited at
  startup, nothing consumed the candidate channel, the collector's deliberately
  blocking `emit` filled it and wedged permanently, and the queue was never
  replenished again. Worker lifecycle now lives in `main`'s shutdown path
  (`main/workers.go`), between the listener drain and the final queue save.
- **600 idle workers spun the CPU at 100%.** `RunCheckLoop`'s `select` had a
  `default:` branch, so a worker whose channel was momentarily empty fell
  through and re-ran the whole validation path on a zero-value `Candidate`
  forever. Measured in the new regression test: **1492% of a core over 150 ms**
  for a single idle worker. The select now blocks.
- **`LiveListPage` cost 146k allocations and ~15 ms per admin request.** The
  sort comparator called `p.Key()` on evidence ties, and `Key()` builds the URL
  for any proxy that has not been through a pick yet — so ranking a page of a
  70k queue made a million `fmt.Sprintf` calls. Ties now keep queue order
  (stable sort), and the comparator allocates nothing. 15 ms → 2.4 ms.
- **`SaveBucketAtomic` allocated a string per queue entry twice over.** The
  size pass measured by rendering every URL, then the write pass rendered them
  again; `Proxy.URL()` is `fmt.Sprintf`-based, so a 2M-entry save produced a
  ~70 MB garbage spike every minute. The size pass now uses `Proxy.URLLen()`
  (length arithmetic, no allocation), only the surviving tail is rendered, and
  the render goes through `Proxy.AppendURL` into a reusable buffer. 250k
  allocations → 13.
- **Queue save kept the wrong tail.** An oversized queue was truncated from the
  head — re-seeding every restart with the stalest entries while silently
  dropping the freshest. It now keeps the newest entries, matching what the
  candidate pool does at its own cap, and logs the trim.
- **`/ready` reported healthy for an unproven queue.** It returned 200 when
  `bucket.Len() > 0`, so a supervisor kept routing clients into a queue of
  seeded-but-never-verified addresses. It now uses `Bucket.ProvenCount` — the
  tier the picker actually samples — and returns a machine-readable reason on
  503.
- **VLESS handshake could index past its buffer.** The fixed-size arithmetic
  double-counted a byte, and a 256-byte SOCKS5 domain address (one length byte,
  nothing validates it against the DNS limit) reached past the end of the
  array. The check is now on the destination host itself.
- **Deadline bugs on the tunnel paths**: h12.io/socks left a dial-time+timeout
  write deadline armed on socks5 connections (clearing it only on the socks4
  path), so long sessions died mid-flight; the VLESS handshake armed a 10 s
  write deadline on a long-lived tunnel; and the SOCKS5 success reply raced the
  120 s upstream dial budget and failed its own write deadline. All three now
  bound only what needs bounding and clear the rest.
- **The candidate pool's rewrite stalled every checker worker.** `compactLocked`
  holds the pool mutex across a multi-megabyte write plus its fsync, and the
  pool sits at its cap in production, so that fired every minute or two.
  Compaction now runs off the lock: snapshot the lines, drop `mu`, write temp +
  fsync + rename, then flush whatever was appended meanwhile
  (`compacting`/`pending`). `Close` uses the new `drift` flag for its final
  realignment.
- **Panic safety.** `proxy/guard.go` (`RecoverPanic`, `GuardedSend`) is now
  deferred in every bare goroutine the program spawns — checker workers and
  their sub-probes, collector site fetches, SOCKS5 sessions, tunnel relay legs,
  the admin WebSocket writer, the late SOCKS dial reaper. A recovered panic
  costs one candidate/proxy/session instead of exiting the process without
  running `main`'s defers (no queue save, no pool flush, no audit close).
  Panics are counted in `proxy.Stats`.
- **Worker capacity no longer decays silently.** A worker that exits (panic
  streak past a limit, or any future bug) is restarted by its supervisor, and
  the restart count is a metric. A closed candidate channel is the one exit
  that is *not* restarted — it would return immediately and spin the
  supervisor.
- **Silent persistence failures are now loud.** Every write path that used to
  swallow errors logs them: the good-proxy audit (write, flush, open, final
  close), the candidate pool, the collector's transport cache, the via-proxy
  fetcher. A full disk used to lose the audit trail with nothing in the logs.
- **`/ready` lost its Content-Type on 503** (set after `WriteHeader`, which is
  a no-op), and several other admin responses shipped sniffed content types.
  `httptest.ResponseRecorder` cannot reproduce that, which is why the tests
  passed while production did not.
- **Site telemetry silently stopped at the registry cap.** `statLocked`
  returned a scratch `&SiteStat` that was never stored, so `Record`/`Failed`
  mutated an object that was thrown away: for untracked sources every counter
  and the cooldown were no-ops. It now returns `nil` and every caller handles
  it; a new source past the cap is still fetched and still scored for the
  cycle order.
- **The site-rotation jitter froze for every unproven source**, because the
  "is it unproven" sentinel was `Priority == 0` and scoring wrote `Priority`
  back into the registry.
- **Transports cached by URL instead of key** in the collector let one address
  hold two cached transports and their sockets; the cache is also capped (1000)
  with eviction that closes idle connections, and the transports carry real
  `MaxIdleConns`/`IdleConnTimeout` so a dead upstream no longer pins sockets
  for the life of the process.

### Added

- **Credentialed proxies end to end** (P16): `user:pass@host:port` now
  validates and connects for `http`/`https` (Basic `Proxy-Authorization` in
  the CONNECT handshake), `socks5` (RFC 1929 via userinfo on the h12 dial),
  `trojan` and `vless`. The userinfo is stored raw percent-encoded
  (`ProxyMeta.proxyAuth`, never re-encoded — upstreams distinguish `%2F`
  bytes from their decoded forms) and is part of the proxy's identity: the
  same host:port with different credentials is two different entries, and
  the bucket/candidate dedup follows the URL automatically. Socks4 stays
  unsupported (the protocol has no auth). Tests: `proxy/auth_test.go`.
- **`proxy/stats.go` — the process-wide counter registry.** Serving path
  (requests, dial attempts/failures, evictions, served OK, response-level
  failures, block pages, bytes in/out), checker throughput, collector cycles
  and candidates, revalidation passes/drops, forced revalidation, recovered
  panics. `GET /api/metrics` exposes the counters, their per-second rates (two
  samples apart) and the live gauges, with `?format=text` for Prometheus. The
  1-minute `queue:` log line prints the same rates.
- **Subsystem heartbeats** (`main/beats.go`): the last time the collector ran a
  cycle, the last revalidation pass and the last successful queue save, derived
  from counter deltas. `/health` reports them with a staleness verdict, because
  a collector that crashed and a collector that is merely slow look identical
  in a counter.
- **Log tail in the admin page** — `/api/logs?category=collector|checker|serve|system&limit=N`,
  served from a 300-line-per-category ring in `fileLogSink`. No SSH needed for
  the first thing an operator asks during an incident.
- **Effective-config view** — `GET /api/config`, reflection-driven with secrets
  (`*token*`, `*key_file*`) redacted.
- **Admin token** — `server.admin_token` gates every endpoint except `/health`
  and `/ready` (Bearer header or `?token=`; the page remembers one it is given
  on the URL). A non-loopback listener without a token logs a loud warning at
  startup.
- **pprof on the admin port** (`/debug/pprof/...`, behind the token): CPU,
  heap, block and goroutine profiles of the running process.
- **Operator actions in the UI** — *Retest shown* (re-check up to 500 listed
  proxies through the full validator), per-proxy retest, per-source *retry now*
  (`POST /api/sources/cooldown`, backed by the new `SiteRegistry.ResetCooldown`),
  *Collect now* (`POST /api/collector/wake`), and a 24h history graph with the
  per-minute request/check/dial-failure rates drawn on a canvas.
- **Whole-body base64 extraction** — many list mirrors publish the plain text
  encoded. The extractor decodes an all-base64 body (padded or unpadded) and
  runs the full pipeline over it, with a guard that rejects anything that
  decodes to noise. 8 MB body cap.
- **New extraction patterns** in `config/regexp.txt`: `?ip=...&port=...` query
  APIs, unquoted CSV exports, Clash/QuanX/Surge `server:`/`port:` blocks (both
  orders), `data-proxy-ip`/`data-proxy-port`, and `"proxy":"ip:port"`.
- **New sources** in `config/sites.txt`: an API-style section (proxyscrape v2/v3,
  proxy-list.download, openproxylist, geonode, openproxy.space, proxylist.icu,
  pubproxy, multiproxy) and Telegram channel mirrors (`t.me/s/...`), alongside
  more raw GitHub lists.
- **Benchmarks** (`proxy/pick_bench_test.go`) for the six hot paths: pick,
  proven-pool rebuild, live page, queue save, pool add at cap, pin set at cap.
- **Tests**: idle-worker no-spin (CPU-sampling), supervisor restart / no-restart
  after channel close, LRU eviction and reverse-index re-pinning, expiry sweep,
  pool compaction under rotation, `URLLen` correctness and tail preservation,
  base64 extraction (padded, unpadded, false-positive guards), admin metrics
  rates + Prometheus text, log tail by category, config redaction + token
  gating, and the wake/cooldown endpoints.

### Changed

- **Shutdown order** in `main`: drain listeners → stop the validation workers →
  save the queue → close the pool → close the good-proxy writers → drop the
  collector's transport cache.
- **Listeners**: bind synchronously (bind failures stay fatal), then serve in
  the background with a runtime-error loop that logs instead of calling
  `log.Fatalf`. The HTTPS front now sets `NextProtos` explicitly, since the
  `Serve(tls.NewListener(...))` switch dropped HTTP/2 + ALPN negotiation.
- **Admin layout**: `adminapi.go` was split by concern — `adminhealth.go`
  (health/ready/metrics/logs/config/token), `adminlive.go` (row rendering,
  paging, exporters), `adminws.go` (the WebSocket hub). The old struct's four
  nearly-identical mutexes are now three clearly-scoped ones plus a hub.
- **`liveRow` rendering is single-sourced**: the HTTP list, the CSV/JSONL exports
  and the WebSocket delta all render through `newLiveRow`; the CSV header is a
  constant next to the struct so the two cannot drift.
- **WebSocket deltas no longer repeat the 24h history** (1440 samples per
  broadcast per client, for data that changes once a minute) and are skipped
  entirely when no client is connected. The initial state message is the only
  one that carries history.
- **WebSocket deltas are incremental** (P3): the hub tracks at most
  `jsonRowCap` (1000) rows and re-renders just those per tick — field
  changes and removals keep one-tick latency without touching the whole
  checked scope. The bucket subscriber runs alloc-free on the mutation
  path (cached key + a cap-1 flag); adds marked between heals join the set
  incrementally, an add burst bigger than one render or a 60s interval
  falls back to a full-heal resync, and an add arriving on a cap-truncated
  universe is deferred so it cannot vanish again on the next heal.
- **Serving-path policy moved to `proxy/pick.go`** (proof tiers, `rankPick`,
  `betterPick`); `bucket.go` is now the queue itself.
- **The admin assets are real files** in `main/adminweb/`, `//go:embed`-ed by
  `main/adminassets.go`: proper editor support, linting and small diffs for a
  600-line JavaScript program that used to live inside a Go string.
- **`RunCheckLoop` reports an `ExitReason`** (stopped / channel closed / panic
  streak) so the supervisor can tell a restartable exit from a permanent one.
- **The pool re-probe and revalidation policies** keep their homes in
  `proxy/poolloop.go` / `proxy/revalidate.go`; `main/loops.go` stays wiring.
- **Docs**: new `docs/REGEX.md` (what the extractor reads, guards, how to add a
  pattern), README (new tabs, endpoints, token, metrics), DEVELOPER (new
  pitfalls, metrics/profiling/benchmark sections, updated file tree),
  ARCHITECTURE (component map, route table, loop table).
- `CHANGELOG.md` — new file; this project had no record of what changed.
- **The six largest files were split by concern** (pure moves, no behaviour
  change): `bucket.go` 865 → 606 + `bucket_live.go` 265; `extract.go` 864 →
  380 + `extract_gate.go` / `extract_share.go` / `extract_spys.go` /
  `extract_base64.go`; `collector.go` 850 → 444 + `collect_fetch.go`;
  `checker.go` 811 → 400 + `checker_probe.go`; `model.go` 795 → 478 +
  `model_proto.go`; `adminapi.go` 745 → 293 + `admin_sources.go` 294 +
  `adminproxies.go` 187. No non-test file is over 704 lines now. Each split
  cuts at a boundary that already existed in the comments (queue vs its admin
  rendering, validation decisions vs evidence probes, the fetch vs the
  collector loop, the hot struct vs its protocol metadata, sources vs proxies
  in the admin API), so a reader lands in one concern instead of scrolling
  past 800.
- **One atomic writer.** `writeFileAtomic`, `SaveBucketAtomic` and the
  debug-proxies writer each had their own temp/fsync/rename dance — the last
  one without fsync and under a fixed temp name that `SweepOrphanTMP` did not
  sweep. All three are now render callbacks over `writeFileAtomicTo(path,
  pattern, render)` in `proxy/store.go`, and the sweep globs live next to the
  patterns they sweep (`debug_proxies.txt.tmp` → `debug_proxies.txt.tmp*`, so
  temps already orphaned by an older build are still removed).
- **Extractor test fixtures are single-sourced** in `proxy/fixtures_test.go`:
  `liveExtractor` now takes `testing.TB`, so benchmarks share it, and
  `LoadRegexLines("../config/regexp.txt") + NewExtractor` is no longer pasted
  into four files.
- Dead-code scan across the package (top-level funcs, methods, config fields):
  nothing unreferenced. `util.RandInt` is the one unused symbol and stays —
  `AGENTS.md` pins `util/` as a legacy stub.

### Performance

Measured on the standing benchmark suite (`data/perf/bench_baseline.txt` →
`data/perf/bench_after.txt`, same box, same flags), one CPU profile per path.
The production-scale reading and what is still on the table are in
`problems-archive.md` §14.

- **A pick is 3–4× cheaper.** `rankPick` no longer hashes the proxy's URL into
  the index map for every probe: `b.proxies` and `b.hot` are already
  consistent under the read lock, so only `freshPool`'s cached snapshot pays
  the lookup (the new `verifyLive` argument), and the `skip` map is only
  consulted when it is non-empty. 3.9 µs → 1.3–1.5 µs at queue=1000 and
  9.4 µs → 2.3–2.6 µs at queue=70000, still 0 allocs. Regression:
  `TestPickerRefusesRemovedProvenEntries` (fails if the flag is flipped).
- **`LiveListPage` is 1.75× faster and allocates less.** The comparators and
  the heap sift moved from closures to package-level functions (inlinable, no
  indirect call per sift), the row shrank 40 → 32 bytes, and `sort.Slice`'s
  reflection-based swapping became `slices.SortFunc`. 4.07–4.37 ms → 2.27–2.35
  ms for a 70k queue at limit=1000, 16 → 12 allocs, same order and tie-breaks.
- **`Extract` skips passes that provably cannot match** — with an honest
  split. Every site pattern is a full pass over the body (61 of them measured
  215 of the 260 ms a real 128 KB page costs). Patterns whose own source
  begins with the canonical IPv4 group are now skipped when the body has no
  dotted quad, and the universal passes are gated on one pre-scan of the body
  (`hasIPv4Token`) plus `://`, `[` and a case-folded `trojan://`/`vless://`
  search. Same-session A/B: **a body with no dotted quad 410 → 190 ms (2.2×),
  a real proxy page unchanged** (263 → 269 ms, inside this box's ±20% noise —
  a literal-prefix gate was built, measured at 1 ms of 185 ms saved, and
  removed again: Go's regexp already jumps between literal prefixes). The
  invariant is testable:
  `TestExtractGatesNeverDropMatches` runs every shipped pattern over eight
  body shapes and asserts that whatever the gate skipped really was empty.
  New `BenchmarkExtractPage` covers both a real page and an IP-less one.
- **The `freshPool` rebuild no longer holds the queue's read lock for an
  O(queue) scan.** The pointer copy runs under the lock (memcpy only) and
  the freshness rank runs outside it, so checker adds and serving evictions
  no longer queue behind the scan (~18ms per rebuild extrapolated at a
  2M-entry queue). A reused scratch buffer (exclusively held under
  `freshMu`, never handed to a picker) keeps the rebuild allocation-flat.
  Same-session A/B at 70k, `-benchtime 1s`: scan-under-lock 649µs/103 KB →
  775µs/103 KB — the ~20% rebuild CPU is the deliberate price; a scratchless
  first cut (fresh allocation per rebuild: 1062µs/669 KB) was rejected on
  its own numbers. `problems-archive.md` §18 carries the decision trail, §12 the
  corrected cliff entry. New `BenchmarkFreshPoolRebuild` (the cached pick
  path is unchanged: 2084ns/0 allocs at 70k).

### Known gaps (next)

- `/api/logs` is a tail, not a search; an incident older than 300 lines still
  needs the rotated file.
- Alerting beyond the dying-pool watchdog (`statsLoop`: >50% dial failures
  for two consecutive minutes) is still a human reading `/api/metrics`.
