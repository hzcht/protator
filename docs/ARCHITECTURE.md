# Architecture

Principled block scheme of the application. Code map: entrypoint `main/main.go` (calls `internal/app.Run`), service wiring in `internal/app/proxy.go`, all proxy logic in `proxy/`.

## 1. Whole system

```mermaid
flowchart TB
    SITES["config/sites.txt<br/>(raw lists, HTML tables, github blob)"]
    COLLECTOR["COLLECTOR<br/>fetch: direct → retry via live proxies → browser fallback<br/>extract: universal regex + regexp.txt + spys XOR decoder"]
    CAND["candidates channel<br/>(buffered, blocking send)"]
    CHECKER["CHECKER (N workers)<br/>pre-dial → anonymity race → content race → CONNECT required<br/>GeoIP lookup (MaxMind MMDB)"]
    BUCKET[("BUCKET<br/>live queue<br/>health stats per proxy<br/>per-source counts<br/>change subscriptions")]
    DISK[("data/proxy.lst<br/>atomic save every minute<br/>seed on restart")]
    POOL[("data/candidates.lst<br/>persisted failed candidates<br/>re-probed every 3m<br/>source attribution via \\t suffix")]

    HTTP["HTTP front :8888<br/>(goproxy)"]
    HTTPS["HTTPS front :8443<br/>(goproxy + TLS)"]
    SOCKS["SOCKS5 front :1080"]
    ADMIN["admin :9090<br/>one port, HTTP and HTTPS<br/>UI + /health + /ready<br/>/api/sources · /proxies · /sites<br/>WebSocket /ws (live updates)"]
    CLIENTS["scraper clients"]

    SITES --> COLLECTOR --> CAND --> CHECKER --> BUCKET
    BUCKET <--> DISK
    CAND -->|failed| POOL
    POOL -->|re-probe| CAND
    BUCKET --> HTTP & HTTPS & SOCKS --> CLIENTS

    REVAL["revalidator<br/>stale-first, every 15 min"]
    BUCKET <--> REVAL
    STATS["stats log<br/>live count every minute"]
    SITES <-->|admin edits the file| ADMIN
    BUCKET -->|per-source counts| ADMIN
    COLLECTOR -->|per-source telemetry| ADMIN
    BUCKET -.->|Subscribe| ADMIN

    style BUCKET fill:#e8f5e9
    style CHECKER fill:#fff3e0
    style COLLECTOR fill:#e3f2fd
    style POOL fill:#fce4ec
```

Every arrow into `BUCKET` from serving traffic also carries health feedback back
(success resets the failure streak, failure increments it, threshold evicts).

The collector carries each candidate's **source URL** into the bucket, and
`SiteRegistry` (`proxy/sitestats.go`) keeps the verdict per source: how many
candidates it produced, how many of them are still in the queue, consecutive
fetch failures and the resulting cooldown. Sites are visited in that priority
order, so a source that used to work and stopped is skipped for
`site_cooldown` and a source nobody has fetched yet still gets its turn. This
is what makes the list self-pruning instead of a pile of links that stopped
resolving years ago.

## 2. One client request (serving path)

Same for all three fronts; only the entry protocol differs.

```mermaid
flowchart TB
    REQ["client request<br/>(HTTP GET / CONNECT / SOCKS5 CONNECT)"]
    PICK["PickHealthy<br/>rejection sampling: fewest consecFails,<br/>lowest latency EMA"]
    DIAL["dialProxy through picked proxy<br/>CONNECT for http/https,<br/>handshake for socks4/5<br/>VLESS handshake for vless"]
    OK["tunnel established<br/>MarkServeOK + latency"]
    FAIL["dial failed<br/>MarkServeFail"]
    EVICT{"streak >= serve_max_fails?"}
    DROP["evict from bucket immediately"]
    RETRY{"attempts left?"}
    RESP["stream request/response<br/>to client"]

    REQ --> PICK --> DIAL
    DIAL -->|success| OK --> RESP
    DIAL -->|error| FAIL --> EVICT
    EVICT -->|yes| DROP --> RETRY
    EVICT -->|no| RETRY
    RETRY -->|yes, distinct proxy| PICK
    RETRY -->|no| RESP
```

Key property: **each request builds a fresh upstream selection**; the transport
uses `DisableKeepAlives`, so no tunnel is ever reused across requests. Retrying
the dial is safe — no request bytes have been sent at that point.

Both tunnel kinds carry a **first-byte probe** so a blackholed upstream is
abandoned in ~3s instead of burning the whole response budget:

- CONNECT tunnels: `serve_connect_probe` — after "200 Connection established"
  the far target must produce a byte, else the tunnel is re-established through
  a different proxy with the client's early bytes replayed.
- plain HTTP: `serve_response_probe` — after the dial, the far side must produce
  the first response byte, else the attempt is abandoned and retried elsewhere.
  The deadline is cleared by the first byte that arrives, so a slow-but-working
  proxy is unaffected; only silence is fatal. Armed only on the HTTP front-end
  dial path (`dialHTTP`), never on SOCKS5 tunnels, which are long-lived.

### 2.1 Choosing the upstream (why the picker has tiers)

The queue is mostly unproven. After a restart it is seeded from `proxy.lst`
with tens of thousands of entries that nobody has verified *in this process
lifetime*, while the working set is typically a few thousand. Uniform sampling
over that queue lands on an unvalidated proxy almost every time, and no amount
of rejection sampling rescues a 1% minority. So `PickHealthy` samples by
strength of evidence:

1. **`hot`** — the curated tail: served real traffic, or just validated. Bounded
   by `hotMax`.
2. **proven pool** (`freshPool`) — anything with a proof of life newer than
   `pick_fresh_window`. Cached and rebuilt at most every 2s, because the rebuild
   is an O(queue) scan and must not run per pick.
3. **whole queue** — only when the preferred tiers yield nothing usable.

Within a tier, candidates are ordered by proof freshness, then consecutive
failures, then latency EMA, then in-flight load. A latency of 0 means *never
measured* and loses to any measured entry — otherwise an unproven entry with no
samples can win a pick outright.

`pick_fresh_window` must outlast `storage.revalidate_interval`. Between two
revalidation passes the freshly-validated set is all the picker has to aim at;
a shorter window empties it, and every client request quietly falls back to the
unverified bulk. `fillDefaults` warns when the two conflict.

### 2.2 The serve funnel (read this before trusting a pool number)

A single failure counter cannot tell "the upstream is unreachable" from "the
upstream accepts tunnels and then lies", and those two have different fixes.
Every stage is counted on its own:

| stage | counter | a drop here means |
| --- | --- | --- |
| dial accepted | `dial_ok_total` | see the classes below |
| CONNECT established | `tunnels_established_total` | the upstream accepted the tunnel and then died |
| first byte from target | `first_byte_ok_total` | the upstream blackholed the tunnel (looks alive, serves nothing) |
| answered the client | `served_ok_total` | the target answered; junk answers land in `serve_failures_total` / `block_pages_total` |

Each failed dial increments `dial_failures_total` and exactly one class:
`dial_fail_timeout_total`, `dial_fail_refused_total`, `dial_fail_tls_total`,
`dial_fail_reset_total`, `dial_fail_other_total`. Classes always add up to the
total, so a funnel read never has a missing bucket.

`evictions_total` splits by cause the same way: `evictions_dial_total` (the
upstream was unreachable) versus `evictions_serve_total` (it answered and was
useless). The third source of pool shrinkage is not a serving event at all —
it is `reval_dropped_total`.

Between those two — failed but not yet removed — sits `reval_doubt_total`:
revalidations that failed and were absorbed as a strike instead of a verdict
(`storage.demote_after_fails`, default 2). A high doubt count with a flat drop
count means the checks are flaky (throttled test server, bad uplink), not that
the pool is dead; the entry keeps its slot, loses its freshness, and is retried
by the next pass because it is now the stalest thing in the queue.

The funnel above says *where* a request died, not *how long* a healthy one
took. Two histograms cover that, both read as deltas between snapshots:
`serve_dial_le_100ms_total` … `serve_dial_gt_10s_total` is the time until the
upstream connection is established — the whole time-to-first-byte of the
CONNECT and SOCKS5 fronts, and the dominant part of plain HTTP — while
`serve_ttfb_le_100ms_total` … `serve_ttfb_gt_10s_total` is plain HTTP's own
request-start-to-response-headers, retries and block-page failover included.
`serve_attempts_1_total` … `serve_attempts_4plus_total` bucket each
*successful* dial call by how many of `serve_retries` it burned; a rising 4+
share is a retry storm visible before `served_ok` starts to fall.
`serve_queue_waits_total` counts requests that found the queue empty (once per
request, not once per 500 ms poll) and `serve_queue_wait_ns_total` is the time
they spent blocked — the one delay that is not the exit's fault, and the one
that used to look exactly like a dead pool from the client side.

## 3. Validation of one candidate

```mermaid
flowchart TB
    C["candidate (host, port, schema?)"]
    PORT{"port 1-65535?<br/>not bogon/private?"}
    PRE["TCP pre-dial, ONCE per candidate<br/>(min tcp_timeout, remaining budget)<br/>fast reject of dead hosts"]
    SCHEMA{"explicit schema?"}
    PROBE["probe in probe_order<br/>(http, socks5, socks4, https —<br/>trojan/vless/ss always carry an explicit schema)<br/>one attempt ≤ total_timeout,<br/>whole candidate ≤ check_budget"]
    ANON["anonymity race<br/>all self-IP services in parallel<br/>first non-self IP wins"]
    TRANS{"all answers = our IP?"}
    CONTENT["content race<br/>all checkers.toml tests in parallel<br/>first full template match wins"]
    CONN{"http/https schema<br/>but no CONNECT used?"}
    GEO["GeoIP lookup<br/>(MaxMind MMDB)<br/>→ country, asn"]
    GOOD["MarkAlive + append to good_proxies.last<br/>→ bucket"]

    C --> PORT -->|no| REJ["reject"]
    PORT -->|yes| PRE -->|fail| REJ
    PRE -->|ok| SCHEMA
    SCHEMA -->|yes| ANON
    SCHEMA -->|no| PROBE --> ANON
    ANON -->|error| REJ
    ANON -->|transparent| REJ
    ANON -->|ok| TRANS
    TRANS -->|yes| REJ
    TRANS -->|no| CONTENT -->|no match| REJ
    CONTENT -->|match| CONN -->|yes| REJ
    CONN -->|no| GEO --> GOOD
```

Worst-case cost of one check is `check_budget` (90s in production) for the whole
candidate — the pre-dial plus every protocol attempt together — where each
attempt is additionally clipped by `total_timeout` (60s). Stages race
internally, so the cost is not the sum of all service/test timeouts.
Sub-requests of a check share one keep-alive transport bound to that proxy.

Both numbers exist because the old shape multiplied them: one `total_timeout`
per protocol in `probe_order` meant up to 4×(34s + 230s) for a single dead
candidate. Measured before the fix: 3.25 TCP pre-dials per check, 64% of checks
in the 60–230s band, 5.4 checks/s on 600 workers at 6% of one core.

### 3.0 Validation funnel (read this before trusting a check count)

The same reasoning as the serve funnel: "which stage killed it" and "how long
did it take" are separate questions, and neither is answerable from
`checks_failed_total`.

| question | counters | reading |
| --- | --- | --- |
| where did it die | `check_fail_predial_total` (bad port, bogon, TCP), `check_fail_ip_total` (first request through the proxy), `check_fail_leak_total`, `check_fail_e2e_total`, `check_fail_content_total`, `check_fail_connect_total` (no CONNECT evidence) | exactly one stage per failure; the sums cover fresh checks **and** revalidations, so they exceed `checks_failed_total` by the revalidation failures |
| did we run out of clock | `check_fail_budget_total` | the candidate hit `check_budget` — a tuning signal (budget too small, or too many protocols), not a dead proxy |
| how long did a fresh check take | `check_duration_le_1s_total`, `_le_5s_`, `_le_15s_`, `_le_60s_`, `_le_230s_`, `_gt_230s_` | one bucket per `Check`; read as deltas. `le_230s` and above means the acceptance window is still wider than serving |
| was TCP the cost | `check_tcp_dials_total`, `check_tcp_ns_total`, `check_tcp_timeouts_total` | `ns/dials` is the mean pre-dial; `dials/checks ≈ 1` is what the single pre-dial is for |

Revalidations are deliberately excluded from the duration histogram: they skip
the protocol loop, so mixing them in would blur the number the timeout tuning
moves. Their throughput is `reval_checked_total`.

### 3.1 VLESS validation

For `schema="vless"` the checker:
1. Uses `dialVLESS` transport (uTLS with the requested fingerprint)
2. If `pbk` present -> REALITY handshake (x25519 + HKDF-SHA256 + Ed25519 HMAC)
3. `sing-vmess` sends the VLESS header (UUID + addons + command + port + address) and consumes the response; `flow=xtls-rprx-vision` uses its padding/direct implementation (requires `-tags with_utls`)
4. Content tests race through the established VLESS tunnel
5. On success: `MarkAlive` + `SetGeoIP(exitIP)` + `SetVLESS(uuid, flow, sni, pbk, sid, spider, noTLS)` + `SetVLESSFP(fp)`

### 3.2 Shadowsocks validation

For `schema="ss"` the checker builds the proxy with `SetSS(method, password)`
and then uses the normal TCP probes; SS carries the target address inside its
own request header, so it is not a CONNECT protocol (`needsConnect` stays
false). Supported methods are the 2017 AEAD set (`aes-128-gcm`,
`aes-256-gcm`, `chacha20-ietf-poly1305`) and the SIP022 set
(`2022-blake3-*`). The 2022 PSK is base64 and validated against the method's
key length; plugins, `rc4-md5`, stream ciphers and UDP-only variants are
rejected at extraction so they never burn checks. `proxy/shadowsocks_test.go`
pins both stream formats with a local server.

### 3.3 Hysteria2 validation

For `schema="hy2"` (input alias `hysteria2`) the checker calls
`SetHy2(auth, sni, insecure)`, skips TCP pre-dial, and performs Hysteria2
UDP/QUIC + HTTP/3 authentication in `dialHysteria2`. `hy2://` and
`hysteria2://` links accept optional auth, `auth`, `sni`/`peer`, `insecure`,
and no-auth servers. Salamander obfuscation, port hopping, `pinSHA256`, and
UDP relay are rejected at extraction. The transport opens ordinary TCP
streams to targets through a shared Hysteria2 client (cached per proxy key,
released on stream close and closed on idle/shutdown) with context/timeout
and a domain resolver that honours the dial context; it is not a CONNECT
proxy. Cache activity is visible as `protocol_client_hits_total`,
`protocol_client_misses_total`, `protocol_clients_active`,
`protocol_client_evictions_total` and `protocol_client_invalidations_total`.
`proxy/hysteria2_test.go` includes
unit, URL-round-trip, checker, concurrent stress, raw TCP e2e, HTTP transport
e2e, and real `apernet/hysteria` local-server tests.

### 3.4 TUIC v5 validation

For `schema="tuic"` the checker calls `SetTUIC(TUICMeta)`, skips TCP
pre-dial, and uses `dialTUIC` (`proxy/tuic_dial.go`) backed by
`github.com/sagernet/sing-quic/tuic`. `tuic://uuid:password@host:port` links
require TUIC `version=5`, UUID, and password, use UDP/QUIC with TLS
keying-material exporter authentication, and open ordinary TCP target streams.
Supported metadata is `sni`, `alpn`, `insecure`, `congestion_control`
(`cubic`, `new_reno`, `bbr`), `udp_relay_mode`, `zero_rtt`, and `heartbeat`.
UDP relay is not exposed. Canonical `tuic://` output round-trips all metadata;
UUID/password, SNI, ALPN, congestion, relay mode, insecure, zero-RTT, and
heartbeat join candidate identity. The transport uses a shared client per
proxy key with an independent setup context, per-call timeout, cancellation,
and idle/shutdown cleanup; it shares the `protocol_client_*` cache counters.
`proxy/tuic_test.go` pins parser, URL, extraction, checker metadata, fuzz
seeds, cancellation, concurrent stress, and a real local `tuic.Service`
end-to-end server.

## 4. Components

| Component | File | Role |
|-----------|------|------|
| Entrypoint | `main/main.go` + `internal/app/proxy.go` | `main` is the executable stub; `app.Run` loads config, seeds bucket, starts the supervised checker worker pool, collector, revalidator, saver, stats logger, 3 listeners + admin. Helpers: `buildGoproxy`, `saveQueue`. The validation pipeline itself (`RunCheckLoop`, `RevalidateSeeded`) lives in `proxy/pipeline.go`. |
| Bucket | `proxy/bucket.go` + `proxy/pick.go` + `proxy/bucket_live.go` | Concurrency-safe live queue (dedup by full URL, `Random`, `Subscribe` change notifications — a subscriber list: the forward dialer and the admin WebSocket both register, neither replaces the other), curated `hot` tail plus the cached proven pool (`freshPool`), per-source counts, `PickHealthy`/`Random`. The serving-path policy (proof tiers, `rankPick`, `betterPick`) is `pick.go`; the admin rendering surface (`LiveList`/`LiveListPage`, hot/served/checked/all) is `bucket_live.go`. |
| ForwardDialer | `proxy/upstream.go` + `proxy/upstream_conn.go` + `proxy/upstream_serve.go` | `DialContext` with failover + passive feedback; `loop` set dials known-proxy addresses directly (anti self-loop); `NewTransport` (no keep-alives). |
| ProxyTransport | `proxy/transport.go` | Request-level failover for plain HTTP (retries with a fresh transport, body rewound for retries), interstitial + block-page detection with a bounded `serve_sniff_timeout` sniff, device-junk/network-error classification. |
| Sticky sessions | `proxy/sticky.go` | `PinPool`: pins a proxy to a stickiness key (`serve_pin_ttl`, LRU eviction + reverse index). The key is the client-supplied session header (`X-Sticky-Session`, alias `X-Proxy-Session`, both stripped before forwarding — a session outranks the connection, otherwise the header could never reach the table) or the connection identity shaped by `serve_pin_by`: `conn` (each client TCP connection) or `client` (client host only, so a browser's parallel connections share one exit IP — the only option for HTTPS, where the header would have to travel inside the tunnel). A pinned proxy's death remaps to a fresh pick; `pin_hits_total`/`pin_remaps_total`/`pin_evictions_total`/`pin_expired_total` make that visible. |
| Dials | `proxy/dial.go` | `connectHTTPProxy` (CONNECT with Basic `Proxy-Authorization` when the URL carries userinfo; optional TLS for `https:` proxies), `socksDialTimeout` (hands h12.io/socks a `?timeout=` so the library bounds its own connect and handshake, then clears the socket deadlines it left armed and closes late connections; userinfo on the socks5 URL becomes RFC 1929 auth), `dialVLESS` (uTLS + REALITY, then `sing-vmess` header/response/Vision; `security=none` runs it on raw TCP), `dialTrojan` (TLS-or-plaintext + SHA224 password handshake, password from the share-link userinfo), `dialShadowsocks` (`proxy/shadowsocks.go`: AEAD 2017/2022 TCP stream, target address in the first chunk, no CONNECT), `dialHysteria2` (`proxy/hysteria2.go`: UDP/QUIC + HTTP/3 auth, TCP target streams), `dialTUIC` (`proxy/tuic_dial.go`: UDP/QUIC + TLS keying-material auth, TCP target streams). |
| Protocol clients | `proxy/clientcache.go` + `proxy/protocolclients.go` + `proxy/hysteria2.go` + `proxy/tuic_dial.go` | One QUIC client per proxy key, shared by streams with a refcount; idle timer closes it after `protocolClientIdle`; `CloseProtocolClients` drains the cache on shutdown. `hy2Conn`/`tuicConn` forward half-close (`CloseWrite`) when the stream supports it. |
| Checker | `proxy/checker.go` + `proxy/checker_probe.go` + `proxy/checkstage.go` | Section 3: decisions (`Check`, `Revalidate`, `fullCheck`, the per-candidate `check_budget` clock, bogon/self-IP rules). The evidence probes against the outside world — exit IP, content/leak verdicts, the end-to-end serving probe, the exit-honesty TLS probe (verify the chain a known host presents; feeds the picker's honesty preference, never a verdict), the per-proxy transport, GeoIP (MaxMind MMDB) — are `checker_probe.go`. `checkstage.go` classifies *where* a validation died and *how long* it took (the `check_fail_*` / `check_duration_*` / `check_tcp_*` counters). |
| Collector | `proxy/collector.go` + `proxy/collect_fetch.go` | Section 1 left side. Cycle/scheduling: cookie jar, browser-grade headers, per-site cooldown, priority-ordered site walk with `max_sites_per_cycle` / `max_candidates_per_site` caps, blocking `emit`. One fetch: 429/503 + `Retry-After`, binary content-type guard, captcha/block-page classification, per-proxy transport cache, JS-protection hints in logs. |
| Site telemetry | `proxy/sitestats.go` | `SiteRegistry`: per-source emitted/found/alive/fails, cooldown, deterministic rotation of untried sources, bounded to 200k tracked URLs. |
| Extractor | `proxy/extract.go` (+ `extract_gate.go`, `extract_anchor.go`, `extract_share.go`, `extract_spys.go`, `extract_base64.go`, `jswrite.go`) | Universal `scheme://ip:port`, bare `ip:port`, `[ipv6]:port`, credentialed forms, spys XOR decoder, `document.write` JS reconstruction (`proxy/jswrite.go`), then `regexp.txt` patterns (2 groups either order, or 1 group + `portBefore`). Share links are `trojan://`, `vless://` (`extract_share.go`), `ss://` (`shadowsocks.go`), `hy2://`/`hysteria2://` (`hysteria2.go`) and `tuic://` (`tuic.go`). Gates that may skip passes (required-IPv4, required literal for patterns with no literal prefix, share `://`, spys `document.write`) and the anchored fast path (probes at per-body quad offsets, budgeted at one body of window per pattern with a legacy `FindAll` fallback) are documented in `extract_gate.go`/`extract_anchor.go`; spys and the base64 pass each have their own file. `ExtractCached` (in `extract_cache.go`) adds a bounded FIFO body-hash memo (64 entries / 50k candidates) for collector fetches: unchanged bodies return a fresh copy of the parsed candidates, so `Source`/`Prefer` stamping never leaks between callers. |
| Subscription import | `proxy/subscription.go` (+ `collector.collect_static`) | Parses client-profile documents — Xray/V2Ray JSON (single config or array of configs), sing-box JSON, Clash JSON/YAML `proxies:` — into the same validated `Candidate` shape as share links (VLESS TLS/REALITY, Trojan, Shadowsocks, Hysteria2, TUIC; unsupported protocols/transports skipped). `Extract` checks `ParseSubscription` first; `collector.static_links_file` re-reads a local link/subscription file every cycle as source `static://<path>`. |
| Proxy model | `proxy/model.go` + `proxy/model_url.go` + `proxy/model_parse.go` + `proxy/model_candidate.go` + `proxy/model_proto.go` | `Proxy` + lock-free (`sync/atomic`) health stats: `consecFails`, `okTotal`/`failTotal`, latency EMA, `lastCheck`/`lastOK`, `source`. `Candidate`, `ParseProxyLine` (userinfo on `http`/`https`/`socks5` kept raw percent-encoded as `ProxyMeta.proxyAuth`; `ss://` method+password as `ProxyMeta.ss*`, Hysteria2 `ProxyMeta.hy2*`, TUIC `ProxyMeta.tuic`). `URL()` and `URLLen()` both build through `AppendURL()` (one renderer; the queue writer cannot drift from the displayed/dedup URL). `model_proto.go` holds the cold `ProxyMeta` and its GeoIP/VLESS/trojan/SS/Hysteria2/TUIC/auth accessors plus the share-link query builders. |
| Storage | `proxy/store.go` + `proxy/store_write.go` + `proxy/provenidx.go` | `store.go` is the read side: `LoadSites` (BOM strip, normalize, dedup), `SiteList` (`LoadSiteList`/`Add`/`Remove`/`Render`), `ReadQueue`, `LoadRegexLines`, `readLinesTail`. `store_write.go` is the write side: `SaveSiteList` (`.bak` for the admin editor), `SaveBucketAtomic`, `AppendGood` (cap + atomic newest-half rotation), the debug-proxies writer, and the one atomic writer `writeFileAtomicTo` (temp + fsync + rename, pattern swept by `SweepOrphanTMP`) that every "replace this file" write goes through. `provenidx.go` saves and restores the warm tier (`storage.proven_file`): the queue stores URLs only, so proof of life, latency EMA, source and geo would otherwise die with the process. |
| Candidate Pool | `proxy/pool.go` | Persisted failed candidates with source attribution (`addr\t<source-url>`). Rotating re-probe (`Batch`), `Good()` marks validated entries. Caps at `max_candidates`: the oldest line is evicted to make room (never a newly discovered one), the file is trimmed to the tail on load and periodically compacted so it cannot outgrow the cap. |
| SOCKS5 front | `proxy/socks5_server.go` | Minimal RFC 1928 server (optional RFC 1929 user/pass when `proxy_auth` is set), tunnels each session via `ForwardDialer`, idle-deadline relay. Volume-aware verdict (`relayCount`). |
| TLS | `proxy/tlsutil.go` | Load cert/key from disk or generate ephemeral self-signed; `CertNotAfter` also feeds `/health`'s certificate view. |
| Browser fallback | `proxy/browser.go` | Lazy headless Chromium via playwright (off by default). |
| Admin | `internal/app/admin.go`, `internal/app/adminapi.go`, `internal/app/admin_sources.go`, `internal/app/adminproxies.go`, `internal/app/adminhealth.go`, `internal/app/adminlive.go`, `internal/app/adminws.go`, `internal/app/adminassets.go` (embed of `adminweb/`), `internal/app/adminrate.go` | `mixedListener` (0x16 sniffing, one port for HTTP and HTTPS), `routes`, source/live/site handlers, embedded page, WebSocket `/ws`; mutating routes are token-first, then per-IP rate-limited and body-capped. |
| Alerts | `internal/app/alerts.go` | Optional `[alerts]` webhook: the stats-loop watchdogs (`queue_shrink`, `zero_yield`, `dial_failures`, `empty_queue`, and `reval_doubt` when suspect checks rise without drops) POST a per-kind-cooldown JSON event; sends/failures are `proxy.Stats` counters, never a log of the URL. |
| List service | `internal/app/export.go` | Read-only distribution channel (opt-in via `[export]`): `GET /?count=N&format=txt\|json&schema=…` hands out a random proven-tier sample, rebuilt every `export.refresh_minutes`. Loopback default; no token, no editing. |
| Logging | `internal/app/logfiles.go`, `internal/app/logging.go` | Per-category rotating sinks + `noiseWriter` (drops stdlib TLS-handshake noise, coalesces the goproxy dial-warn flood). `fileLogSink` backstop drops TLS handshake noise. Revalidate `suspect`/`dropped` lines are sampled (5/min each plus a suppressed-count summary) so a large dying pool cannot rotate logs at hundreds of MB. |
| Config | `proxy/config.go` + `proxy/config_defaults.go` | TOML structs, load/validation and per-section `fillDefaults` helpers; `LoadTests` lives in `config.go`. |

## 5. Data lifecycle

```
sites.txt → candidates (10-min seenRecently dedup, each tagged with its
          source URL) → validated → bucket (+ good_proxies.last audit)
          → proxy.lst (atomic rewrite each minute, only when the queue changed)
          → proven.idx (same snapshot: which entries carried proof of life)
          → on restart: ReadQueue → Seed → ApplyProvenIndex (warm tier back in
            seconds, /ready honest immediately) → priority revalidation of the
            old queue while the first collection cycle runs.

ApplyProvenIndex applies records up to two freshness windows old. Entries
inside the window come back proven; the ones between one and two windows come
back stamped but unproven — they cannot make `/ready` lie, but they sort first
in the stale-first revalidation pass, so the restart re-checks them before the
unstamped bulk. A warm tier bigger than one freshness window of revalidation
capacity decays by arithmetic; `warnRevalCapacity` says so at startup instead
of letting it look like upstream rot. The sidecar stores the newest of
`lastCheck` and `lastOK`: a proxy that went green purely from real serving
traffic (common for the audit seed) counts as proof to the picker and must not
be forgotten at restart just because nobody revalidated it in this process.

Startup queue seeds share the candidate channel with fresh collection. They
are paced by `revalidate_seed_rate` and, if the channel stays full for a whole
pacing interval, skipped rather than waited on — `reval_seed_skipped_total`
counts those skips. Losing a seed costs one later periodic pass; blocking the
channel would stop the collector from finding new proxies at all.

Dead proxies leave the queue through three paths:
  - failed revalidation (stale-first, every 15 min; demoted only after
    `demote_after_fails` consecutive failures, never on a cancelled pass)
  - serving-path failure streak (serve_max_fails)
  - capacity eviction (max_proxies, oldest-ish first, reported to subscribers)

Candidates that fail validation go to candidates.lst (with source attribution).
Pool re-probe loop emits up to pool_retry_batch every pool_retry_interval,
respecting channel backpressure (non-blocking emit, logs skips).

The audit trail (`good_proxies.last`) is append-only by nature, so it is the
one file whose growth is not bounded by a save rewrite. It rotates itself at
`storage.good_file_max_lines`, atomically down to its newest half; the startup
seed reads only the newest `revalidate_seed_max` lines through a ring buffer,
never the whole file. Both halves matter: rotation bounds the disk, the
bounded read bounds RSS even for a file left over from a build without the cap.

Sites leave sites.txt by hand (admin page) or by accumulating site_max_fails
fetch failures, which puts them on a site_cooldown. The list is not pruned
automatically — the cooldown is what stops wasted fetches, and deleting a line
is the operator's decision, informed by /api/sources. A source that keeps
fetching successfully but emits nothing is the silent case: it never cools
down and never scores, so the one-minute stats loop names it after
`collector.site_zero_yield_cycles` fetches and exposes the count as
`collector_zero_yield_sources` (a gauge). Visibility only — the fetch order is
left alone.
```

## 6. Admin surface

One port (`server.admin_listen`, `127.0.0.1:9090` by default) answers **both**
HTTP and HTTPS: `mixedListener` reads the first byte of every connection and
wraps it in `tls.Server` when it is `0x16`. That is the fix for a browser
pointed at `https://127.0.0.1:9090/` getting `ERR_SSL_RECORD_TOO_LONG` from a
plaintext listener. `server.admin_token` gates everything except `/health` and
`/ready` (Bearer header or `?token=`); the page shell (`/`) and `/static/*` are
public too — a browser cannot attach a token to a subresource, and they carry
no live data (the token prompt lives in that JS). Without a token a non-loopback
bind logs a loud warning, because the page can edit `sites.txt` and drop
proxies. Token or not, mutating methods also pass `requireSameOrigin`: a
cross-site `Sec-Fetch-Site`/`Origin` is rejected, which closes the drive-by
cross-site POST and DNS-rebinding holes the token cannot cover when it is
unset; curl and scripts send neither header and pass. Mutating methods also
pass `limitMutating`: a 64 KiB `MaxBytesReader` and a per-IP fixed-window budget
(`server.admin_rate_per_minute`, default 60, 429 after the limit). The client IP
comes from `RemoteAddr` only — `X-Forwarded-For` is trivially spoofable and is
deliberately ignored.

| Route | Purpose |
|-------|---------|
| `GET /` | Page with five tabs: live proxies (+ retest/drop), per-source stats (+ cooldown reset), 24h history graphs, `sites.txt` editor, logs tail. Header: `Collect now`, `Shutdown` and metric tiles. |
| `GET /static/admin.css`, `/static/admin.js` | Embedded page assets. Public by design: the browser cannot attach a token to a subresource, and they carry no live data. |
| `GET /health` | Counters + loop heartbeats (last collector cycle / revalidation pass / queue save / list-service rebuild) + gauges (queue, proven, pool, channel depth, goroutines, WS clients) + admin TLS `certificate` view (`days_left`, `expiring_soon`, `expired`) as JSON. |
| `GET /ready` | 200 while the queue has **proven** proxies (`Bucket.ProvenCount`), 503 otherwise. Never on `Len()`: an unverified queue must not report healthy. |
| `GET /api/sources` | One row per tracked source: alive, yield %, emitted, found, cycles, fails, cooldown, last note. |
| `GET /api/proxies?scope=…` | `hot` (curated tail), `served` (carried real traffic), `checked` (validated recently), `all` (whole queue). `&format=text|csv|jsonl`, `&country=US`, `&asn=AS12345`. |
| `GET/POST/DELETE /api/sites` | Read and edit `sites.txt` in place: validated, normalized, atomic write, `.bak` kept, empty list refused. Bulk delete via `DELETE` with `{"urls": [...]}`. |
| `POST /api/proxies/revalidate` | Force revalidation of selected proxies: `{"urls": [...], "keys": [...]}`. |
| `POST /api/proxies/drop` | Remove selected proxies from the live queue immediately: `{"urls": [...]}` → `{"dropped": N, "not_found": [...]}`. |
| `POST /api/shutdown` | Graceful stop: drain listeners, stop workers, final queue save, pool flush. |
| `POST /api/sources/cooldown` | Clear a source's failure cooldown, so the next cycle fetches it in full. |
| `POST /api/collector/wake` | Force a collector cycle now (the same channel the empty-queue watchdog uses). |
| `GET /api/metrics` | `proxy.Stats` counters + per-second rates + gauges; `&format=text` for Prometheus. |
| `GET /api/logs?category=...` | In-memory tail (300 lines per category) of `collector`/`checker`/`serve`/`system` — no SSH needed during an incident. |
| `GET /api/config` | Effective config, reflection-driven, secrets (`*token*`, `*password*`, `*secret*`, `*key_file*`, `*webhook_url*`) redacted. |
| `/debug/pprof/...` | CPU/heap/block/goroutine profiles, behind `admin_token`. |
| `GET /api/stats/history` | 24h stats history (1 sample/min = 1440 points): queue_live, queue_hot, pool_candidates + the per-minute rates. |
| `GET /ws` | WebSocket for live updates. Pushes `{"type":"state"|"update", health, proxies, sources, history}`; bucket changes are coalesced into at most one delta per second. |

Liveness definitions are deliberately explicit because "the proxy list said so"
is not the same as "it works": `hot` is the set the picker actually samples,
`served` means a real client request went through it inside the window,
`checked` means a full validation did, and `all` includes entries that have
never been proven. `Bucket.LiveList` implements the same scopes for code.

## 7. Background loops

| Loop | File | Interval | Purpose |
|------|------|----------|---------|
| `saveLoop` | `internal/app/loops.go` | `storage.save_interval` (1m) | Atomic rewrite of `proxy.lst`, only while the queue is dirty (the dirty flag is set by `Add`/`Remove`). |
| `statsLoop` | `internal/app/loops.go` | 1 min | Log the queue counts **and** the per-second rates (serve, dial-fail, eviction, checks) from `proxy.Stats`. After 2 empty minutes → emergency collector wake. Also watches the queue **trend**: a 25% drop against the size an hour ago (base ≥200) logs one line an hour and bumps `queue_shrink_warnings_total` — the empty-queue alarm only fires at zero, which is far too late. All four watchdog events are also sent through `internal/app/alerts.go` when `[alerts].webhook_url` is set. |
| `PoolReprobeLoop` | `proxy/poolloop.go` | `collector.pool_retry_interval` (3m) | Emit up to `collector.pool_retry_batch` candidates (1000 in the shipped config) from the pool, non-blocking, with an adaptive room check. |
| `RevalidateLoop` | `proxy/revalidate.go` | `storage.revalidate_interval` (15m) | Stale-first revalidation of bucket, capped at `revalidate_max_per_pass` (30k). Skips recently-served (`revalidate_fresh_servers`). |
| `statsRecorder` (admin) | `internal/app/adminapi.go` | 1 min | Ring buffer of 1440 samples (queue counts + rates) for `/api/stats/history`, the 24h graph and the WebSocket state message. |
| `beatTracker` | `internal/app/beats.go` | 5s | Stamps the last time each subsystem made progress, from its counter delta. |
| `startWSNotifier` | `internal/app/adminws.go` | 1 s tick | Coalesced WebSocket delta: bucket-change flags become at most one broadcast per tick, skipped entirely when no client is connected. |
| `exportService.refreshLoop` | `internal/app/export.go` | `export.refresh_minutes` (5m) | Re-randomizes the served list: unranked scan of the proven tier (`LiveListUnranked` scope=checked in the 15m window), shuffle, trim to `export.list_size`. Bumps `export_list_rebuilds_total`, the beat source for `/health`. |

## 8. Candidate Pool persistence

File format: `host:port` or `scheme://host:port` optionally followed by `\t<source-url>`.
The source suffix is metadata only — it restores the candidate's attribution on
re-probe so a late validation still credits the real site instead of a fake
"pool" entry. Lines without the suffix (legacy pool files) load with an empty
source and stay unattributed — honest, unlike inventing one.

`Good()` matches by proxy key regardless of the suffix.

Capacity: the pool holds up to `collector.max_candidates` entries (and
`storage.max_bytes` of file). It rotates instead of going dead at the cap —
the oldest line is evicted to make room for a newly discovered failure, so
the re-probe always works on a mix of recent candidates rather than a frozen
set. The file is append-only while rotating; every `8192` evictions (and on
load, if an older build left the file over the cap) it is rewritten from
memory (temp + fsync + rename) so disk never drifts ahead of RAM. A
deliberately oversized production file (391k lines under a 200k cap) loads
trimmed to its freshest tail instead of refusing every subsequent `Add`.

## 9. VLESS / REALITY details

### 9.1 VLESS handshake packet (client → server)
```
version (1) = 0
uuid (16 bytes)
addon_len (1) = 0, or the protobuf `flow=xtls-rprx-vision`
addons (addon_len bytes)
command (1) = 1 (TCP connect)
port (2 bytes, big endian)
address: type(1) + data (IPv4=1/4B, Domain=2/len+name, IPv6=3/16B)
```
The order is Xray's: addons before the command, and the port before
the address. The data plane (header, response, Vision padding/direct) is
handled by `github.com/sagernet/sing-vmess/vless`; `-tags with_utls` is
required for Vision over the `metacubex/utls` connection.

### 9.2 REALITY handshake
1. uTLS builds a TLS 1.3 ClientHello and its X25519 key share.
2. Shared secret = X25519(client key-share private, pbk_server).
3. auth key = HKDF-SHA256(ikm=shared, salt=ClientHello.random[:20], info="REALITY", len=32).
4. Replace 32-byte `legacy_session_id`: version(4) + Unix seconds BE(4) + sid binary(1..8, zero padded); seal these 16 bytes with AES-GCM, nonce=ClientHello.random[20:32], 16-byte tag, AAD=original ClientHello with session ID cleared. The ciphertext must be copied into `hello.Raw[39:71]` as well as `hello.SessionId`: uTLS sends `Raw`, and only changing `SessionId` leaves the token off the wire.
5. Server verifies token, `sid`, time and SNI, completes TLS 1.3; client verifies REALITY Ed25519 certificate signature `HMAC-SHA512(auth_key, ed25519_public_key)`.
6. VLESS response (version=0 + one-byte addon length + addons) and `xtls-rprx-vision` are handled by `sing-vmess`: padding, `commandPaddingDirect`, direct splice and the TLS buffer drain are part of that implementation. The client advertises `fp`/`sni` and does not emit `spider`/`spiderX` as a data-stream prefix.
`sid` is hexadecimal binary (0..8 bytes). Vision requires a build with `-tags with_utls`; without it, the dialer rejects `flow=xtls-rprx-vision` explicitly.

### 9.3 uTLS fingerprinting
Uses `github.com/metacubex/utls` with `HelloChrome_Auto` (default `fp=chrome`; `firefox`, `safari`, `edge`, `ios`, `android`, `360`, `qq`, `random`, `randomized` supported) to match
real browser TLS fingerprint. REALITY servers validate the fingerprint before
decrypting the ClientHello. `security=none` share links skip uTLS/REALITY and
run the same handshake on raw TCP (`VLESSNoTLS`).

### 9.4 Trojan share links

`parseTrojanURL` (`proxy/extract_share.go`) — raw TCP only (`type=tcp` or
absent; `ws`/`grpc`/`xhttp` and any `reality` transport are rejected at
extraction). The password is kept in URL form so `#`/`@` survive the
round trip, and blanked in bare-IP socket copies so the same host:port from a
plain list is not double-emitted. `security=tls` (default) dials TLS with
SNI-or-host and `InsecureSkipVerify` (self-signed is the norm); `none` is
plaintext. The handshake carries SHA224(password). Credentials ride
Candidate → Proxy → dial → pool/queue, so the same host:port with different
passwords are distinct entries everywhere (bucket dedup is by full URL).

### 9.5 Plain-scheme credentials

Credentials arrive in three shapes: `scheme://user:pass@host:port`, the bare
`user:pass@host:port` export form, and the column form `host:port:user:pass`.
`ParseProxyLine` accepts all three. The scheme and bare forms require a `:` in
the userinfo: `scheme://name@host:port` keeps the socket with its scheme but
anonymous (a mention, not auth), and a bare `name@ip:port` is skipped as an
email/contact line rather than guessed at. The column form is tried only when
the line has no scheme and no `@`, and is deliberately narrow (`SplitN(4)`:
one dotted host, one numeric port, further colons stay inside the password).

`ParseProxyLine` stores the userinfo **raw** (percent-encoding preserved,
never decoded/re-encoded — upstreams distinguish `%2F` from its decoded
form) in `ProxyMeta.proxyAuth`; `Key()+URL()+URLLen()` include it, so
credentials are part of the proxy's identity and the dedup rule above
applies unchanged. The dialer turns it into a Basic `Proxy-Authorization`
header for CONNECT and RFC 1929 for socks5. Socks4 is excluded (no auth in
the protocol).

## 10. GeoIP integration

- Optional: `checker.geoip_db_path = "GeoIP2-City.mmdb"` in config
- On successful validation: `c.geoDB.City(exitIP)` → `Proxy.SetGeoIP(country, "")`
- Admin API: `/api/proxies?country=US&asn=AS12345`
- Export formats include `country` column

## 11. Configuration reference (key tunables)

The Default column is the value in the shipped `config/config.toml`; it is
deliberately tuned for production and is **not** a verbatim copy of
`proxy/config.go:fillDefaults`, which only fills keys the file leaves out
(e.g. `pool_retry_batch`: 1000 here, 20000 in `fillDefaults`).

### `[server]`
| Key | Default | Description |
|-----|---------|-------------|
| `listen` / `listen_https` | `0.0.0.0:8888` / `0.0.0.0:8443` | HTTP/HTTPS proxy ports |
| `proxy_auth` | `[]` | `user:pass` entries accepted by all three forward fronts (HTTP Basic `Proxy-Authorization`; SOCKS5 RFC 1929). Empty = open, with an exposure warning on non-loopback binds |
| `require_proxy_auth` | false | Refuse startup when a forward listener is non-loopback and `proxy_auth` is empty |
| `deny_destinations` | private/bogon CIDRs | Literal-IP/`localhost` tunnel-target ACL (private, loopback, CGNAT, link-local, unique-local); explicit `[]` disables; denies are `destination_denied_total` |
| `max_proxies` | 2,000,000 | Live queue cap |
| `serve_retries` | 3 | Failover attempts per request |
| `serve_max_fails` | 3 | Consecutive failures before eviction |
| `pick_probes` | 8 | Rejection sampling probes per pick |
| `pick_serve_window` | 90s | Recent serving proof window |
| `pick_fresh_window` | 20m | Recent validation proof window |
| `serve_total_timeout` | 25s | Total budget per request |
| `serve_connect_probe` | 3s | CONNECT first-byte deadline |
| `serve_response_probe` | 3s | HTTP first-byte deadline |
| `serve_sniff_timeout` | 3s | Budget for block-page body sniffing on small 200s |
| `serve_require_proven` | false | Fail-closed serving: pick only proven tiers, `ErrNoProven` otherwise |
| `serve_pin_by` | `conn` | Stickiness key: `conn` = client TCP connection, `client` = client host (one exit IP per machine across parallel browser connections) |
| `serve_pin_ttl` / `serve_pin_max` | `10m` / 100000 | Pin idle TTL and table cap |
| `admin_listen` | `127.0.0.1:9090` | Admin UI (empty = disabled) |
| `admin_rate_per_minute` | 60 | Per-IP fixed-window budget for mutating admin routes (429 + `Retry-After` when exceeded; token check runs first) |

### `[socks5]`
| Key | Default | Description |
|-----|---------|-------------|
| `enabled` | true | Local SOCKS5 front-end |
| `listen` | `0.0.0.0:1080` | SOCKS5 listener |
| `dial_timeout` | 120s | Tunnel dial budget |
| `idle_timeout` | 5m | Idle relay deadline |

### `[checker]`
| Key | Default | Description |
|-----|---------|-------------|
| `workers` | 600 | Parallel validation workers |
| `channel_size` | 10,000 | Candidate channel buffer |
| `tcp_timeout` | 34s | TCP pre-dial timeout (one pre-dial per **candidate**, not per protocol; skipped for UDP/QUIC `hy2`/`tuic`) |
| `connect_timeout` | 30s | TLS handshake / proxy dial timeout |
| `response_timeout` | 60s | HTTP response timeout |
| `total_timeout` | 60s | Per-**attempt** ceiling: one protocol attempt may spend this much |
| `check_budget` | 90s | Whole-**candidate** ceiling: pre-dial + every attempt together (0 = disabled, per-attempt clock only) |
| `probe_order` | `["http","socks5","socks4","https"]` | Protocol probe order |
| `require_stable_exit` | true | Reject rotating exit IPs |
| `e2e_probe` | true | End-to-end tunnel test |
| `tls_probe_host` | `api.ipify.org:443` | Exit-honesty probe target (`"off"` disables): after a pass, verify the chain the exit presents for this host against the system roots; evidence only — the picker ranks honest > unknown > forged, nothing is dropped |
| `proven_latency_max` | 0 (off) | Mark a validation whose IP stage exceeded this (`#proven_latency_max` in config to enable); `freshnessRank` demotes it out of the hot fresh tier |
| `geoip_db_path` | "" | Path to MaxMind GeoIP2-City.mmdb |

### `[collector]`
| Key | Default | Description |
|-----|---------|-------------|
| `fetch_workers` | 10 | Parallel site fetches |
| `fetch_retries` | 5 | Retry via live proxies on failure |
| `http_timeout` | 45s | Site fetch timeout |
| `cycle_sleep` | 25m | Pause between collection cycles |
| `max_sites_per_cycle` | 60 | Sources fetched per cycle (priority order) |
| `max_candidates_per_site` | 1000 | Cap per source per cycle |
| `pool_retry_batch` | 1000 | Pool re-probe batch size |
| `pool_retry_interval` | 3m | Pool re-probe interval |
| `site_zero_yield_cycles` | 3 | Fetches after which a source with `Total == 0` and no cooldown is reported by the stats loop and counted in `collector_zero_yield_sources` (visibility only; scoring already deprioritises it) |
| `use_browser` | false | Playwright fallback (off by default) |
| `static_links_file` | `""` | Local file of share links or a subscription document (Xray/sing-box JSON, Clash YAML) re-read every cycle as source `static://<path>` |

### `[storage]`
| Key | Default | Description |
|-----|---------|-------------|
| `queue_file` | `proxy.lst` | Live queue persistence |
| `good_file` | `good_proxies.last` | Append-only audit of all accepted proxies |
| `good_file_max_lines` | 50000 | Audit file cap. At the cap it is rewritten atomically to its newest half; startup seeds only the newest `revalidate_seed_max` lines, so a huge file from an older build cannot decide RSS |
| `proven_file` | `data/proven.idx` | Warm-tier sidecar: per-entry proof of life, latency, source and geo, so a restart keeps `/ready` honest instead of reloading a queue where nothing is proven (see §5) |
| `candidates_file` | `candidates.lst` | Failed candidates pool |
| `save_interval` | 1m | Queue save interval |
| `revalidate_interval` | 15m | Full revalidation interval |
| `revalidate_fresh_servers` | 15m | Skip recently-served in revalidation |
| `revalidate_max_per_pass` | 30000 | Budget per revalidation pass |
| `demote_after_fails` | 2 | Consecutive failed revalidations before an entry is removed (1 = drop on the first failure). A single failed pass is usually the wire; a cancelled pass is never a verdict |
| `revalidate_seed_rate` | 200/s | Startup re-seed drain rate into the checker (`RevalidateSeeded`); a full channel for one interval skips the seed (`reval_seed_skipped_total`) |
| `revalidate_seed_max` | 5000 | Cap on seeded proxies re-checked at startup |

### `[logging]`
| Key | Default | Description |
|-----|---------|-------------|
| `dir` | `data/logs` | Per-category rotating logs (`collector`/`checker`/`serve`/`system`); everything also mirrors to stderr |
| `max_bytes` | 33,554,432 | Rotate a category file once it exceeds this size |
| `keep` | 5 | Rotated generations per category (`.log.1` newest) |

### `[alerts]`
| Key | Default | Description |
|-----|---------|-------------|
| `webhook_url` | "" | Optional http(s) endpoint for watchdog events; empty = log-only. Redacted in `/api/config` and never logged (it may carry a token). |
| `webhook_cooldown` | 15m | Minimum interval **per event kind**, so one incident does not flood the receiver. |
| `webhook_timeout` | 5s | HTTP client timeout for a single POST. |

### `[export]`
| Key | Default | Description |
|-----|---------|-------------|
| `enabled` | true | List distribution service (off unless the section says so) |
| `listen` | `127.0.0.1:8899` | Read-only list endpoint; non-loopback is allowed but shouted about at startup |
| `refresh_minutes` | 5 | Rebuild the served list every n minutes |
| `list_size` | 1000 | Sample size == max proxies per request |

`GET /?schema=http|https|socks4|socks5|vless|trojan|ss|hy2|tuic` filters the snapshot before
`count` is applied; unknown values get 400. Filters compose with `format`, and
the served list stays a stale-by-design random sample (no country/latency
filtering — that is the admin's job).

## 12. Files on disk (do not delete)

| File | Purpose |
|------|---------|
| `data/proxy.lst` | Live queue (atomic rewrite every minute) |
| `data/good_proxies.last` | Audit of every accepted proxy, capped at `storage.good_file_max_lines` (rewritten to its newest half at the cap; startup seeds only the tail) |
| `data/proven.idx` | Warm-tier sidecar (`storage.proven_file`): key, last validation/serve stamps, latency EMA, source, country, ASN. Written with the queue save, read once at startup; deleting it costs one cold start |
| `data/candidates.lst` | Failed candidates pool (survives restart) |
| `config/sites.txt` | Curated source list (admin-editable, auto-reload) |
| `config/sites.txt.bak` | Previous version (admin edits) |
| `config/regexp.txt` | Extraction regexes (1-2 capture groups) |
| `config/checkers.toml` | Content test templates |
| `config/config.toml` | Main configuration |
| `data/logs/*.log` | Per-category rotating logs (collector, checker, serve, system) |
| `data/logs/*.log.1..5` | Rotated generations |
| `data/debug_proxies.txt` | Last N freshly validated proxies (for direct testing) |

---

*Document maintained alongside code. Update when architecture changes.*