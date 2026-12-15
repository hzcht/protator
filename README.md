# Protator — transit proxy collector

Protator scrapes public proxy lists, validates every candidate (anonymity + content check), keeps a persistent queue of live proxies on disk, and serves clients as a **rotating forward proxy**: each client connection is pinned to a healthy proxy chosen by the tiered picker, with transparent failover. Pinning is per TCP connection by default (`serve_pin_by = "conn"`); `X-Sticky-Session` pins across connections, and a new connection draws a new upstream.

## Quickstart

```powershell
# Vision (xtls-rprx-vision) needs the uTLS adapter; VLESS/REALITY without
# Vision works without the tag.
go run -tags with_utls ./main -config config/config.toml
```

The working directory must be the repo root — all config and data paths are relative. The binary logs a warning if it starts in a subdirectory of a git checkout (the old `main/` duplicate layout).
By default the console and log files get startup, listener, one-minute stats, warning/error and shutdown lines. Add `-debug` (or `.\main\start.ps1 -Debug`) for per-site collector, per-candidate checker and per-dial serving lines.
On start you will see `all listeners ready: http=... https=... socks5=... (queue=N)`.

## Listeners (defaults)

| Protocol | Address        | Notes                                            |
|----------|----------------|--------------------------------------------------|
| HTTP     | `0.0.0.0:8888` | Plain-HTTP + HTTPS via CONNECT                   |
| HTTPS    | `0.0.0.0:8443` | TLS front-end; self-signed cert auto-generated unless `tls_cert_file`/`tls_key_file` are set |
| SOCKS5   | `0.0.0.0:1080` | RFC 1928 CONNECT only, no auth                   |
| Admin    | `127.0.0.1:9090`| UI + `/health` + `/ready` + JSON API + WebSocket `/ws`. One port answers both HTTP and HTTPS. Optional `server.admin_token`; without it the page is open, so keep the bind loopback. |
| List svc | `127.0.0.1:8899`| Read-only distribution channel (`[export]`, on in the shipped config): `GET /?count=N&format=txt\|json&schema=socks5` returns proven proxies with protocol and port; the served list is a random sample rebuilt every `export.refresh_minutes`. |

Point any scraper at one of the first three as its proxy. By default each client TCP connection keeps one upstream (so keep-alive requests from that connection share an exit IP) until it has been idle for `serve_pin_ttl = 10m`; a new connection draws a fresh pick. Send `X-Sticky-Session: <id>` (or `X-Proxy-Session`) to pin across connections — the header is stripped before forwarding. Dead upstreams are retried transparently and evicted.

The forward fronts are open by default, and the daemon logs a loud warning when any of them binds a non-loopback address without `server.proxy_auth`; set `require_proxy_auth = true` to turn that misconfiguration into a startup error. `server.proxy_auth = ["user:pass"]` enables HTTP Basic auth (`Proxy-Authorization`) on HTTP/HTTPS/CONNECT and RFC 1929 username/password on SOCKS5 (failures are counted as `front_auth_failures_total`). `server.deny_destinations` blocks tunnel targets by literal IP/CIDR and `localhost` (defaults to the private/bogon ranges; explicit `[]` disables the ACL; refuses are counted as `destination_denied_total`).

Consumers who want the proxy list itself (not a proxy to route through) use the list service:

```sh
curl "http://127.0.0.1:8899/?count=50"                # txt: scheme://host:port per line
curl "http://127.0.0.1:8899/?count=50&format=json"    # json: [{"url","schema","host","port"}, ...]
curl "http://127.0.0.1:8899/?schema=socks5&count=10"  # optional schema filter (http/https/socks4/socks5/vless/trojan/ss/hy2/tuic)
```

## Admin page

Open `http://127.0.0.1:9090/` (or `https://127.0.0.1:9090/` — the same port) for five tabs:

- **Live proxies** — the four honest definitions of "alive": `hot` (the curated tail the picker samples), `served` (carried real client traffic in the last 15 min), `checked` (validated in the window), `all` (whole queue, unproven included). Filter by `?country=US&asn=AS12345`. `&format=text|csv|jsonl` downloads the chosen scope. Copy `curl`/`wget` command via the button (LMB/RMB), or **Retest shown** to re-check up to 500 of them through the full validator right now; **drop** removes a single proxy from the queue immediately.
- **Sources** — per-source telemetry from `sites.txt`: how many candidates it produced, how many are still alive, yield, failures, cooldown. Bulk delete via checkboxes, and **retry now** to clear a source's failure cooldown immediately.
- **24h history** — one sample per minute: queue sizes plus the per-minute request/check/dial-failure rates. A queue that stays flat while the dial-failure rate climbs is a system dying; only the rates say so.
- **sites.txt** — add/remove sources from the browser. Edits are validated, normalized, written atomically with a `.bak`, and picked up on the next collector cycle (no restart).
- **Logs** — a tail of the rotating per-category logs (`collector`/`checker`/`serve`/`system`) from the browser; during an incident this keeps you out of the shell.
- **Collect now** (header) forces a collector cycle immediately instead of waiting out `cycle_sleep`; **Shutdown** (header) performs the graceful stop (drain + save).

The header tiles are the counters a supervisor would watch: `proven` (the
tier `/ready` actually tests) rather than `live`.

## Highlights

- **Subscription import and static upstreams** — besides HTML/text lists and share links, the extractor understands client-config subscription documents: Xray/V2Ray JSON (including arrays of per-device configs like a `vpn.json`), sing-box JSON and Clash JSON/YAML `proxies:` lists. Outbounds for VLESS (TLS/REALITY), Trojan, Shadowsocks, Hysteria2 and TUIC become normal validated candidates; unsupported protocols/transports are skipped rather than guessed. `collector.static_links_file` re-reads a local file (share links or any of those subscription formats) every cycle with source `static://<path>`, so private upstreams need no network scrape.
- **Forward-front access control** — optional `server.proxy_auth` for HTTP/HTTPS and SOCKS5, an exposure warning (or hard error with `require_proxy_auth`) on non-loopback open fronts, and `server.deny_destinations` CIDR ACL for tunnel targets.
- **Deploy artifacts** — `deploy/protator.service` (systemd, hardened, writes limited to `data/` and `config/`) and `deploy/deploy.sh` (build, atomic binary replace, config check, restart, optional `/ready` probe).
- **VLESS + REALITY support** — full VLESS protocol with REALITY handshake (x25519 + HKDF-SHA256), uTLS fingerprinting, and `xtls-rprx-vision` via `sing-vmess` (build with `-tags with_utls`). Config via `vless://uuid@host:port?flow=...&sni=...&pbk=...&sid=...`; `security=none` (plaintext, no uTLS) supported too. Invalid UUID/flow/pbk/sid/fp combinations are rejected during extraction instead of consuming a check.
- **Hysteria2 support** — `hy2://` / `hysteria2://` share links parsed, validated, served and persisted end to end over UDP/QUIC + HTTP/3 auth. Supports `auth`, `sni`/`peer`, `insecure`, no-auth servers, and per-stream TCP targets; Salamander obfuscation, port hopping, `pinSHA256`, and UDP relay are rejected. The checker skips TCP pre-dial because Hysteria2 is UDP. QUIC clients are shared per proxy and released on idle/shutdown.
- **TUIC v5 support** — `tuic://uuid:password@host:port` share links parsed, validated, served and persisted end to end over UDP/QUIC with TLS keying-material auth. Supports `version=5`, `sni`, `alpn`, `insecure`, `congestion_control=cubic|new_reno|bbr`, `udp_relay_mode`, `zero_rtt`, and `heartbeat`; ordinary TCP targets are used. UDP relay and invalid options are not accepted. The checker skips TCP pre-dial; QUIC clients are cached per proxy.
- **Trojan support** — `trojan://password@host:port` share lists parsed, validated, served and persisted end to end (raw TCP only; TLS with SNI or plaintext; same host:port with different passwords are distinct entries). Same pipeline as VLESS: credentials ride extraction → check → dial → pool/queue.
- **Shadowsocks support** — `ss://` share links parsed, validated, served and persisted end to end. Supported: legacy AEAD (`aes-128-gcm`, `aes-256-gcm`, `chacha20-ietf-poly1305`) and SS2022 (`2022-blake3-aes-128-gcm`, `2022-blake3-aes-256-gcm`, `2022-blake3-chacha20-poly1305`). SIP002 and legacy whole-URL base64 forms; plugins, `rc4-md5`, stream ciphers and UDP relay are rejected at extraction. Same-identity rules as trojan/VLESS: different keys on one host:port are distinct entries.
- **Credentialed proxies** — `user:pass@host:port` and `host:port:user:pass` validate and connect for `http`/`https` (Basic `Proxy-Authorization` in the CONNECT handshake) and `socks5` (RFC 1929). The userinfo is kept raw percent-encoded and is part of the proxy's identity: same host:port with different credentials are distinct entries. A userinfo without `:` is a mention, not auth (`name@host:port` stays anonymous). Column exports emit the anonymous candidate too, so stale credentials do not hide a working socket. Socks4 stays out (the protocol has no auth).
- **GeoIP integration** — optional MaxMind GeoIP2-City.mmdb (`geoip_db_path` in config). Validated proxies get country/ASN attached; admin filters by `?country=US&asn=AS12345`.
- **WebSocket live updates** — `/ws` pushes health/proxy/source updates instantly; the UI polls only as a 30 s fallback.
- **Sticky sessions** — per-connection upstream pinning by default (`serve_pin_by = "conn"`, `serve_pin_ttl = 10m`); `serve_pin_by = "client"` shares one exit IP across a host's parallel connections, and `X-Sticky-Session`/`X-Proxy-Session` pins across connections. Pinned proxies are remapped on death (`pin_hits_total`/`pin_remaps_total`).
- **Admin enhancements** — CSV/JSONL export, bulk source delete, force revalidate selected proxies, per-proxy **drop** from the queue, logs viewer tab, Shutdown button, copy curl/wget button, 24h stats history (`/api/stats/history` + graphs).
- **Fail-closed serving** — `serve_require_proven = true` refuses to pick unvalidated proxies (`/ready`-style proven tiers only): a 502 to the client instead of "maybe".
- **VLESS in candidate pool** — source attribution preserved via `addr\t<source-url>` suffix in `candidates.lst`.
- **SOCKS verdict by volume** — only sessions with downstream bytes earn `MarkServeOK`; client→silence is charged; nobody-spoke is neutral.
- **Supervised pipeline** — the validation workers run under a supervisor that restarts any that exit, every bare goroutine recovers panics into counters, and no listener calls `log.Fatalf` after bind (an accept failure no longer costs the unsaved queue).
- **Telemetry everywhere** — `proxy/stats.go` counters for serving (requests, dial failures, evictions, block pages, bytes), checker throughput, collector cycles and revalidation, credentialed-candidate funnel, fail-closed shadow rejects, webhook sends/failures and admin 429s, exposed on `/api/metrics` (JSON or Prometheus text) and as rates on the 1-minute `queue:` log line.
- **Watchdog webhooks** — `[alerts].webhook_url` turns the four queue/dial watchdogs into JSON POSTs with a per-kind cooldown; the URL is redacted in `/api/config` and never logged.
- **Hardened admin mutations** — token first, then a per-IP rate limit (`server.admin_rate_per_minute`, default 60) and a 64 KiB body cap; `/health` also reports admin TLS certificate expiry.
- **Operator actions in the page** — retest selected proxies, clear a source's cooldown, force a collector cycle, and read the per-category log tail without SSH.

## How it works (short)

1. **Collect** — `sites.txt` URLs are fetched (direct → retry via live proxies → headless-browser fallback), proxies extracted by universal patterns + `regexp.txt` + built-in spys.one JS-XOR decoder + a `document.write` interpreter for lists that are assembled in the browser (ProxyNova, GeoNode). Sources are walked in telemetry order and capped per site and per cycle.
2. **Validate** — fast TCP pre-dial, bogon filter, anonymity check (egress IP ≠ ours, raced across self-IP services), content check against `checkers.toml` templates, CONNECT-capability required for http/https. VLESS validated via uTLS + REALITY + `sing-vmess` (Vision requires `-tags with_utls`), trojan via its password handshake, Shadowsocks via its AEAD stream, Hysteria2/TUIC via UDP/QUIC (TCP pre-dial skipped); GeoIP lookup on success.
3. **Queue** — live proxies live in memory and in `proxy.lst` (saved every minute, revalidated every 15 min stale-first, re-seeded on restart). Failed candidates persist in `candidates.lst` with source attribution, re-probed every 3m.
4. **Serve** — tiered pick: the curated hot tail first, then everything with a recent proof of life, then the raw queue as a last resort; inside a tier, fewest failures → lowest latency → least loaded. Per-dial failover, passive health feedback from real traffic. VLESS dials via uTLS/REALITY plus `sing-vmess`; Hysteria2/TUIC reuse one cached QUIC client per proxy.

Details: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md). Developer guide: [docs/DEVELOPER.md](docs/DEVELOPER.md).

## Files

| File | Purpose |
|------|---------|
| `config/config.toml` | All tunables (timeouts, workers, retries, thresholds); the shipped values are tuned, and `proxy/config.go:fillDefaults` only fills keys the file leaves out. |
| `config/checkers.toml` | Test servers + expected-answer templates (`[[tests]]` with `url`, `must_contain`). |
| `config/sites.txt` | Proxy-list sources (raw lists, HTML tables, github blob URLs auto-converted to raw). Curated by measurement: only sources that actually produced candidates. |
| `config/sites_legacy.txt` | The pre-curation 87 MB list, kept as history. Not fed to the collector. |
| `config/regexp.txt` | Extra extraction regexes (1–2 capture groups: ip+port, either order). See `docs/REGEX.md`. |
| `data/proxy.lst` | Persisted live queue (rewritten atomically every minute, only when changed). |
| `data/proven.idx` | Warm-tier sidecar: which entries carried proof of life, restored on restart so `/ready` is honest immediately. |
| `data/good_proxies.last` | Audit log of accepted proxies, capped at `storage.good_file_max_lines` (50k) and rotated atomically to its newest half. |
| `data/candidates.lst` | Failed candidates pool with source attribution (`addr\t<source-url>`). |
| `data/debug_proxies.txt` | Last N freshly validated proxies (`debug_proxies_max`, default 50), one URL per line. |
| `data/logs/` | Rotating per-category logs: `collector`, `checker`, `serve`, `system`. |
| `data/GeoIP2-City.mmdb` | Optional MaxMind GeoIP2 database for country/ASN lookup. |

## Verify

```powershell
go build ./...
go vet ./...
go test ./... -count=1
go test -tags with_utls ./... -count=1   # Vision over uTLS
```

`third_party/hysteria` is a pinned v2.14.0 copy with the advisory's length
limits; the root `go.mod` replaces the upstream module with it so
`govulncheck` audits the source that is actually built.

`proxy/pipeline_test.go` runs the full loop (fake list site → candidate → validation through an in-test CONNECT proxy → queue → disk round-trip) without internet.
`proxy/pick_bench_test.go` benchmarks the hot paths (pick, live page, queue save, pool add, pin set) — run them after touching any of those.

## Documentation

- [Architecture](docs/ARCHITECTURE.md) — system design, data flow, component map
- [Developer Guide](docs/DEVELOPER.md) — contributing, testing, debugging, adding protocols
- [Extractor & regexes](docs/REGEX.md) — what the collector can read and how to add a pattern
- [Operator manual](main/OPS.md) — Russian runbook: ports, start/stop, config walkthrough, failure modes
- [Changelog](CHANGELOG.md) — what changed, by release