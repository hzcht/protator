# Protator — transit proxy collector

[![CI](https://github.com/hzcht/protator/actions/workflows/ci.yml/badge.svg)](https://github.com/hzcht/protator/actions/workflows/ci.yml)
[![Latest release](https://img.shields.io/github/v/release/hzcht/protator)](https://github.com/hzcht/protator/releases)
[![Go version](https://img.shields.io/github/go-mod/go-version/hzcht/protator)](go.mod)
[![Go Report Card](https://goreportcard.com/badge/github.com/hzcht/protator)](https://goreportcard.com/report/github.com/hzcht/protator)
[![License](https://img.shields.io/github/license/hzcht/protator)](LICENSE)
[![Docker image](https://img.shields.io/badge/ghcr.io-hzcht%2Fprotator-2496ED?logo=docker&logoColor=white)](https://github.com/hzcht/protator/pkgs/container/protator)
[![Security policy](https://img.shields.io/badge/security-policy-2ea44f?logo=github&logoColor=white)](SECURITY.md)
[![Go Reference](https://pkg.go.dev/badge/github.com/hzcht/protator/proxy.svg)](https://pkg.go.dev/github.com/hzcht/protator/proxy)
[![Coverage](https://img.shields.io/codecov/c/github/hzcht/protator)](https://app.codecov.io/gh/hzcht/protator)
[![Live proxies](https://img.shields.io/badge/dynamic/json?url=https%3A%2F%2Fraw.githubusercontent.com%2Fhzcht%2Fprotator%2Fproxies%2Fstats.json&query=%24.total&label=live%20proxies&color=brightgreen)](https://github.com/hzcht/protator/tree/proxies)

[Русская версия](README.ru.md)

Protator keeps a **stable rotating proxy channel** end to end: it collects public proxy lists and subscriptions, validates every candidate, continuously controls the live pool, and serves it to clients as HTTP, HTTPS/CONNECT and SOCKS5 forward proxies. Each client connection stays pinned to one upstream until it goes idle; `X-Sticky-Session` pins across connections, failed dials retry through another proxy, and dead entries are evicted.

![Protator admin dashboard](docs/assets/dashboard.gif)

```mermaid
flowchart LR
    subgraph CHANNEL["Stable proxy channel"]
        S["1. Collect<br/>sites.txt, subscriptions,<br/>regexp, JS/static pages"]
        V["2. Validate<br/>TCP pre-dial, IP/anonymity/leak,<br/>content, TLS honesty, GeoIP"]
        C["3. Control<br/>hot/proven tiers, revalidation,<br/>SLO intake, health eviction"]
        D["4. Provide access<br/>HTTP, HTTPS/CONNECT, SOCKS5,<br/>sticky pinning, failover"]
        S --> V --> C --> D
    end
    C --> OPS["Admin UI · API · WebSocket · metrics · /health"]
    C --> EXP["Export / stable gate"]
    D --> CLIENTS["Clients → target"]
```

## Contents

- [Quickstart](#quickstart) · [Listeners](#listeners-defaults) · [Admin page](#admin-page) · [Supported upstreams](#supported-upstreams) · [How it works](#how-it-works) · [Security](#security) · [Public list publishing](#public-list-publishing-optional) · [Limitations](#limitations) · [Files](#files) · [Build and test](#build-and-test) · [Documentation](#documentation)

## Quickstart

### Install the release binary (recommended, Linux/macOS)

```bash
curl -fsSL https://raw.githubusercontent.com/hzcht/protator/master/scripts/install.sh | bash
protator -check && protator
```

The script resolves the latest stable GitHub release, downloads the matching asset and verifies it against `SHA256SUMS`. The binary is self-contained: `config.toml`, `sites.txt`, `regexp.txt` and `checkers.toml` are embedded and used when the default `config/*` files are absent, so it runs from any empty directory (state is created under `./data`). Put custom files in `./config` or pass `-config path` to override the defaults.

### Go install

```bash
# pinned to the current release candidate until v0.5.0 is published (then @latest works):
go install github.com/hzcht/protator/cmd/protator@v0.5.0-rc.3
```

### From source

```bash
go run -tags with_utls ./cmd/protator -config config/config.toml
```

- `-tags with_utls` enables VLESS Vision (`xtls-rprx-vision`); without the tag, VLESS/REALITY is built without Vision.
- `-debug` enables per-site, per-candidate and per-dial log lines (also `scripts\start.ps1 -Debug`).
- `-check` validates the config and required files without starting listeners.
- `-version` prints `X.Y.Z (commit, date[, dirty])`; `/health` exposes the same identity as `version`, `commit`, `build_date` and `dirty`.
- On startup the log prints `all listeners ready: http=... https=... socks5=... (queue=N)`.
- Operator scripts on Windows: `scripts/start.ps1`, `scripts/stop.ps1`; PowerShell and bash gates are equivalent.

### Docker

```bash
docker run --rm -p 127.0.0.1:8888:8888 -p 127.0.0.1:1080:1080 -p 127.0.0.1:9090:9090 \
  -e PROTATOR_HTTP_LISTEN=0.0.0.0:8888 \
  -e PROTATOR_SOCKS5_LISTEN=0.0.0.0:1080 \
  -e PROTATOR_ADMIN_LISTEN=0.0.0.0:9090 \
  -e PROTATOR_PROXY_AUTH=user:pass \
  -e PROTATOR_ADMIN_TOKEN=change-me \
  -v protator-data:/app/data \
  ghcr.io/hzcht/protator:latest
```

Or with the bundled compose file: copy `deploy/docker-compose.yml`, create `.env` with `PROTATOR_PROXY_AUTH=user:pass` and `PROTATOR_ADMIN_TOKEN=change-me`, and run `docker compose up -d`.

Images are published to GHCR for `linux/amd64`, `linux/arm64` and `linux/arm/v7`, without a browser/Playwright (`use_browser` stays off). The narrow env override set is `PROTATOR_HTTP_LISTEN`, `PROTATOR_HTTPS_LISTEN`, `PROTATOR_SOCKS5_LISTEN`, `PROTATOR_ADMIN_LISTEN`, `PROTATOR_EXPORT_LISTEN`, `PROTATOR_PROXY_AUTH` (comma-separated `user:pass`), `PROTATOR_ADMIN_TOKEN`, `PROTATOR_GEOIP_DB` and `PROTATOR_GEOIP_ASN_DB`; everything else stays in `config/config.toml`. Mount GeoIP databases at `/geoip` and point the two GeoIP env vars at them to enable country/ASN filters; state lives in `/app/data`.

### Go API

The `proxy` package is importable for single proxies and validation without running the daemon (also see [`examples/validate/main.go`](examples/validate/main.go)):

```go
ctx := context.Background()
for _, res := range proxy.Validate(ctx, nil, []string{"http://user:pass@proxy.example:8080"}) {
	if res.Err == nil {
		fmt.Println("OK", res.Proxy.Schema, res.Proxy.Host, res.Proxy.Port)
	}
}
conn, err := proxy.DialThrough(ctx, "socks5://203.0.113.10:1080", "tcp", "example.com:443")
```

`proxy.Validate` accepts URLs, `host:port` or supported share links (with `cfg == nil` using the embedded defaults); `proxy.DialThrough` opens a single tunnel through any supported upstream scheme. See [`pkg.go.dev/github.com/hzcht/protator/proxy`](https://pkg.go.dev/github.com/hzcht/protator/proxy) for the full reference.

## Listeners (defaults)

| Protocol | Address | Notes |
|---|---|---|
| HTTP | `127.0.0.1:8888` | Plain HTTP and HTTPS via CONNECT |
| HTTPS | `127.0.0.1:8443` | TLS front; a self-signed certificate is generated at startup unless `tls_cert_file`/`tls_key_file` are set |
| SOCKS5 | `127.0.0.1:1080` | CONNECT and UDP ASSOCIATE per RFC 1928 (UDP relay goes through a live SOCKS5 upstream); optional RFC 1929 auth |
| Admin | `127.0.0.1:9090` | UI, `/health`, `/ready`, JSON API, WebSocket `/ws`; one port serves both HTTP and HTTPS |
| List service | `127.0.0.1:8899` | Read-only `[export]` endpoint: `GET /?count=N&format=txt\|json\|singbox\|clash\|xray\|v2rayn&schema=socks5&stable=1` |

All forward fronts listen on loopback by default, and the shipped `config/config.toml` sets `server.require_proxy_auth = true`: an unauthenticated listener on a non-loopback address is a startup error. To serve other hosts, bind `0.0.0.0` explicitly and set `server.proxy_auth = ["user:pass"]` (HTTP Basic `Proxy-Authorization` on HTTP/HTTPS/CONNECT, RFC 1929 on SOCKS5). With `require_proxy_auth = false` and no auth, a non-loopback bind only logs a warning.

`server.deny_destinations` (default: private/bogon CIDRs) refuses tunnel targets by literal IP/CIDR and `localhost`; an explicit empty list disables the ACL.

`server.serve_countries` restricts serving picks to proxies whose GeoIP exit country is in the list (for example `["NL", "DE"]`), and `server.serve_asns` does the same by exit ASN (`["AS24940"]`, bare numbers accepted); both lists are combined with AND and an empty list allows any value. `server.chain_proxy` tunnels service connections through one fixed http/https/socks5 proxy first (`client -> protator -> chain_proxy -> pool proxy -> target`). `server.smoke_interval` (default 6 h) sends a tiny request through each local HTTP/HTTPS/SOCKS5 front at that interval (`server.smoke_url`; `"off"` disables it) so serving-path metrics do not go stale on a quiet deployment.

Values for `GET /?schema=...`: `http`, `https`, `socks4`, `socks5`, `vless`, `trojan`, `ss`, `vmess`, `hy2` (`hysteria2` is an alias), `tuic`. Optional `country=DE` and `asn=AS64500` filters narrow the snapshot rows (same GeoIP fields the admin list shows).

`?stable=1` switches from the random proven sample to the curated stable slice (`export.stable_size`, default 12): encrypted protocols only (`vless`, `trojan`, `ss`, `vmess`, `hy2`, `tuic`), at least two successful proofs, no revalidation or serving failure streak, not slow, not forged TLS, fresh within 30 minutes, and no plaintext, no-TLS, unencrypted (`vmess` `none`/`zero`) or insecure Hysteria2/TUIC. It is ranked by proof count, then latency, then freshness.

`format=singbox` (requires `stable=1`) returns an array of sing-box outbound objects with stable credential-free `pt-<10 hex>` tags. `format=clash` returns a Clash/Mihomo `proxies:` YAML fragment (also directly usable as a proxy-provider payload), `format=xray` returns Xray-core JSON (`{"outbounds":[...]}`, Hysteria2/TUIC skipped), and `format=v2rayn` returns a base64 subscription of share links. All formats carry credentials, so the endpoint stays on loopback by default. List responses support `HEAD`, gzip (`Accept-Encoding: gzip`), `ETag`/`If-None-Match` and `Last-Modified`/`If-Modified-Since` (`304`), and subscription headers `profile-update-interval`, base64 `profile-title`, and `Content-Disposition`.

`export.token`, when set, requires `Authorization: Bearer <token>` or `?token=<token>` on every export request (list and PAC); it is redacted from `/api/config`. Empty keeps the endpoint open (loopback default). `export.rate_limit_per_min` caps export requests per client IP per minute (0 = unlimited; 429 with `Retry-After`, counted in `export_rate_limited_total`). `export.cors_origins` is an explicit origin allowlist for browser consumers (empty = no CORS headers; `*` is not a wildcard; preflight `OPTIONS` answers 204 for allowed origins). `GET /proxy.pac` returns a proxy auto-config script (`PROXY <host:port>; DIRECT`) for the forward HTTP proxy; `export.pac_proxy` sets the advertised address explicitly, otherwise it is derived from `server.listen` and the request host name. `deploy/grafana-dashboard.json` is a ready Grafana dashboard for `deploy/prometheus.yml`.

`deploy/gate/` contains the isolated home-gate consumer for that endpoint. `protator-gate-sync.timer` runs `protator-gate-sync.py` 30 s after boot and every 2 minutes; the script polls the loopback export, renders a dedicated sing-box config and a separate subscription file, and never touches the main home sing-box/Xray configs or the main subscription. If the stable list is transiently empty (for example, during a protator restart), the script keeps the last active gate config and reports `state=hold` instead of failing closed; fail-closed still applies when no prior active config exists. The export snapshot is rebuilt every `export.refresh_minutes` (default 5 min); `protator-gate.service` restarts only when the rendered config changes, and a failed fetch, validation or restart keeps or rolls back the previous config.

## Admin page

Open `http://127.0.0.1:9090/` (or `https://` on the same port). With `server.admin_token` set, the API, WebSocket and pprof require a Bearer header or `?token=`; only `/`, `/static/*`, `/health` and `/ready` remain open.

- **Live proxies** — scopes: `hot` (curated tail of recently proven proxies that the picker samples first), `served` (carried client traffic recently), `checked` (validated recently), `all` (the whole queue). Filter by `?country=US&asn=AS12345`; download as `text`, `csv` or `jsonl`; retest selected rows or drop one from the queue.
- **Sources** — per-source yield, live count, failures, next-due schedule and cooldown from `sites.txt`; reset a cooldown or delete a source.
- **24h history** — one sample per minute: queue sizes and request, check and dial-failure rates.
- **sites.txt** — edit sources in place (validated, normalized, atomic write with a `.bak` copy, reloaded on the next cycle).
- **Logs** — tails of the rotating `collector`, `checker`, `serve` and `system` logs.
- Header: `Collect now` forces a collector cycle; `Shutdown` performs a graceful stop.

## Supported upstreams

| Protocol | Notes |
|---|---|
| HTTP/HTTPS, SOCKS4, SOCKS5 | Including credentialed `http`/`https`/`socks5` (Basic / RFC 1929); credentials are part of the proxy identity. |
| VLESS | TLS or REALITY (`pbk`/`sid`/`sni`/`fp`) with uTLS; `flow=xtls-rprx-vision` requires `-tags with_utls` (raw TCP only); plaintext `security=none` is supported. Raw TCP or WebSocket (`type=ws`, `path`, `host`). |
| Trojan | TLS or plaintext, SHA-224 password handshake. Raw TCP or WebSocket (`type=ws`, `path`, `host`). |
| VMess | AEAD VMess (`vmess://` v2rayN JSON, or Xray/sing-box/Clash `vmess` outbounds) with `auto`/`aes-128-gcm`/`chacha20-poly1305`/`none` security, optional `aid`, TLS or plaintext, raw TCP or WebSocket. |
| Shadowsocks | AEAD 2017 (`aes-128-gcm`, `aes-256-gcm`, `chacha20-ietf-poly1305`) and SS2022 (`2022-blake3-*`). Plugins and UDP relay are rejected. |
| Hysteria2 | `hy2://`/`hysteria2://`, UDP/QUIC with HTTP/3 auth; `auth`, `sni`/`peer`, `insecure`, servers without auth. Salamander, port hopping and `pinSHA256` are rejected. |
| TUIC v5 | `tuic://uuid:password@host:port`, UDP/QUIC with TLS keying-material auth; `sni`, `alpn`, `insecure`, `congestion_control`, `udp_relay_mode`, `zero_rtt`, `heartbeat`. UDP relay is not exposed. |

Sources may also be client-config subscriptions: Xray/V2Ray JSON (a single config or an array per device), sing-box JSON, and Clash JSON/YAML with a `proxies:` section. Supported outbounds become ordinary candidates; unknown protocols and `grpc`/`xhttp` transports are skipped (`ws` with path/host is supported for VLESS, Trojan and VMess; VMess outbounds are supported). `collector.static_links_file` re-reads a local file of share links or a subscription document every cycle under the source `static://<path>`.

## How it works

1. **Collect.** The collector fetches `sites.txt` URLs directly, retries through live proxies, and then, with `use_browser` enabled, through a headless browser. Extraction combines universal IP:port and share-link patterns, `regexp.txt`, spys XOR decoding, `document.write` reconstruction and subscription parsing; a page is deterministically capped at 20k unique candidates before per-site sampling.
   - Startup seeds the queue from the saved state before the first collector cycle (bounded by a 35 s barrier), so a cold cycle cannot leave revalidation with nothing to do.
   - Sources are scheduled by due time and recent quality. An unchanged body (matching SHA-256, or HTTP 304) is dropped before extraction; a changed body with the same candidate-set fingerprint (credentials included) is dropped before emit. Unchanged sources back off (2x/4x/8x base, capped at 6 h); low-yield and dead sources rank behind exploration and are polled four times less often.
   - Per-source validators, content fingerprints, the recent-quality window, next-due state and the extractor fingerprint persist atomically in `data/sites.idx`; a changed extractor invalidates stored fingerprints and validators.
   - Failure kinds drive scheduling: 404/410 parks a source for 24 h at once, captcha/blocked after 3 consecutive failures, network errors back off exponentially, 429 honours `Retry-After`; 5 consecutive failures exclude a source for 7 days (repeated 404/410 after 3). Exclusion lifts automatically, and a source is never removed from `sites.txt`. The streak resets only on a successful fetch. Sources with no candidates over 6 fetches are parked, and low-yield sources are capped at 100 candidates per cycle instead of `max_candidates_per_site`.
   - `max_sites_per_cycle` caps the selected due sources per cycle: `source_explore_percent` of the slots are reserved for never-fetched or unproven sources, and the rest keep due urgency order (most overdue first, priority breaking ties). A forced wake (`Collect now`) bypasses the schedule.
   - The SLO intake controller pauses bulk plain candidates at `proven_high_water` (they are archived to the candidate pool) and resumes at `proven_low_water` (default 220). While paused below the upper threshold, a deterministic share `plain_intake_trickle_percent` (15%) is admitted so a long pause does not leave the serving tier without new entries. The latch is re-checked while emitting, and plain candidates are also archived once the checker channel is 1/8 full, so a resumed cycle never blocks on a full channel. Encrypted candidates keep flowing for the stable slice and gate.
2. **Validate.** Bogon filter, one TCP pre-dial per candidate (skipped for the UDP protocols `hy2`/`tuic`), a protocol-specific tunnel, a self-IP anonymity race across `self_ip_urls`, leak and e2e checks, content tests from `checkers.toml`, an optional exit TLS honesty probe, and GeoIP. `check_budget` bounds the entire candidate check.
3. **Queue.** Live proxies are kept in memory and in `data/proxy.lst` (atomic save once a minute when dirty; warm-tier proofs in `data/proven.idx`). Revalidation runs every 15 minutes: hot entries first, then cold entries (`revalidate_cold_per_pass` cap), ordered adaptively by hazard-weighted age (lifetime success rate, strikes, recent failures) so suspect proxies are re-checked before older healthy ones. Candidates that fail are stored in `data/candidates.lst` with source attribution and re-probed periodically inside the SLO band and the bottom quarter of the channel.
4. **Serve.** The picker prefers the `hot` tail, then the proven pool, then the whole queue; within a tier the order is set by proof freshness, consecutive failures, latency EMA and in-flight load. The transport opens a fresh chain per request, supervises the first response byte, and on CONNECT failure retries through another proxy while replaying bytes already received from the client.

## Private and paid proxies

`[private]` loads operator-owned proxies from `config/private.txt` (same share-link/subscription formats as `collector.static_links_file`) under source `private://<path>`. They are validated, revalidated and health-tracked like public entries, but are **never exported or published**: `rebuild()`, `stableSample()` and the publication allowlist skip them, and the private class is sticky by proxy key (a URL present in both public and private is treated as private). The class persists across restarts via `private.list_file` (`data/private.lst`) and is protected from `max_proxies` capacity eviction and from the SLO plain-intake pause. `private.mode = "fallback"` uses private proxies only while the public proven count is below `min_public_proven` and switches back at `resume_public_proven`; `"priority"` tries private first. `private.monthly_serve_quota` and `private.monthly_check_quota` (0 = unlimited) cap serving dial attempts and validation checks independently per UTC calendar month, so health checks cannot spend the serving budget: serving exhaustion excludes private entries from picks (public fallback) with one `private_quota` alert, check exhaustion pauses private checks/revalidation without dropping entries with one `private_check_quota` alert; usage persists in `data/private_quota.json`. Per-class traffic counters (`private_served_total`/`public_served_total`, `private_checks_total`, `private_quota_blocked_total`, gauges `private_quota_exhausted`/`private_quota_checks_exhausted`) are exposed in `/api/metrics`.

```toml
[private]
enabled = true
file = "config/private.txt"
list_file = "data/private.lst"
mode = "fallback"
min_public_proven = 40
resume_public_proven = 80
monthly_serve_quota = 0
monthly_check_quota = 0
quota_file = "data/private_quota.json"
```

## 🛡 Security

[![Security policy](https://img.shields.io/badge/security-policy-2ea44f?logo=github&logoColor=white)](SECURITY.md)

- **Safe defaults:** all fronts, admin and export listen on loopback; the shipped config sets `server.require_proxy_auth = true`, so an open non-loopback front is a startup error.
- **Access control:** `server.proxy_auth` (HTTP Basic on HTTP/HTTPS/CONNECT, RFC 1929 on SOCKS5), `server.admin_token` gates API/WebSocket/pprof, `server.deny_destinations` blocks private/bogon targets.
- **Secrets:** credentials, subscription data, admin/webhook tokens never appear in logs; `/api/config` redacts them; proxy credentials ride the raw percent-encoded auth field.
- **External exposure:** export serves live proxies with credentials by design; keep it on loopback or behind a firewall. When exposed, set `export.token` (Bearer/`?token=`, constant-time) and optionally `export.rate_limit_per_min`; `GET /proxy.pac` only advertises the forward-proxy address.
- **Untrusted input:** collector parsing is bounded and gated; share links with unsupported transports (`grpc`/`xhttp`) or protocols are rejected; publication only ever includes credential-free anonymous entries from public `sites.txt` sources (never share links or subscription imports).
- **Reporting:** do not open a public issue for an undisclosed vulnerability — follow [SECURITY.md](SECURITY.md) (GitHub Security Advisories or direct contact), with a minimal reproduction and no real secrets.

## Public list publishing (optional)

`deploy/publish_proxies.py` is a standalone external script (the protator binary never talks to GitHub): on the 10-minute `protator-publish.timer` it reads `/api/proxies?scope=checked&format=jsonl` from the running instance, keeps only credential-free `http`/`https`/`socks4`/`socks5` rows whose source is listed in `sites.txt` (never `static://`, `PUBLISH_EXCLUDE_SOURCES` or unattributed rows) with `ok_total >= 1` (`PUBLISH_MIN_OK`), zero serve-failure streaks, fresh within 30 minutes and `latency_ms <= 10000` (`PUBLISH_MAX_LATENCY_MS`, up to 500 per schema via `PUBLISH_MAX_PER_SCHEMA`), writes the snapshot (`http.txt`, `https.txt`, `socks4.txt`, `socks5.txt`, `all.txt`, `fast.txt` with ≥1 successful check and latency ≤ 3 s (env-overridable via `PUBLISH_FAST_MIN_OK`/`PUBLISH_FAST_MAX_LATENCY_MS`), `proxies.json` metadata (country/asn/latency/reliability/proof age, no sources), `badge.json` shields endpoint, `README.md`, `stats.json`, `LICENSE`), and commits it to the orphan branch `proxies` of the same repository (`hzcht/protator`, files at the branch root, `[skip ci]`) using `GITHUB_TOKEN` from `/etc/protator/publish.env`. Master only carries a stub under [`protator-proxies/`](protator-proxies/README.md) pointing at the branch. After 6 hours without fresh entries the README/stats are marked stale and one `publish_hold` webhook alert is sent.

## Limitations

| Area | Not supported |
|---|---|
| VLESS / Trojan transports | Raw TCP and WebSocket (`type=ws` with `path`/`host`) are supported; `grpc`, `xhttp` and `h2` payloads are skipped. VLESS Vision is TCP-only. |
| VMess | Supported over raw TCP/WebSocket; `grpc`/`xhttp`/`h2` transports remain unsupported. |
| Shadowsocks | Plugins (SIP003, v2ray-plugin) and UDP relay are rejected. |
| Hysteria2 | Salamander obfuscation, port hopping and `pinSHA256` are rejected. |
| TUIC | UDP relay is not exposed to clients. |
| Chaining | `chain_proxy` is TCP-only; UDP/QUIC upstreams are not chained. |
| Sessions | `X-Sticky-Session` works on HTTP/HTTPS/CONNECT only; SOCKS5 has no session pinning header. |
| Caching | Serving transport uses a fresh chain per request (`DisableKeepAlives`); no HTTP response cache. |

## Files

| Path | Purpose |
|---|---|
| `config/config.toml` | Main configuration (all tunables, commented). |
| `config/checkers.toml` | Content tests: `[[tests]]` with `url` and `must_contain`. |
| `config/sites.txt` | Curated source list (editable in the admin page). |
| `config/regexp.txt` | Extra extraction regexes; see `docs/REGEX.md`. |
| `data/proxy.lst` | Persisted live queue. |
| `data/proven.idx` | Warm-tier sidecar (proof of life, latency, source, geo). |
| `data/good_proxies.last` | Audit of accepted proxies, capped at `storage.good_file_max_lines`. |
| `data/candidates.lst` | Failed-candidate pool with a source suffix. |
| `data/sites.idx` | Per-source validators, content fingerprints, extractor fingerprint, recent-quality window and next-due schedule (atomic save each cycle; a missing file starts cold). |
| `data/debug_proxies.txt` | Last N freshly validated proxies. |
| `data/logs/` | Rotating `collector`, `checker`, `serve` and `system` logs. |
| `GeoIP2-City.mmdb` / `GeoLite2-ASN.mmdb` | Optional MaxMind databases (not bundled); point `checker.geoip_db_path` / `checker.geoip_asn_db_path` at them for country and ASN lookup. Refresh with the official `geoipupdate` and `scripts/update-geoip.sh` (MaxMind account/EULA; set `PROTATOR_RESTART=1` to restart protator after the update). |

## Build and test

```bash
go build ./...
go vet ./...
go test ./... -count=1
go test -tags with_utls ./... -count=1
gofumpt -l cmd internal proxy
```

`proxy/pipeline_test.go` covers the path site → candidate → check through an in-test CONNECT proxy → queue → disk round-trip without internet access. `proxy/pick_bench_test.go` holds hot-path benchmarks. `deploy/` contains the systemd unit and the deploy script.

## Documentation

- [Architecture](docs/ARCHITECTURE.md) — components, data flow, config reference
- [Developer guide](docs/DEVELOPER.md) — project structure, testing, live harness, protocols
- [Extractor and regexes](docs/REGEX.md) — input formats and pattern contract
- [Operator manual](docs/OPS.md) — Russian runbook: startup, ports, config, troubleshooting
- [Changelog](CHANGELOG.md) — releases and changes
- [Roadmap](ROADMAP.md) — current focus, v0.6 direction and non-goals
- [Docs site](https://hzcht.github.io/protator/) — static landing page
- [Russian README](README.ru.md) — полное руководство на русском
- [Security policy](SECURITY.md) · [Contributing](CONTRIBUTING.md)

## Responsible use

Protator is intended for testing, research and managing your own proxies/subscriptions. Use of third-party proxy hosts and any traffic sent through them is at the operator's own responsibility; do not publish credentials or subscription contents.
