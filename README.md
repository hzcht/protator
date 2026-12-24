# Protator — transit proxy collector

Protator collects public proxy lists, validates candidates (TCP pre-dial, exit-IP and content probes), keeps live proxies in memory and on disk, and serves them as a rotating forward proxy (HTTP, HTTPS/CONNECT, SOCKS5). Each client connection is pinned to one upstream until idle; `X-Sticky-Session` pins across connections; failover retries with a different proxy and evicts dead ones.

## Quickstart

```powershell
go run -tags with_utls ./main -config config/config.toml
```

- Run from the repository root: `config/` and `data/` are relative paths.
- `-tags with_utls` enables VLESS Vision (`xtls-rprx-vision`); plain VLESS/REALITY builds without it.
- `-debug` enables per-site/per-candidate/per-dial log lines (also `main\start.ps1 -Debug`).
- `-check` validates config and required files without starting listeners.
- `-version` prints `X.Y.Z (commit, date[, dirty])`; `/health` exposes the same identity as `version`, `commit`, `build_date`, `dirty`.
- Startup prints `all listeners ready: http=... https=... socks5=... (queue=N)`.

## Listeners (defaults)

| Protocol | Address | Notes |
|---|---|---|
| HTTP | `127.0.0.1:8888` | Plain HTTP and HTTPS via CONNECT |
| HTTPS | `127.0.0.1:8443` | TLS front; self-signed cert generated at startup unless `tls_cert_file`/`tls_key_file` are set |
| SOCKS5 | `127.0.0.1:1080` | RFC 1928 CONNECT and UDP ASSOCIATE (relayed via a live SOCKS5 upstream); optional RFC 1929 auth |
| Admin | `127.0.0.1:9090` | UI, `/health`, `/ready`, JSON API, WebSocket `/ws`; one port for HTTP and HTTPS |
| List service | `127.0.0.1:8899` | `[export]` read-only list endpoint: `GET /?count=N&format=txt\|json\|singbox\|clash\|xray\|v2rayn&schema=socks5&stable=1` |

All forward fronts default to loopback, and the shipped `config/config.toml` sets `server.require_proxy_auth = true`: an unauthenticated non-loopback bind is a startup error. To serve other hosts, bind `0.0.0.0` explicitly and set `server.proxy_auth = ["user:pass"]` (HTTP Basic `Proxy-Authorization` on HTTP/HTTPS/CONNECT, RFC 1929 on SOCKS5). With `require_proxy_auth = false` and no auth, a non-loopback bind only logs a warning.

`server.deny_destinations` (default private/bogon CIDRs) refuses tunnel targets by literal IP/CIDR and `localhost`; an explicit empty list disables the ACL.

`server.serve_countries` restricts serving picks to proxies whose GeoIP exit country is in the list (e.g. `["NL", "DE"]`); empty means any country. `server.chain_proxy` tunnels serving-path connections to the selected pool proxy through one fixed http/https/socks5 upstream first (`client -> protator -> chain_proxy -> pool proxy -> target`). `server.smoke_interval` (default 6h) sends a tiny periodic request through each local HTTP/HTTPS/SOCKS5 front (`server.smoke_url`, `"off"` disables) so serving-path metrics do not go stale on quiet deployments.

For `GET /?schema=...` values use `http`, `https`, `socks4`, `socks5`, `vless`, `trojan`, `ss`, `hy2` (`hysteria2` is an alias), `tuic`.

`?stable=1` switches from the random proven sample to the curated stable slice (`export.stable_size`, default 12): encrypted protocols only (`vless`, `trojan`, `ss`, `hy2`, `tuic`), at least two successful proofs, no revalidation or serving failure streak, not slow, not forged TLS, fresh within 30 minutes, and no plaintext/no-TLS/insecure Hysteria2/TUIC. It is ranked by successful-proof count, then latency, then freshness.

`format=singbox` (requires `stable=1`) returns an array of sing-box outbound objects with stable credential-free `pt-<10 hex>` tags. `format=clash` returns a Clash/Mihomo `proxies:` YAML fragment, `format=xray` returns `{"outbounds":[...]}` Xray-core JSON (Hysteria2/TUIC skipped), and `format=v2rayn` returns a base64 subscription of share links. All formats carry credentials, so the endpoint stays loopback-only by default.

`deploy/gate/` contains the isolated home-gate consumer for that endpoint. `protator-gate-sync.timer` runs `protator-gate-sync.py` 30 s after boot and every 2 minutes; the script polls the loopback export, writes a dedicated sing-box config and a separate subscription file, and never modifies the main home sing-box/Xray configs or main subscription. When the stable list is transiently empty (e.g. protator restart), the script keeps the last active gate config and reports `state=hold` instead of fail-closing; fail-closed still applies when there is no prior active config. The export snapshot rebuilds every `export.refresh_minutes` (default 5m); `protator-gate.service` restarts only when the rendered config changes, and a failed fetch, validation or restart keeps or rolls back the previous config.

## Admin page

Open `http://127.0.0.1:9090/` (or `https://` on the same port; set `server.admin_token` to require a Bearer header or `?token=` on the API, WebSocket and pprof; only `/`, `/static/*`, `/health` and `/ready` stay open).

- **Live proxies** — scopes `hot` (curated tail of recently proven proxies the picker samples first), `served` (carried client traffic recently), `checked` (validated recently), `all` (whole queue). Filter by `?country=US&asn=AS12345`; download `text`, `csv` or `jsonl`; retest selected rows or drop one from the queue.
- **Sources** — per-source yield, live count, failures, next-due schedule and cooldown from `sites.txt`; reset cooldown or delete sources.
- **24h history** — one sample per minute: queue sizes and request/check/dial-failure rates.
- **sites.txt** — edit sources in place (validated, normalized, atomic write with `.bak`, reloaded next cycle).
- **Logs** — tail of the rotating `collector`/`checker`/`serve`/`system` logs.
- Header: `Collect now` forces a collector cycle; `Shutdown` performs the graceful stop.

## Supported upstreams

| Protocol | Notes |
|---|---|
| HTTP/HTTPS, SOCKS4, SOCKS5 | Including credentialed `http`/`https`/`socks5` (Basic / RFC 1929); credentials are part of the proxy identity. |
| VLESS | TLS or REALITY (`pbk`/`sid`/`sni`/`fp`) with uTLS; `flow=xtls-rprx-vision` requires `-tags with_utls`; `security=none` plaintext supported. Raw TCP only. |
| Trojan | TLS or plaintext, SHA-224 password handshake. Raw TCP only. |
| Shadowsocks | AEAD 2017 (`aes-128-gcm`, `aes-256-gcm`, `chacha20-ietf-poly1305`) and SS2022 (`2022-blake3-*`). Plugins and UDP relay rejected. |
| Hysteria2 | `hy2://`/`hysteria2://`, UDP/QUIC + HTTP/3 auth, `auth`, `sni`/`peer`, `insecure`, no-auth servers. Salamander, port hopping, `pinSHA256` rejected. |
| TUIC v5 | `tuic://uuid:password@host:port`, UDP/QUIC + TLS keying-material auth; `sni`, `alpn`, `insecure`, `congestion_control`, `udp_relay_mode`, `zero_rtt`, `heartbeat`. UDP relay not exposed. |

Sources can also be client-config subscription documents: Xray/V2Ray JSON (single config or an array per device), sing-box JSON and Clash JSON/YAML `proxies:`. Supported outbounds become normal candidates; unknown protocols and ws/grpc transports are skipped. `collector.static_links_file` re-reads a local file of share links or a subscription document every cycle with source `static://<path>`.

## How it works

1. **Collect** — fetch `sites.txt` URLs directly, retry through live proxies, then optionally via headless browser (`use_browser`). Extraction uses universal IP:port/share-link patterns, `regexp.txt`, spys XOR decoding, `document.write` reconstruction and subscription parsing; a page is deterministically bounded to 20k unique candidates before per-site sampling.
   - Startup seeds the queue before the first collector cycle (bounded barrier), so a cold fresh cycle cannot starve revalidation.
   - Sources are scheduled by due time and recent quality. An unchanged body (matching SHA-256 or 304) stops before extraction; a changed body with the same candidate-set fingerprint (credentials included) is also skipped before emit. Unchanged sources back off (2x/4x/8x base, cap 6h); low-yield/dead sources rank behind exploration and poll 4x rarer.
   - Per-source validators, content fingerprints, recent-quality window, next-due state and the extractor fingerprint persist atomically in `data/sites.idx`; a changed extractor invalidates stored content fingerprints and validators.
   - Failure kinds drive scheduling: 404/410 parks a source for 24h at once, captcha/blocked after 3 consecutive failures, network errors back off exponentially, 429 honors `Retry-After`; 5 consecutive failures exclude a source for 7 days (repeated 404/410 exclude after 3; auto-revived, never removed from `sites.txt`). The streak resets only on a successful fetch. Sources with zero lifetime candidates are parked after 6 fetches, and low-yield sources are capped to 100 candidates per cycle instead of `max_candidates_per_site`.
   - `max_sites_per_cycle` caps the selected due sources per cycle: `source_explore_percent` of the slots are reserved for never-fetched/unproven sources and the rest keep due urgency order (overdue first, priority breaking ties); a forced wake (`Collect now`) bypasses the schedule.
   - The SLO intake controller pauses bulk plain candidates at `proven_high_water` (they are archived to the candidate pool) and resumes at `proven_low_water` (default 220); while paused below high water it admits a deterministic `plain_intake_trickle_percent` (15) share so long pauses do not starve the serving tier. It re-checks the latch while emitting and also archives plain candidates once the checker channel holds 1/8 of its capacity, so a resumed cycle never blocks on a full channel. Encrypted candidates keep flowing for the stable export/gate.
2. **Validate** — bogon check, one TCP pre-dial per candidate (skipped for UDP `hy2`/`tuic`), protocol-specific tunnel, self-IP anonymity race across `self_ip_urls`, leak/e2e checks, content tests from `checkers.toml`, optional exit-honesty TLS probe, GeoIP lookup. `check_budget` bounds the whole candidate.
3. **Queue** - live proxies are kept in memory and in `data/proxy.lst` (atomic save each minute when dirty; warm-tier proof in `data/proven.idx`). Revalidation runs every 15 minutes, hot entries first plus the oldest `revalidate_cold_per_pass` cold entries. Failed candidates go to `data/candidates.lst` with source attribution and are re-probed periodically inside the SLO band and the channel's bottom quarter.
4. **Serve** — picker prefers the `hot` tail, then the proven pool, then the whole queue; within a tier: proof freshness, consecutive failures, latency EMA, in-flight load. Transport opens a fresh chain per request, supervises the first response byte and fails over with replayed early bytes on CONNECT.

## Files

| Path | Purpose |
|---|---|
| `config/config.toml` | Main configuration (all tunables, commented). |
| `config/checkers.toml` | Content tests: `[[tests]]` with `url` and `must_contain`. |
| `config/sites.txt` | Curated source list (admin-editable). |
| `config/regexp.txt` | Extra extraction regexes; see `docs/REGEX.md`. |
| `data/proxy.lst` | Persisted live queue. |
| `data/proven.idx` | Warm-tier sidecar (proof of life, latency, source, geo). |
| `data/good_proxies.last` | Audit of accepted proxies, capped at `storage.good_file_max_lines`. |
| `data/candidates.lst` | Failed-candidate pool with source suffix. |
| `data/sites.idx` | Per-source validators, content fingerprints, extractor fingerprint, recent-quality window and next-due schedule (atomic save each cycle; missing starts cold). |
| `data/debug_proxies.txt` | Last N freshly validated proxies. |
| `data/logs/` | Rotating `collector`, `checker`, `serve`, `system` logs. |
| `GeoIP2-City.mmdb` / `GeoLite2-ASN.mmdb` | Optional MaxMind databases (not bundled); point `checker.geoip_db_path` / `checker.geoip_asn_db_path` at them for country/ASN lookup. |

## Build and test

```powershell
go build ./...
go vet ./...
go test ./... -count=1
go test -tags with_utls ./... -count=1
gofumpt -l main internal proxy util
```

`proxy/pipeline_test.go` covers site → candidate → check through an in-test CONNECT proxy → queue → disk round-trip without internet. `proxy/pick_bench_test.go` contains hot-path benchmarks. `deploy/` contains a systemd unit and deploy script.

## Documentation

- [Architecture](docs/ARCHITECTURE.md) — components, data flow, config reference
- [Developer guide](docs/DEVELOPER.md) — project structure, testing, live harness, protocols
- [Extractor and regexes](docs/REGEX.md) — input formats and pattern contract
- [Operator manual](main/OPS.md) — Russian runbook: startup, ports, config, troubleshooting
- [Changelog](CHANGELOG.md) — releases and changes
