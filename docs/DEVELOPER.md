# Developer guide

## Quick start

```powershell
go build ./...
go test ./... -count=1
go test -tags with_utls ./... -count=1   # VLESS Vision over uTLS
gofumpt -l cmd internal proxy     # must print nothing
go run -tags with_utls ./cmd/protator -config config/config.toml
```

Run from the repository root: `config/` and `data/` are relative paths. `go run ./cmd/protator -config config/config.toml -check` validates the configuration and the required files without starting any listeners.

## Project structure

- `cmd/protator/main.go` — executable stub (`app.Run`). `scripts/start.ps1`, `scripts/stop.ps1` and `scripts/rotate-log.ps1` (stderr log rotation) are operator scripts, and `docs/OPS.md` is the Russian runbook.
- `internal/app/` — wiring and service layer:
  - `proxy.go` — flags, the config check, pipeline startup and shutdown; `servers.go` — HTTP/HTTPS/SOCKS5 fronts and goproxy rules (auth middleware, ACL, block/waste rules, ConnectHijack); `admin*.go` + `adminweb/` — admin listener, API, WebSocket, embedded UI; `loops.go` — save/stats loops and watchdogs; `export.go` — read-only list service; `export_stable.go` — stable filter/ranking and sing-box outbound renderer; `alerts.go` — webhook notifier; `beats.go` — subsystem heartbeats and exposure warnings; `logging.go` / `logfiles.go` — noise filter and rotating logs; `smoke.go` — periodic serving self-smoke through local fronts; `workers.go` — checker worker supervisor.
- `internal/logx/` — `-debug` gate (`SetDebug`, `Debugf`).
- `proxy/` — engine:
  - queue and serving: `bucket.go`, `bucket_live.go`, `pick.go`, `upstream.go`, `upstream_conn.go`, `upstream_serve.go`, `transport.go`, `sticky.go`, `dial.go`, `socks5_server.go`, `frontauth.go`.
  - collection: `collector.go`, `collect_fetch.go`, `source_fingerprint.go`, `extract.go`, `extract_gate.go`, `extract_anchor.go`, `extract_share.go`, `extract_spys.go`, `extract_base64.go`, `jswrite.go`, `subscription.go`, `sitestats.go`, `browser.go`, `hysteria2.go`, `tuic.go`, `tuic_dial.go`, `shadowsocks.go`, `clientcache.go`, `protocolclients.go`.
  - validation: `checker.go`, `checker_probe.go`, `checkstage.go`, `vless_validate.go`, `vless_reality.go`, `vless_build*.go`, `tlsutil.go`.
  - model and persistence: `model.go`, `model_url.go`, `model_parse.go`, `model_candidate.go`, `model_proto.go`, `store.go`, `store_write.go`, `provenidx.go`, `pool.go`, `stats.go`, `config.go`, `config_defaults.go`, `guard.go`, `debugproxies.go`.
- `deploy/` — `protator.service` (systemd unit), `deploy.sh` (build/install/restart), `backup.sh` + `protator-backup.{service,timer}` (daily state snapshot, optional off-host rsync), `load-smoke.sh` + `protator-load-smoke.{service,timer}`, `gate/` (isolated home-gate sync script, dedicated `protator-gate.service`, `protator-gate-sync.{service,timer}` units). `protator-gate-sync.timer` runs 30 s after boot and then every 2 min; it fetches the loopback stable export (the snapshot is rebuilt every `export.refresh_minutes`, default 5 min), renders `/etc/protator-gate/config.json` and `/var/www/sub/protator.json`, and restarts the gate only when the config has changed. Do not hand-edit the generated files; change `deploy/gate/` or the export source, then check with `protator-gate-sync --dry-run`.
- `third_party/` - nested modules required by module path and tag (no local `replace`, so the published module works): `hysteria/` (audited `apernet/hysteria` v2.14.0 as `github.com/hzcht/protator/third_party/hysteria`) and `goproxy/` (`elazarl/goproxy` v1.9.4 with the `ConnectHijack` pipelined-bytes patch as `github.com/hzcht/protator/third_party/goproxy`; see pitfalls and `third_party/README.md`).
- `config/` — `config.toml`, `checkers.toml`, `sites.txt`, `regexp.txt`.

## Design constraints

- `Proxy` health fields are `sync/atomic`; never add a mutex to `Proxy`.
- `Bucket.PickHealthy` samples by proof tier (`hot` tail → proven pool → whole queue). Do not replace it with uniform sampling.
- `NewTransport` keeps `DisableKeepAlives: true`; every request builds a fresh chain so retries cannot reuse a dead upstream. Keep-alives are enabled only in the checker and collector transports.
- `/ready` reads `Bucket.ProvenCount`, never `Len()`.
- Bare goroutines call `defer proxy.RecoverPanic(...)`; sub-probes that report a fixed number of results use `proxy.GuardedSend`.
- No `log.Fatalf` outside bind/startup paths. Listeners bind synchronously (fatal on error); accept loops log errors and keep running.
- Every file replacement goes through `writeFileAtomicTo` (temp + fsync + rename).
- `CandidatePool` rotates at its cap (oldest evicted, newest kept); never reject new candidates when full.
- Config defaults belong in `Config.fillDefaults` (`proxy/config_defaults.go`); `config/config.toml` carries the production values. Change both together.

## Adding a protocol

1. **Parse/extract**: add a parser that returns a validated `Candidate` (share links: `extract_share.go` / protocol-specific file; subscriptions: `subscription.go`).
2. **Model**: add the schema in `validSchema`, the fields in `Candidate`/`Proxy` (or a grouped struct in `ProxyMeta`), the accessors and the identity in `Key()`, `URL()` and `URLLen()` (`model_*.go`, `model_proto.go`), and `ParseProxyLine`.
3. **Dial**: implement `dialProto` and register it in `proxyDialerFor` (`dial.go`); return a `net.Conn`. Wrap QUIC streams in `eofDataConn`, so a FIN that arrives together with data does not lose the last TLS record.
4. **Checker**: `fullCheck` uses `transportFor`/`dialProxy`; adjust `needsConnect`, the pre-dial skip (UDP) and metadata stamping (`checker.go`, `checker_probe.go`).
5. **Config**: add the schema in `validSchema` and any protocol-specific defaults or fields.
6. **Tests and docs**: parser/URL round-trip, extraction, URL persistence, checker metadata, a local server e2e test, and live coverage in `vless_live_test.go` / `live_links_test.go` when a real server is available. Update `README`, `docs/ARCHITECTURE.md`, `docs/REGEX.md`, `CHANGELOG`.

## Testing

```powershell
go test ./... -count=1                                  # full suite
go test ./proxy/ -run TestPipeline -v                   # fake site -> candidate -> check -> queue -> disk
go test ./internal/app/ -run TestAdmin -v
go test -tags with_utls ./... -count=1
```

- Use `t.TempDir()` for file I/O; unit tests must not use the network (in-test CONNECT/echo helpers live in `proxy/*_test.go`).
- Loop contracts: extend the matching test file among `proxy/revalidate_test.go`, `poolloop_test.go`, `collector_test.go`, `bucket_wait_test.go` and `internal/app/*_test.go`.
- Fuzz targets: `proxy/fuzz_test.go` (proxy lines, credential columns, share links). Never put a credential value in a log or failure message.
- `go test -race` cannot compile on Windows without gcc/cgo; run it on `go-srv` or WSL (below).
- Hot-path benchmarks live in `proxy/pick_bench_test.go` (pick, fresh pool rebuild, live page, queue save, pool add, pin set, extract). Run them after touching those paths.

### Build/test server (`go-srv`)

The LAN host `192.168.31.137` (ssh host `go-srv` from WSL, key authentication) has go1.27.5, gcc, gofumpt, golangci-lint, gosec, govulncheck and the local sing-box/xray test endpoints. The code lives in `/opt/proj`; sync with:

```bash
rsync -az --delete --exclude 'bk/' --exclude '.opencode/' --exclude 'data/' \
  --exclude '*.exe' --exclude '*.log' --exclude 'config/sites_legacy.txt' \
  --exclude '.live/' --exclude '.staging/' \
  /mnt/i/proj/protator/ go-srv:/opt/proj/
ssh go-srv 'cd /opt/proj && go test -tags with_utls -race ./... -count=1'
```

The module cache is under `/home/serge/go/pkg/mod`; run `go mod verify`, `golangci-lint run`, `gosec ./cmd/... ./internal/... ./proxy/...`, `govulncheck ./...` there.

### Live tests (opt-in, skipped by default)

- `proxy/vless_live_test.go` — `PROTATOR_LIVE_VLESS_SUB` pointing at an Xray client subscription JSON (file or http URL). It checks extraction, the `ParseProxyLine`/URL round trip, an HTTPS serving request, the full checker and subscription parsing. No credentials are printed.
  `PROTATOR_LIVE_VLESS_SUB=http://192.168.31.137:8080/vpn1.json go test -tags with_utls ./proxy -run TestLiveVLESS -v`
- `proxy/live_links_test.go` — `PROTATOR_LIVE_LINKS` pointing at a file/URL with one share link per line (`#label` names the subtest). Exercises extraction, URL round-trip, serving transport and checker for every protocol.
  `PROTATOR_LIVE_LINKS=/opt/proj/.live/links.txt go test -tags with_utls ./proxy -run '^TestLiveLinks$' -v`

`/opt/proj/.live/` holds the test sing-box instance (mode 700, excluded from rsync delete): `sing-box.json`, self-signed `cert.pem`/`key.pem`, `links.txt`, `pid`. It listens on `127.0.0.1:19443–19448` (VLESS TLS/Vision, VLESS REALITY, Trojan, Shadowsocks, Hysteria2, TUIC) and does not touch production (`/etc/sing-box/config.json`, :8443). Restart it:

```bash
ssh go-srv 'cd /opt/proj/.live && { kill "$(cat pid)" 2>/dev/null || true; }; \
  setsid nohup /usr/local/bin/sing-box run -c sing-box.json \
  >sing-box.log 2>&1 </dev/null & echo $! > /opt/proj/.live/pid'
```

The production sing-box refreshes on a timer; retry a live test once if it hits that window.

### Deployment

- `deploy/protator.service` — hardened systemd unit for the `/opt/proj` layout (binary `/opt/proj/bin/protator`, writes limited to `data/` and `config/`). On `go-srv` port 8443 belongs to sing-box; set `server.listen_https` to a free port before enabling it.
- `deploy/deploy.sh` - refuses a dirty tree unless `ALLOW_DIRTY=1`, builds with `-tags with_utls` into a temp file and atomically replaces `bin/protator`, verifies the installed `-version` reports HEAD, runs `-check`, restarts the unit when enabled, and optionally waits for `READY_URL`:
  `REPO=/opt/proj READY_URL=http://127.0.0.1:9090/ready ./deploy/deploy.sh`
- First install: `sudo install -m 0644 deploy/protator.service /etc/systemd/system/protator.service && sudo systemctl daemon-reload && sudo systemctl enable --now protator`.

### Race detector via WSL

```powershell
wsl -d OracleLinux_7_9 -u root -- bash -lc 'cd /mnt/i/proj/protator && go test -race ./... -count=1'
```

WSL has an older Go (`/usr/local/go`); use `go1.27.5` from the server or ensure the WSL toolchain satisfies `go.mod`. WSL1 returns a malformed IPv4 `IP_TOS` cmsg to quic-go, so Hysteria2/TUIC tests bind IPv6 loopback there; production is unaffected. `sing-vmess` Vision reflects into `crypto/tls` internals and trips `checkptr` under `-race`, so the Vision e2e test is skipped there.

### CI

`.github/workflows/ci.yml` runs on pushes to `master`, `v*` tags and pull requests:

- `test-race`: `go test -tags with_utls ./... -race -count=1`, plus a `-count=2` pass on the race-sensitive tests (`TestServeConnect`, `TestFrontTunnelsConnect`, `TestSocks5`, `TestSOCKS5`, `TestSocksSettle`, `TestCandidatePool`, `TestPinPool`, `TestProxyTransport`, `TestDialTrojan`, `TestDialVLESS`).
- `quality`: changelog section check (no duplicate `###` type per release), `go mod verify`, `golangci-lint` v2.15.0, `gosec` over `main internal proxy`, `govulncheck`.
- `build-windows`: build, vet, plain and `with_utls` tests, `gofumpt -l cmd internal proxy`.
- `release` (on `v*` tags): checks tag/`protatorVersion`/CHANGELOG agreement, builds `linux/amd64` and `windows/amd64` with `-tags with_utls`, publishes `SHA256SUMS` and creates the GitHub release from the CHANGELOG section. Tags containing `-` are marked prerelease.

## Logging

- Use `log.Printf` with a component prefix (`collector:`, `checker:`, `http:`, `serve:`, `revalidate:`, `pool:`, `alert:`, `admin:`, `socks5:`).
- High-frequency per-site/per-candidate/per-dial lines use `logx.Debugf` and appear only with `-debug`.
- Listener errors go through `noiseWriter` (`internal/app/logging.go`), which filters stdlib TLS-handshake noise and coalesces goproxy dial warnings; do not bypass it with a fresh logger.
- Revalidate `suspect`/`dropped` lines are sampled (5/min each plus a suppressed summary).
- Every log line is also mirrored to stderr and to the per-category rotating files (`collector`, `checker`, `serve`, `system`).

## Configuration

`config/config.toml` documents every knob. The ones most used by developers:

```toml
[server]
serve_retries = 3
serve_max_fails = 3
pick_probes = 8
pick_serve_window = "90s"
pick_fresh_window = "20m"
proxy_auth = []
require_proxy_auth = true
deny_destinations = ["10.0.0.0/8", "127.0.0.0/8", "192.168.0.0/16", "::1/128", "fc00::/7"]

[checker]
workers = 600
check_budget = "90s"

[collector]
state_file = "data/sites.idx"
cycle_sleep = "10m"
max_sites_per_cycle = 60
source_explore_percent = 15
max_candidates_per_site = 1000
site_park_duration = "24h"
site_exclude_after = 5
site_exclude_duration = "168h"
proven_low_water = 150
proven_high_water = 350
static_links_file = ""
```

## Common pitfalls

| Pitfall | Consequence | Fix |
|---|---|---|
| Run from `cmd/protator/` | `config/` and `data/` resolve to the wrong place | Run from the repo root; `warnNestedLayout` logs a warning |
| Add a mutex to `Proxy` | Serving-path contention | Keep health fields atomic |
| Make collector `emit` drop candidates | Candidates are lost under load | Plain candidates are archived to the pool once the channel holds 1/8 of capacity; encrypted sends stay blocking |
| `pick_fresh_window` shorter than `revalidate_interval` | The picker falls back to the unproven queue | Keep the fresh window longer; `fillDefaults` logs a warning |
| Bypass `noiseWriter` for a listener | TLS and dial noise floods the logs | Pass the shared `logNoise` logger |
| Move pool compaction under `mu` | The checker stalls during fsync | Use `compactAsync`: take a snapshot, write without the lock, flush the delta |
| Call `log.Fatalf` after bind | The queue save and pool flush are skipped | Log the error and keep serving |
| `/ready` on `Len()` | Reports healthy with no proven proxy | Use `Bucket.ProvenCount` |
| Deduplicate or probe by host:port | Credential and schema variants collapse | Key by `Key()` (the full URL including credentials); candidate-set fingerprints also use `Candidate.key()` |
| Fingerprint sources without credentials | UUID or password rotation on one host:port reads as unchanged | Hash `Schema`, `Prefer` and `Candidate.key()`; never host:port alone |
| Demote sources without probe-outage freeze | A global probe outage drops every source to low-yield | Wire `SetProbeOutage` from `statsLoop`; the outage span is shifted out on recovery |
| Save per-source state outside `writeFileAtomicTo` | A partial `sites.idx` or leaked temp files | Use `writeFileAtomicTo` with `tmpPatternSiteStats`; register the state directory in `SweepOrphanTMP` |
| Cache extracted `Candidate` slices by body hash | Candidate strings are substrings of the page body, so a few entries pin entire up-to-8 MB pages (pprof: ~300 MB live heap) | Compare the stored `BodyHash` before calling `Extract`; never reintroduce a candidate-slice memo |
| Keep extracted `Candidate`/`Proxy` strings aliasing the page body | A `Host` or credential substring on a live `Proxy` keeps the entire up-to-8 MB source page reachable | `Extract` ends with `ownCandidateStrings` (`Candidate.ownStrings` clones every body-derived string); keep it when adding candidate fields |
| Extract a page without a candidate/match cap | One huge source produced a ~271 MB candidate slice (heap 363 MB, VmHWM 852 MB, a 10m30s cycle) before `max_candidates_per_site` sampled it | Keep `maxExtractCandidates` (20k) and the match limits in `extract`/`findAtQuadTokens`/`extractSpys`; truncation is deterministic and candidate fingerprints cover the kept prefix |
| Upgrade goproxy without checking the CONNECT hijack patch | v1.9.4/1.9.5 drop the buffered bytes that a client pipelines with CONNECT (the `ClientHello` is lost, so the tunnel hangs) | Keep the nested module `github.com/hzcht/protator/third_party/goproxy` (tag `third_party/goproxy/vX.Y.Z`) and its root `require`; `case ConnectHijack` must wrap `proxyClient` with `bufferedClientReader`; `TestFrontTunnelsPipelinedConnectPayload` pins it |
| Fold a dedup validation with only `stampCheck` | A restored one-proof proxy never reaches stable's 2-proof threshold, and fresh slow/TLS evidence is lost | Use `Proxy.applyCheckProof` in `Bucket.addLocked`; it increments `okTotal` and copies latency, slow and honesty evidence; `TestBucketDedupFoldsValidationProof` pins it |
| Sort or reseed startup seeds after the `maxSeeds` cap | Stable-restoring encrypted proven proxies could fall outside the seed budget | `RevalidateSeeded` sorts by `seedPriority` before capping; `TestRevalidateSeededPrioritizesEncryptedProvenSeeds` pins it |
| Change extractor behavior without invalidating state | Stored fingerprints and validators skip re-extraction of pages after an extractor upgrade | Bump `extractorFingerprintVersion` for built-in extractor changes; `Extractor.fingerprint()` also hashes `regexp.txt`; a mismatch on `Load` clears the content state and re-dues sources |
| Unwrap a QUIC stream before returning it | `Read` may return `(n>0, io.EOF)`; `crypto/tls` drops the record | Wrap it in `eofDataConn` (TUIC and Hysteria2 do) |
| Leave the forward fronts open on a non-loopback interface | Open proxy abuse | Set `proxy_auth` (and `require_proxy_auth = true`); `deny_destinations` blocks literal private targets |
| Add a subscription format in the collector code | The extractor already routes profile documents | Extend `proxy/subscription.go`; return `ok=false` for unrelated JSON |
| Add a new regex pass without measuring | Full-body scans dominate extraction | Benchmark `BenchmarkExtractPage`; follow the gate/anchor contract in `docs/REGEX.md` |
| Hardcode test ports | Flaky tests | Bind `127.0.0.1:0` |
| Hand-edit `/etc/protator-gate/config.json` or `/var/www/sub/protator.json` | The next timer tick overwrites the generated snapshot | Change `deploy/gate/` or the export source; check with `protator-gate-sync --dry-run` |

## Debugging

- **Live list**: `data/debug_proxies.txt` contains the last N validated proxy URLs; test one directly with `curl -x socks5://host:port https://httpbin.org/ip`.
- **Metrics**: `GET /api/metrics` (JSON) or `?format=text` (Prometheus). The `queue:` log line prints per-second rates every minute.
- **Validation funnel**: `check_fail_predial_total`, `check_fail_ip_total`, `check_fail_leak_total`, `check_fail_e2e_total`, `check_fail_content_total`, `check_fail_connect_total`, `check_fail_budget_total`; TLS honesty evidence `check_tls_honest_total`, `check_tls_forged_total`, `check_tls_inconclusive_total` (`check_tls_inconclusive_dial_total`, `check_tls_inconclusive_timeout_total`, `check_tls_handshake_failed_total`); `check_duration_*` and `check_tcp_*`. `fresh_checks_*` vs `reprobe_checks_*` split `checks_total` into new intake and persisted-pool re-probes. See `proxy/checkstage.go`.
- **Serving funnel**: `dial_ok_total` → `tunnels_established_total` → `first_byte_ok_total` → `served_ok_total`; `dial_fail_*` classes; `evictions_dial_total`/`evictions_serve_total`; `reval_dropped_total`, `reval_doubt_total`; latency bands `serve_dial_le_*`, `serve_ttfb_le_*`; `serve_attempts_*`; queue wait counters.
- **Logs**: `GET /api/logs?category=collector|checker|serve|system` or files under `data/logs/`.
- **Home gate**: `systemctl list-timers protator-gate-sync.timer`, `journalctl -u protator-gate-sync.service`, `systemctl is-active protator-gate.service`; `protator-gate-sync --dry-run` validates without writing. Tunnels refresh automatically from the loopback export snapshot; logs show counts/status only.
- **Profiling**: `go tool pprof http://127.0.0.1:9090/debug/pprof/profile?seconds=30` (behind `admin_token`).
- **Benchmarks**: `go test ./proxy/ -run '^$' -bench . -benchtime 1s -cpu=1`; A/B in one session and compare minimums.

## Protocol notes

- **VLESS**: `vless://uuid@host:port?flow=...&sni=...&pbk=...&sid=...&spiderX=...&fp=...&security=tls|reality|none[&type=ws&path=...&host=...]`. REALITY uses X25519 + HKDF-SHA256 + AES-GCM; the session ID is written to both `SessionId` and `hello.Raw[39:71]`, and the certificate is verified with Ed25519 HMAC-SHA512. Vision is handled by `sing-vmess` and requires `-tags with_utls`. `spider`/`spiderX` is preserved but not emitted on the wire. Validation lives in `validateVLESSParams`.
- **Trojan**: `trojan://password@host:port?security=tls|none&sni=...&type=tcp|ws[&path=...&host=...]`; the password is stored in URL form (percent-encoded) and hashed with SHA-224 at dial; raw TCP or WebSocket, `grpc`/`xhttp` rejected.
- **VMess**: standard `vmess://base64(json)` links (`v`, `add`, `port`, `id`, `aid`, `scy`, `net` tcp|ws, `path`, `host`, `tls`, `sni`, `fp`); wire protocol via `github.com/sagernet/sing-vmess` root package, `grpc`/`xhttp` rejected.
- **Shadowsocks**: 2017 AEAD (`aes-128-gcm`, `aes-256-gcm`, `chacha20-ietf-poly1305`) and SS2022 (`2022-blake3-aes-128-gcm`, `-aes-256-gcm`, `-chacha20-poly1305`). SIP002 and legacy whole-URL base64 are supported; plugins, `rc4-md5`, stream ciphers and UDP relay are rejected. There is no CONNECT.
- **Hysteria2**: `hy2://`/`hysteria2://`; options `auth`, `sni`/`peer` and `insecure`; no-auth servers are supported; Salamander, port hopping, `pinSHA256` and UDP relay are rejected. TCP pre-dial is skipped. Streams are wrapped in `eofDataConn`; the client cache is shared with `protocol_client_*` counters.
- **TUIC v5**: `tuic://uuid:password@host:port?version=5&sni=...&alpn=...`; `congestion_control=cubic|new_reno|bbr`, `udp_relay_mode=native|quic|disable`, `zero_rtt`, `heartbeat`, `insecure`. UDP relay is not exposed; TCP pre-dial is skipped; the client cache is shared.
- **Subscriptions/static**: `proxy/subscription.go` parses Xray/V2Ray JSON, sing-box JSON and Clash JSON/YAML; `collector.static_links_file` re-reads a local link/subscription file as `static://<path>`.

Credentials are stamped on `Proxy` before it is published to the bucket (`Check` does this); they are part of identity, so different credentials on one host:port remain distinct queue and pool entries.

## Admin UI and WebSocket

UI sources are `internal/app/adminweb/{index.html,admin.css,admin.js}` embedded by `adminassets.go`; edit the files and rebuild the binary. No external assets or CDN.

To add a tab, add the panel and tab button in `index.html`, the handler in the matching `admin*.go` file, and the entry in `routes()` in `admin.go`, then add the load and render logic in `admin.js`.

WebSocket `/ws` is token-gated like the rest of the admin surface except `/health`, `/ready`, `/` and `/static/*`:

```json
// server -> client on connect
{"type":"state","health":{...},"proxies":[...],"truncated":false,"sources":[...],"history":[...]}
// server -> client on changes
{"type":"delta","health":{...},"added":[...],"removed":[...],"updated":[...],"truncated":false}
```

The client sends nothing; bucket changes are coalesced to at most one `delta` per second, with a full heal every 60 s or after a burst.

## Performance tuning

| Symptom | Likely cause | Action |
|---|---|---|
| Checker CPU saturated | Too many self-IP URLs or high timeouts | Use 2-3 `self_ip_urls`; tune `total_timeout`/`check_budget` |
| Pool fills and the channel is full | `pool_retry_batch` too high | Lower `pool_retry_batch` (shipped: 250; interval 3m); re-probe is gated to the SLO band and the channel's bottom quarter |
| Collector starves the checker | `max_candidates_per_site` too high | Cap it at 1000; keep `max_sites_per_cycle=60`; tune `proven_low_water`/`proven_high_water` and `source_explore_percent`; plain emit archives above 1/8 of channel capacity |
| Revalidation never finishes | The pass budget is below the queue size | Raise `revalidate_max_per_pass` (30k-50k); hot entries consume the budget before cold rotation (`revalidate_cold_per_pass` 256); keep `revalidate_fresh_servers=15m` |
| Hot tail is empty | `pick_fresh_window` too short | Keep `pick_fresh_window=20m` > `revalidate_interval=15m`; recent serving success also counts inside the fresh window |
| `reval_doubt_total` rises, drops flat | Flaky checks or test services | Check `self_ip_urls` / test services; raise `demote_after_fails`; `warnRevalCapacity` reports sizing |
| `probe_outages_total` rises | Checks run, but nothing passes for 15 min | It is the probe path, not the pool: check DNS/egress, `check_url`, `self_ip_urls`; compare the `check_fail_*` classes |
| `cert_alerts_total` rises or `/health` says `certificate.expired` | The TLS pair entered the 30-day window or has expired | Replace `tls_cert_file`/`tls_key_file` (restart required; no hot reload), or delete the pair to return to the generated self-signed cert; `-check` fails on an expired configured pair |
| `collector_zero_yield_sources` > 0 | A source produces nothing | Inspect `/api/sources`; fix or remove the source |

## Release checklist

A release is a git tag `vX.Y.Z` on a commit where the tag, binary and
changelog agree. The `release` job in `.github/workflows/ci.yml` checks that
agreement and builds the artifacts; the steps below are the human part.

### Before tagging (entry criteria)

All of the following must hold on the exact commit being tagged:

1. **Gates green on that commit**: `test-race`, `quality` and `build-windows`
   in CI, plus the local commands:

   ```powershell
   gofumpt -l cmd internal proxy   # empty
   go build ./...
   go vet ./...
   go test ./... -count=1
   go test -tags with_utls ./... -count=1
   go test -tags with_utls -race ./... -count=1   # on go-srv or WSL
   golangci-lint run
   gosec ./cmd/... ./internal/... ./proxy/...
   govulncheck ./...
   go mod verify
   ```

2. **Soak by blast radius**: a change to `collector`, `checker`, `serve` or
   `storage` needs a 24-hour soak of the release candidate on `go-srv`:
   `/ready` returns 200, `stable=12`, `probe_outages_total` stays flat,
   heap/RSS stays on a plateau,
   `collector_sites_unchanged_total` and `collector_sites_skipped_not_due_total`
   rise, and `pool_write_failures_total` stays at zero. Other changes need only
   the smoke pair from item 4.
3. **Ledger**: no open P0/P1 in `problems.md`; open P2 items are acceptable and
   are named in the release notes.
4. **Smoke on the candidate binary**: `servertest/check.sh` with no FAIL,
   and one round of `servertest/stress.sh` with PASS (all three fronts).
5. **Docs**: every user-visible change is under `[Unreleased]` in
   `CHANGELOG.md`, each release section has at most one `### Type` subsection
   per type (CI fails on duplicates), and
   `./bin/protator -check -config config/config.toml` passes.

### Cutting the release

1. Bump `protatorVersion` in `internal/app/version.go` to `X.Y.Z`.
2. Replace `## [Unreleased]` with `## [X.Y.Z] - YYYY-MM-DD` and leave a fresh
   empty `## [Unreleased]`.
3. Commit `chore(release): vX.Y.Z`, then tag and push:

   ```powershell
   git tag -a vX.Y.Z -m "protator vX.Y.Z"
   git push github master --follow-tags
   ```

   (`origin` is unreachable; `github` is the canonical remote.)
4. Watch the tag pipeline: the `release` job compares the tag with
   `protatorVersion`, requires the matching CHANGELOG section, builds
   `linux/amd64` and `windows/amd64` with `-tags with_utls`, publishes
   `SHA256SUMS` and creates the GitHub release from the CHANGELOG section.

### Release candidates and hotfixes

- Pre-release soak builds are tagged `vX.Y.Z-rc.N` (same gates; `protatorVersion`
  carries the suffix while testing and drops it for the final tag of the same
  code; the release job publishes such a tag as a GitHub prerelease). A failed
  soak gets a fix and `rc.N+1`, never a moved tag.
- A hotfix is the next patch tag from `master`: minimal fix, full gate set,
  smoke pair. The 24-hour soak is waived only when the change touches neither
  `collector`, `checker`, `serve` nor `storage`, and the reason goes into the
  tag annotation.
- Never move or delete a pushed tag; a bad release becomes the next patch.

Build identity: `protator -version` prints `X.Y.Z (commit, date[, dirty])` from
VCS metadata embedded at build time; `/health` exposes `version`, `commit`,
`build_date`, `dirty`. `deploy/deploy.sh` refuses a dirty tree unless
`ALLOW_DIRTY=1` and fails unless the installed binary reports HEAD.

## Useful commands

```powershell
go test ./proxy/ -run TestName -v
go test -run '^$' -bench 'BenchmarkPickHealthy' -benchtime 1s -cpu=1 ./proxy
curl -s "http://127.0.0.1:9090/api/metrics?format=text"
go run ./cmd/protator -config config/config.toml -check
wsl -d OracleLinux_7_9 -u root -- bash -lc 'cd /mnt/i/proj/protator && go test -race ./proxy/ -run TestName -count=1'
```
