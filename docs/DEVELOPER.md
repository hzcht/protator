# Developer Guide

Comprehensive guide for contributors and maintainers of protator.

## 1. Quick Start

```powershell
# From repo root
go build ./...
go vet ./...
go test ./... -count=1

# Run from repo root (critical: config files are relative paths)
go run ./main -config config/config.toml
# Or use the management scripts:
powershell -NoProfile -ExecutionPolicy Bypass -File .\main\start.ps1
```

## 2. Project Structure

```
protator/
├── .github/
│   └── workflows/
│       └── ci.yml           # CI: Linux race suite + quality gates + Windows local gate
third_party/hysteria/  # vendored v2.14.0, pinned by a go.mod replace
├── config/                  # Configuration files
│   ├── config.toml         # Main configuration
│   ├── sites.txt           # Curated source list
│   ├── regexp.txt          # Extraction regexes
│   ├── checkers.toml       # Content test templates
│   └── sites_legacy.txt   # Pre-curation original (history only)
├── data/                    # Runtime data
│   ├── proxy.lst           # Persisted live queue
│   ├── good_proxies.last   # Audit of accepted proxies (capped: good_file_max_lines)
│   ├── candidates.lst     # Failed candidates pool
│   ├── debug_proxies.txt   # Last N validated proxies
│   └── logs/               # Rotating log files
├── main/                    # Command entrypoint (one file)
│   ├── main.go              # app.Run() stub
│   ├── OPS.md               # Operator manual (Russian)
│   ├── start.ps1            # Ops: start/restart
│   └── stop.ps1             # Ops: graceful stop
├── internal/app/            # Service wiring, admin, listeners
│   ├── proxy.go             # Run(): flags + wiring (buildPipeline, startCollector)
│   ├── doc.go               # Package documentation
│   ├── servers.go           # HTTP/HTTPS/SOCKS5 listeners
│   ├── export.go            # List distribution service
│   ├── loops.go             # Housekeeping loops (save, stats, watchdogs)
│   ├── alerts.go            # Optional watchdog webhook
│   ├── workers.go           # checkerWorkers: validation pool + supervisor
│   ├── beats.go             # Subsystem heartbeats + exposure warning
│   ├── admin.go             # Admin listener (mixed HTTP/HTTPS) + routes
│   ├── adminapi.go          # Shared admin struct, stats ring, JSON helpers
│   ├── admin_sources.go     # /api/sources, /api/sites
│   ├── adminproxies.go      # /api/proxies, revalidate, drop
│   ├── adminhealth.go       # /health, /ready, /api/metrics, /api/logs, /api/config
│   ├── adminrate.go         # Per-IP admin rate limit + body cap
│   ├── adminlive.go         # liveRow + CSV/text exporters
│   ├── adminws.go           # WebSocket hub
│   ├── adminassets.go       # //go:embed of adminweb/
│   ├── adminweb/            # Real UI files (HTML/CSS/JS)
│   ├── logfiles.go          # Rotating log sinks + in-memory tail
│   └── logging.go           # noiseWriter (TLS noise filter + goproxy WARN coalesce)
├── internal/logx/           # -debug gate (Debugf)
├── proxy/                   # Core logic
│   ├── doc.go              # Package documentation
│   ├── model.go            # Proxy, Candidate, atomic health stats
model_url.go        # Addr/URL/URLLen/AppendURL/Key
model_parse.go      # ParseProxyLine + host/port helpers
model_candidate.go  # Candidate.HasCredentials + identity key
│   ├── model_proto.go      # ProxyMeta + GeoIP/VLESS/trojan/SS accessors + query builders
│   ├── bucket.go           # Live queue, hot tail, Subscribe, PickHealthy
│   ├── bucket_live.go      # LiveList / LiveListPage + liveness scopes (admin surface)
│   ├── pick.go             # Serving-path policy: proof tiers, rankPick, betterPick
│   ├── pipeline.go         # RunCheckLoop (candidate -> pool/bucket), RevalidateSeeded
│   ├── revalidate.go       # RevalidateLoop / RevalidateMany (stale-first)
│   ├── poolloop.go         # PoolReprobeLoop (adaptive re-probe batch)
│   ├── checker.go          # Validation pipeline (Check/fullCheck) + GeoIP
│   ├── checker_probe.go    # Evidence probes: exit IP, leaks, e2e serve, transport
│   ├── checkstage.go       # Where a validation died + how long it took (check_fail_*/check_duration_*)
│   ├── collector.go        # Site scraping: rotation, cycles, emit, dedup
│   ├── collect_fetch.go    # One fetch: transport cache + response classification
│   ├── upstream.go         # ForwardDialer: failover, pick, transport
upstream_conn.go    # first-byte / proxyConn half-close wrappers
upstream_serve.go   # CONNECT supervision + relay
│   ├── dial.go             # CONNECT, SOCKS, VLESS (uTLS + REALITY), Shadowsocks
│   ├── shadowsocks.go      # ss:// parser + AEAD 2017/2022 TCP dialer
vless_reality.go    # REALITY TLS 1.3 ClientHello auth + cert verification
vless_validate.go   # early UUID/flow/pbk/sid/fp/security validation
hysteria2.go        # hy2:// parser + UDP/QUIC Hysteria2 client + TCP stream dialer
tuic.go             # tuic:// parser + canonical TUIC v5 metadata
tuic_dial.go        # TUIC v5 UDP/QUIC client + TCP stream dialer
clientcache.go      # shared QUIC client cache (Hysteria2/TUIC)
protocolclients.go  # cached-client shutdown release
│   ├── extract.go          # Extractor + the passes of Extract()
│   ├── extract_gate.go     # Which passes may be skipped (and the scans that decide)
│   ├── extract_anchor.go   # Quad-offset probes + parse-derived bounded windows
│   ├── extract_share.go    # trojan:// + vless:// share links
│   ├── extract_spys.go     # spys.one JS-obfuscated port reconstruction
│   ├── extract_base64.go   # Whole-body base64 pass + its false-positive guard
│   ├── jswrite.go          # document.write reconstruction (Proxynova/GeoNode)
│   ├── pool.go             # CandidatePool (rotating, async compaction)
│   ├── debugproxies.go     # Rolling window of freshly validated proxies
│   ├── sitestats.go        # SiteRegistry (telemetry + cooldown + priority)
│   ├── stats.go            # Process-wide counter registry (proxy.Stats)
│   ├── guard.go            # RecoverPanic / GuardedSend (panic -> log + counter)
│   ├── config.go           # TOML config structs + load/validate
config_defaults.go  # per-section default helpers
│   ├── store.go            # File readers (sites, queue, regex) + line helpers
│   ├── store_write.go      # Atomic writers: sites, queue, good-file rotation, temp sweep
│   ├── provenidx.go        # Warm-tier sidecar: save/restore proof of life on restart
│   ├── socks5_server.go    # RFC 1928 SOCKS5 front-end
│   ├── tlsutil.go          # Cert loading / self-signed generation
│   ├── browser.go          # Playwright headless fallback
│   ├── sticky.go           # Connection/session pinning (LRU pool)
│   ├── transport.go        # ProxyTransport (request-level failover + block detection)
│   └── testdata/           # Extraction regression fixtures (captured pages)
├── util/                    # Deprecated legacy stub (keep as-is)
└── docs/                    # Architecture, package map (ARCH.md), Developer guide, extractor/regex notes
```

## 3. Key Design Principles

### 3.1 Lock-free health stats
`Proxy` uses `sync/atomic` for all health fields (`consecFails`, `okTotal`, `latencyEMA`, `lastCheck`, `lastOK`, `inFlight`). **Never add a mutex to `Proxy`** — serving path must stay allocation-free and non-blocking.

### 3.2 Blocking emit is intentional
`Collector.emit()` does a blocking send to the candidate channel. **Do not "optimize" to non-blocking** — dropping candidates hurts completeness under load. The channel buffer (10k) and checker throughput are the backpressure mechanism.

### 3.3 Tiered picking is mandatory
`PickHealthy` samples by evidence tier: `hot` → `freshPool` → whole queue. With 1.5% proven share, uniform sampling lands on unvalidated proxies ~99% of the time. **Do not simplify to uniform sampling**.

### 3.4 Source attribution is metadata, not garbage
`CandidatePool` lines may carry `\t<source-url>` suffix. `parsePoolLine` handles both forms. Legacy lines without suffix load with empty source — **honest, not fake**.

### 3.5 `pick_fresh_window` must outlast `revalidate_interval`
Between two revalidation passes the freshly-validated set is all the picker has to aim at. A shorter window empties it silently. `fillDefaults` warns at startup if they conflict.

### 3.6 Admin mixed listener
Single port answers both HTTP and HTTPS by sniffing first byte (`0x16` = TLS). `newAdminServer` wires `ErrorLog` to `noiseWriter`. **Never bypass with a fresh logger** — TLS handshake noise will flood logs.

## 4. Adding a New Protocol

1. **Model** (`proxy/model.go`):
   - Add schema constant to `validSchema()`
   - Add fields to `Candidate` and `Proxy` if needed
   - Update `ParseProxyLine` and `URL()`/`Key()`

2. **Dial** (`proxy/dial.go`):
   - Add case to `dialProxy()` switch
   - Implement `dialNewProto()` with proper timeout/context handling
   - Return `net.Conn` that wraps the protocol

3. **Checker** (`proxy/checker.go`):
   - Add to `probe_order` default in `fillDefaults`
   - Add case to `transportFor()` for custom `DialContext`
   - Update `needsConnect()` if protocol doesn't use CONNECT
   - Ensure `fullCheck()` handles the new schema

4. **Config** (`proxy/config.go`):
   - Add schema to `validSchema()`
   - Add any protocol-specific config fields

5. **Tests**: Add integration test in `proxy/pipeline_test.go` or new `*_test.go`

## 5. Testing

```powershell
# All tests
go test ./... -count=1

# Single test with verbose output
go test ./proxy/ -run TestCandidatePoolKeepsSource -v

# Integration test (fake site → candidate → validation → queue → disk)
go test ./proxy/ -run TestPipeline -v

# Admin tests
go test ./internal/app/ -run TestAdmin -v
```

### Test Conventions
- Use `t.TempDir()` for all file I/O
- No network access in unit tests (use in-test CONNECT proxy from `proxy/pipeline_test.go`)
- Loop contracts are pinned by dedicated test files (`proxy/revalidate_test.go`, `proxy/poolloop_test.go`, `proxy/collector_test.go`, `proxy/bucket_wait_test.go`, the admin WS token gate in `internal/app/adminws_test.go`) — extend the matching file instead of inventing a parallel one
- Parser fuzz targets live in `proxy/fuzz_test.go` (proxy lines, credential columns, share links); a new hostile-seed corpus belongs there, never in a log message with a credential value
- `internal/app/adminrate_test.go` covers the real limiter; `newTestAdminBucket` deliberately raises the per-minute budget so the admin suite does not trip it
- `go test -race` does not build on the Windows box itself (no gcc/cgo) — run it on the build server or through WSL, see below
- Live VLESS e2e tests (`proxy/vless_live_test.go`) are opt-in and skip unless `PROTATOR_LIVE_VLESS_SUB` names an Xray client subscription JSON (file path or http URL). They validate extraction, URL round trip, the serving transport and the full checker against a real server; nothing prints the subscription's credentials. Run them from the build server:
  `PROTATOR_LIVE_VLESS_SUB=http://192.168.31.137:8080/vpn1.json go test -tags with_utls ./proxy -run TestLiveVLESS -v`
- Live protocol tests (`proxy/live_links_test.go`) are opt-in via `PROTATOR_LIVE_LINKS` (path or URL to one share link per line, `#safe-label` names the subtest; links carry real secrets and are never printed). Against the server test harness (`/opt/proj/.live/links.txt`, sing-box on `127.0.0.1:19443–19448`: VLESS+TLS/Vision, VLESS+REALITY, Trojan, Shadowsocks, Hysteria2, TUIC):
  `PROTATOR_LIVE_LINKS=/opt/proj/.live/links.txt go test -tags with_utls ./proxy -run '^TestLiveLinks$' -v`

### Build/test server (`go-srv`)

The LAN server at `192.168.31.137` (ssh host `go-srv` from WSL, key auth) is
the preferred Linux build/race/live-test host: go1.27.5, gcc, gofumpt,
golangci-lint, gosec, govulncheck and the running VLESS server (sing-box on
:8443, subscription behind nginx on :8080) are all there. All code lives in
`/opt/proj` on that host; sync the working tree from Windows/WSL with:

```bash
rsync -az --delete --exclude 'bk/' --exclude '.opencode/' --exclude 'data/' \
  --exclude '*.exe' --exclude '*.log' --exclude 'config/sites_legacy.txt' \
  --exclude '.live/' \
  /mnt/i/proj/protator/ go-srv:/opt/proj/
ssh go-srv 'cd /opt/proj && go test -tags with_utls -race ./... -count=1'
```

The module cache is preloaded under `/home/serge/go/pkg/mod`; `go mod verify`,
`golangci-lint run`, `gosec ./main/... ./internal/... ./proxy/... ./util/...`
and `govulncheck ./...` all run there exactly as CI does.

The live protocol harness lives in `/opt/proj/.live/` (excluded from the
rsync delete, mode 700 because it holds generated keys/credentials):
`sing-box.json`, `cert.pem`/`key.pem` (self-signed `live.test`), `links.txt`
and `pid`. It is a separate sing-box instance on loopback ports
19443–19448 and does not touch production (`/etc/sing-box/config.json`,
:8443). Restart it with:

```bash
ssh go-srv 'cd /opt/proj/.live && { kill "$(cat pid)" 2>/dev/null || true; }; \
  setsid nohup /usr/local/bin/sing-box run -c sing-box.json \
  >sing-box.log 2>&1 </dev/null & echo $! > /opt/proj/.live/pid'
```

The production sing-box refreshes on a timer; if a live test hits that restart
window, retry once.

### Deployment (`deploy/`)

- `deploy/protator.service` — hardened systemd unit for the `/opt/proj` layout
  (working dir `/opt/proj`, binary `/opt/proj/bin/protator`, writes limited to
  `data/` and `config/`). On `go-srv` port `8443` belongs to sing-box, so set
  `server.listen_https` to a free port before enabling it.
- `deploy/deploy.sh` — builds with `-tags with_utls`, atomically replaces
  `bin/protator`, runs `-check` against the config, restarts the unit when it
  is enabled, and optionally waits for `READY_URL`:
  `REPO=/opt/proj READY_URL=http://127.0.0.1:9090/ready ./deploy/deploy.sh`.
  First install: `sudo install -m 0644 deploy/protator.service
  /etc/systemd/system/protator.service && sudo systemctl daemon-reload &&
  sudo systemctl enable --now protator`.

### Race detector via WSL

The Windows box has no gcc, so `-race` cannot compile there. The
OracleLinux_7_9 (WSL1) distro runs the full race suite:

```powershell
wsl -d OracleLinux_7_9 -u root -- bash -lc 'cd /mnt/i/proj/protator && go test -race ./... -count=1'
```

- Toolchain: go1.27.5 on the build server, go1.27.3 in WSL `/usr/local/go` (shims in `/usr/local/bin`), side by
  side with yum's go1.20.12 — the latter is too old even to parse the module's
  `go 1.26.1` directive, don't let `go version` inside WSL fool you. gcc
  4.8.5 / glibc 2.17 are enough for TSAN; verified on WSL1.
- WSL1 returns a malformed IPv4 `IP_TOS` control message to quic-go. The
  Hysteria2/TUIC tests therefore bind IPv6 loopback (`::1`) there; the
  production path is unaffected.
- `sing-vmess` Vision reflects into `crypto/tls` internals, which trips
  `checkptr` under `-race`. The Vision e2e test is tagged
  `with_utls && !race`; the plain VLESS e2e runs in the race build, so the
  request/response path is still covered. Run the Vision e2e without `-race`.
- Quoting through PowerShell: single-quote the whole bash command. Double
  quotes make PowerShell expand `$(...)` before bash ever sees it, and the
  leaked Windows `PATH` (parens and all) then breaks bash parsing.
- For anything multi-step, write a script file and run
  `tr -d '\r' < script.sh > /tmp/s.sh && bash /tmp/s.sh`: CRLF from Windows
  writers kills bash, and inline one-liners have twice silently skipped
  statements when a connection dropped.
- Full suite under `-race` takes a few minutes; a single package probe ~25 s.
  A WSL binary built with `go build -o ... ./main` also runs the real server
  under Linux for memory/CPU measurements — work on a scratch copy of
  `config/` + `data/`, never the production files.

### CI

`.github/workflows/ci.yml` (added 2026-11; there was none before) runs on
every push to master and every PR:

- **ubuntu** — `go test -tags with_utls ./... -race -count=1`: the race detector now runs
  automatically on every change; the WSL workflow above is for local
  iterations only.
- **quality** - `go mod verify`, `golangci-lint`, `gosec` over `./main/... ./internal/... ./proxy/... ./util/...` (vendored third_party excluded), and `govulncheck ./...` on Go 1.27.5. Findings block the merge.
- **windows** - the local gate verbatim: `go build ./...`, `go vet ./...`,
  `gofmt -l main proxy util` (must stay silent), plus `go test ./... -count=1`.
  The gofmt step prints the offending files instead of failing on a bare
  `test -z` — it failed for months without a readable reason before that change.
- Ubuntu additionally re-runs the CONNECT/SOCKS5/pool/transport tests with
  `-count=2` under `-race`; flaky tunnels and pool eviction rarely repeat on a
  single pass.

Checkout EOL is pinned by `.gitattributes` (`* text=auto eol=lf`). Without it
the windows-latest runner inherits `core.autocrlf=true`, writes every file as
CRLF, and `gofmt` — which always prints LF — reports all of `main proxy util`
as unformatted while `build` and `vet` (both CRLF-tolerant) pass. That was the
whole content of the first six red builds.

Baseline as of this pass: 221 test/benchmark/fuzz functions; `go test
-cover` reports `protator/proxy` 73.1%, `protator/main` 50.0%. The largest
remaining gaps are `browser.go` (Playwright fallback, default-off) and the
three listener front ends.

staticcheck v0.4.7 crashes on go1.26.1 (IR nil-deref on every package), so
`go vet` plus the CI race run are the static analysis until an update fixes
the toolchain.

## 6. Logging Conventions

The default log level is quiet: startup/wiring, listeners, the one-minute
queue stats, warnings/errors and shutdown. Per-site collector lines,
per-candidate checker lines, revalidation per-proxy failures and per-dial
serve failures use `logx.Debugf` (`internal/logx`) and appear only with
`-debug` / `start.ps1 -Debug`.

Prefix every log line with component:
```go
log.Printf("collector: %s -> %d candidates", site, len(cands))
log.Printf("checker: added %s queue=%d", p.URL(), bucket.Len())
log.Printf("serve: CONNECT %s via %s dial failed: %v", addr, p.URL(), err)
log.Printf("revalidate: dropped %s (%v)", p.URL(), err)
```

`noiseWriter` (in `internal/app/logging.go`) filters:
- Stdlib `TLS handshake error from` → dropped entirely
- Goproxy `[n] WARN: Error dialing to host:port` → coalesced (1 line per 30s per target)

## 7. Configuration

Defaults live in `Config.fillDefaults()` (`proxy/config_defaults.go`); `config/config.toml` mirrors them with comments. **Change both** when adding new tunables.

### Key configs for developers
```toml
# Debug: last N freshly validated proxies (one URL per line)
debug_proxies_file = "debug_proxies.txt"
debug_proxies_max = 50

# Pool cap (checker throughput ~72k/hr, so 200k ≈ 3h of work)
max_candidates = 200000

# Collector caps (prevent huge lists from starving checker)
max_sites_per_cycle = 60
max_candidates_per_site = 1000
```

## 8. Common Pitfalls

| Pitfall | Consequence | Fix |
|---------|-------------|-----|
| Run from `main/` | Relative `config/`/`data/` paths do not resolve there, so startup fails on a missing config; the old stale `main/config/` duplicate that made it "work" was archived on 2026-11-30, and `warnNestedLayout` now logs a warning | Run from repo root: `go run ./main -config config/config.toml` |
| Add mutex to `Proxy` | Serving path contention, allocations | Use `sync/atomic` only |
| Make `emit` non-blocking | Lost candidates under load | Keep blocking; channel buffer is backpressure |
| Shorten `pick_fresh_window` below `revalidate_interval` | Picker falls back to unproven bulk | Keep `pick_fresh_window > revalidate_interval` |
| Bypass `noiseWriter` for admin listener | TLS handshake noise floods logs | Use `newAdminServer(a, logNoise)` |
| Modify `CandidatePool` lines directly | Breaks source attribution | Use `Add`/`Batch`/`Good` methods |
| Put the worker stop channel in `buildPipeline`'s defers | Every worker exits before the first request | Stop them from `main` (`checkerWorkers.stopAndWait`) |
| Add `default:` to `RunCheckLoop`'s select | Idle workers spin the CPU at 100% | Let the select block; regression-test asserts it |
| Move the pool rewrite back under `mu` | Checker stalls for every fsync | Use `compactAsync` (snapshot → write → flush) |
| Call `log.Fatalf` outside a bind path | Skips every defer: no queue save | Log and keep serving |
| Read `Len()` in `/ready` | Supervisor keeps a dead proxy in rotation | Use `Bucket.ProvenCount` |
| Dedup or probe by host:port alone | Same socket over http and socks5, or with different `user:pass@`, is a different proxy | Bucket dedup is by full URL incl. credentials — key on `Key()`, never host:port |
| Poll a waiting loop with `time.After` | A fresh timer is allocated per iteration on hot paths | Reuse one caller-owned `time.Timer` (`waitQueue`, `proxy/bucket.go`) |
| Feed credentialed tokens to the anonymous passes | Wasted check: an anonymous probe of an auth socket is 407/dead | The extractor blanks credentialed tokens first; contract in `docs/REGEX.md` |
| Let the connection key outrank the session key | `X-Sticky-Session` is read, then silently ignored: every front sets a connection key on every request, so the header never reaches `PinPool` | `pinKeyFrom` prefers the session; a named session is the only key that survives connection churn |
| Forward a client `X-Proxy-*` header | It names the tool (and the session id) in the target's own logs | `stripControlHeaders` removes the whole family before the request is forwarded, on both the plain and the CONNECT path |
| Hardcode ports in tests | Flaky on CI | Use `net.Listen("tcp", "127.0.0.1:0")` |
| Bind forward fronts on a non-loopback address with no `proxy_auth` | The daemon warns loudly; `require_proxy_auth = true` makes it a startup error | Set `server.proxy_auth = ["user:pass"]` or bind loopback; `deny_destinations` blocks literal private/loopback targets (`destination_denied_total`) |
| Add a new subscription format in the collector | The extractor already routes recognised documents through `ParseSubscription` | Extend `proxy/subscription.go` (return `ok=false` for unrelated JSON) and add a case to `proxy/subscription_test.go` |
| Unwrap a QUIC stream before returning it as `net.Conn` | quic-go may return `(n>0, io.EOF)` when FIN arrives with the last bytes; `crypto/tls` treats that as a plain error and drops the record (HTTPS through TUIC/Hysteria2 failed with EOF) | TUIC and Hysteria2 wrap the stream in `eofDataConn` (`proxy/upstream_conn.go`): data first, EOF on the next Read, `CloseWrite` forwarded |
| Let a Windows checkout pick its own EOL (`core.autocrlf=true`) | Files land as CRLF, `gofmt -l` lists every Go file, the CI `build-windows` gofmt gate goes red while `build`/`vet` stay green | `.gitattributes` pins `* text=auto eol=lf`; never give Go files `eol=crlf` |
| Launch `start.ps1` through a pipe (`\| Out-File`, `Tee-Object`) from a background shell | The daemon inherits the pipe's stdout, so the shell never exits; when the harness kills it on timeout it takes `main.exe` with it — a silent hard kill with **no** `stop.ps1` line and nothing in `instance_err.log` | Detach the launcher: `Start-Process powershell -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-File','main\start.ps1' -WindowStyle Hidden -RedirectStandardOutput <file> -RedirectStandardError <file>` |

## 9. Debugging

### Live proxy for manual testing
```powershell
# data/debug_proxies.txt has the last 50 validated proxies
Get-Content data/debug_proxies.txt | Select-Object -Last 5
# Copy one URL, test in browser:
# curl -x socks5://1.2.3.4:1080 https://httpbin.org/ip
```

### Metrics
```powershell
# Counters + per-second rates + gauges (call twice for a rate window)
Invoke-RestMethod http://127.0.0.1:9090/api/metrics

# Prometheus text format
Invoke-WebRequest http://127.0.0.1:9090/api/metrics?format=text

# Per-category log tail, no SSH
Invoke-RestMethod "http://127.0.0.1:9090/api/logs?category=collector&limit=50"
```
Every counter lives in `proxy/stats.go`; a loop or failure mode with no
counter is invisible during an incident, so add one when you add a subsystem.
The 1-minute `queue:` line already prints the rates (serve, dial-fail,
eviction, checks) alongside the queue counts.

### Reading the validation funnel

`proxy/checkstage.go` is the whole story: `Check` names its stage, wraps the
error so `stagedError` records exactly one `check_fail_<stage>_total`, and
records one `check_duration_<band>_total` per **fresh** check.

| What you see | What it means |
| --- | --- |
| `check_fail_predial_total` | the socket itself never opened — the proxy is gone |
| `check_fail_ip_total` | reached, but the exit-IP probe failed — usually the biggest bucket |
| `check_fail_e2e_total` | tunnel established, the end-to-end probe failed |
| `check_fail_content_total` | body did not come back as expected |
| `check_fail_budget_total` | died at `check_budget` — the per-candidate deadline, not a verdict on the proxy |
| `check_tls_honest_total` / `check_tls_forged_total` / `check_tls_inconclusive_total` | the exit-honesty probe: the exit presented a chain real roots accept / a chain no verifier accepts (~90% of free exits — see problems-archive.md §30.7) / no verdict (tunnel failed, timeout). Evidence only — `freshnessRank`'s honesty preference orders picks, nothing is dropped |
| `check_duration_gt_230s_total` | anything growing here means a stage is not honouring its deadline |
| `check_tcp_dials_total / checks_total` | ~1.0 is healthy; ~3 means one pre-dial per protocol crept back in |
| `reval_checked_total` | revalidations, deliberately absent from the duration histogram |

Adding a stage: give it a `checkStage` constant, wrap the error with
`stageErr(err, stage)` at the return site, and add the matching
`check_fail_*_total` to `stats.go` (`Snapshot` **and** `Reset` both — a
counter missing from `Reset` survives across tests).

### Reading the serving funnel

The validation funnel says why a *candidate* was rejected; the serving funnel
(`proxy/stats.go`, written by `proxy/upstream.go` and `proxy/transport.go`)
says what a *served request* cost.

| What you see | What it means |
| --- | --- |
| `serve_dial_le_*` … `serve_dial_gt_10s_total` | time until the upstream connection is established — the full TTFB on the CONNECT and SOCKS5 fronts, most of it on plain HTTP |
| `serve_ttfb_le_*` … `serve_ttfb_gt_10s_total` | plain HTTP only: request start to response headers, retries and block-page failover included |
| `serve_attempts_1_total` … `serve_attempts_4plus_total` | successful dial calls bucketed by how many of `serve_retries` they burned; a fat 4+ bucket is a retry storm before `served_ok` starts to fall |
| `serve_queue_waits_total` / `serve_queue_wait_ns_total` | requests that found the queue empty and the time they spent blocked (one increment per request, not per 500 ms poll) |

### Other counters from the 2026-11 pass

| Counter | What it measures |
| --- | --- |
| `credentialed_emitted_total` / `credentialed_pooled_total` | credentialed candidates found in pages / that reached the candidate pool |
| `credential_checks_total` / `credential_checks_passed_total` | checks attempted on credentialed candidates / that passed |
| `fail_closed_would_reject_total` | lenient picks that `serve_require_proven` would have refused (shadow only; `/ready` and the default policy are unchanged) |
| `via_proxy_schema_skipped_total` | collector via-proxy retries rejected before dialing because the schema cannot tunnel |
| `webhook_sends_total` / `webhook_failures_total` | `[alerts]` deliveries attempted / failed |
| `admin_rate_limited_total` | mutating admin requests rejected with 429 (the token check runs first) |

Both latencies use the same absolute buckets (100 ms, 500 ms, 1 s, 3 s, 10 s,
+∞) implemented by `DurationBands`; they are cumulative counters, so read them
as deltas between two snapshots. `serve_dial` is observed once per dial call,
except `ServeConnect`, which observes once per client request when the 200 goes
out — that is the number the client actually waited for.

### Profiling
```powershell
# CPU profile, 30s (pprof is served on the admin port, behind admin_token)
go tool pprof http://127.0.0.1:9090/debug/pprof/profile?seconds=30
```

### Admin API inspection
```powershell
Invoke-RestMethod http://127.0.0.1:9090/health
Invoke-RestMethod "http://127.0.0.1:9090/api/proxies?scope=hot&format=text"
Invoke-RestMethod http://127.0.0.1:9090/api/sources
Invoke-RestMethod http://127.0.0.1:9090/api/config
```

### Benchmarks

```powershell
go test ./proxy/ -run XXX -bench . -benchtime 200x
```

`pick_bench_test.go` covers the five hot paths (pick, live page, queue save,
pool add, pin set). `LiveListPage` once spent 146k allocations per admin
request because the sort comparator called `Key(); never build a URL inside a
comparator.

### Log categories
```
logs/collector.log   - site scraping, extraction, retries
logs/checker.log     - validation pipeline, accept/reject reasons
logs/serve.log       - dial events, failover, evictions
logs/system.log      - queue stats, pool reprobe, revalidation, admin, noise
```

## 10. VLESS / Trojan Development

### VLESS URL format
```
vless://<uuid>@<host>:<port>?flow=<flow>&sni=<sni>&pbk=<base64url>&sid=<sid>&spiderX=<path>&fp=<fingerprint>
```

### REALITY support
1. Server provides `pbk` (base64url X25519 pubkey), `sid` (hex short ID), optional `flow`, `fp`.
2. `dialVLESSReality` uses uTLS TLS 1.3 key share + HKDF-SHA256 `REALITY`, replaces `legacy_session_id` with AES-GCM, and verifies REALITY Ed25519 certificate authentication. The token must be written to `hello.Raw[39:71]` as well as `hello.SessionId`; uTLS sends `Raw`.
3. The VLESS request header, response, `xtls-rprx-vision` padding, `commandPaddingDirect` and direct splice are handled by `github.com/sagernet/sing-vmess/vless`. Build Vision with `-tags with_utls`; without the tag the dialer rejects the flow explicitly.
4. `spider`/`spiderX` is preserved but not emitted on the data stream.
5. Invalid UUID/flow/pbk/sid/fp/type/security combinations are rejected at extraction and persistence by `validateVLESSParams`.

### Testing VLESS / trojan locally
```go
// VLESS: uuid + flow/sni/pbk/sid/spider + noTLS (security=none) — 7 args
p := &proxy.Proxy{Schema: "vless", Host: "test.example.com", Port: 443}
p.SetVLESS("uuid...", "xtls-rprx-vision", "test.example.com", "pbk...", "sid...", "spider...", false)

// Trojan: password + optional SNI ("" = host) + noTLS (security=none) — 3 args
t := &proxy.Proxy{Schema: "trojan", Host: "node.example.com", Port: 443}
t.SetTrojan("password", "node.example.com", false)
```

Credentials must be stamped on the `Proxy` **before** it is published to the
bucket (`Check` does this pre-publication): they are part of the identity the
same way host:port is — two trojan entries on one host with different
passwords are distinct candidates, pool lines and queue rows everywhere.

### Shadowsocks (`ss://`)

`proxy/shadowsocks.go` implements TCP Shadowsocks directly: no plugin, no UDP
relay, no separate client lifecycle.

- Supported: `aes-128-gcm`, `aes-256-gcm`, `chacha20-ietf-poly1305` (2017 AEAD)
  and `2022-blake3-aes-128-gcm`, `2022-blake3-aes-256-gcm`,
  `2022-blake3-chacha20-poly1305` (SIP022). The PSK for 2022 methods is
  base64 and must decode to exactly the method's key length.
- Rejected at extraction: `rc4-md5`, stream ciphers, any non-empty `plugin=`
  query, bad base64, and unknown methods. Every rejected link would otherwise
  enter the pool and fail every check forever.
- SIP002 forms: `ss://base64(method:password)@host:port`,
  `ss://method:password@host:port` (percent-encoded), and the legacy
  whole-URL base64 form. `ss://` links always carry an explicit schema, so the
  checker skips `probe_order`; the TCP pre-dial is still valid because SS is
  TCP-only.
- Identity includes the method and password (`Candidate.key` and
  `Proxy.URL`), so one host:port with two different keys stays two entries.
- Tests: `proxy/shadowsocks_test.go` covers parser forms, SS2022 key handling,
  round-trip persistence, extraction, the checker's metadata stamp, and a
  local client/server exchange for both 2017 and 2022 framing.

### Hysteria2 (`hy2://` / `hysteria2://`)

`proxy/hysteria2.go` uses `github.com/apernet/hysteria/core/v2`. The server is
UDP/QUIC + HTTP/3 auth; `SetHy2(auth, sni, insecure)` supplies credentials and
TLS behavior. `hy2` (and input alias `hysteria2`) always carries an explicit
schema and skips checker TCP pre-dial. Optional auth means no-auth servers are
valid. Accepted query fields are `auth`, `sni`, `peer`, `insecure`,
`allowInsecure`, `allow_insecure`, `skip-cert-verify`, `skip_cert_verify`.
Unsupported Salamander obfuscation, port hopping, `pinSHA256`, and UDP relay
are rejected at extraction. `dialHysteria2` opens a normal TCP stream through
the Hysteria2 client with a cancellable total timeout, closes late results, and
closes the client on `hy2Conn.Close`. Canonical `Proxy.URL` uses `hy2://`,
escaped auth, optional `sni`, optional `insecure=1`, and round-trips through
`ParseProxyLine`. Identity includes auth, SNI, and insecure in addition to
host/port. Tests `proxy/hysteria2_test.go` cover parsing, URL round-trip,
extraction, checker pre-dial skipping, local real Hysteria2 server e2e,
HTTP transport e2e, and concurrent stress.

### TUIC v5 (`tuic://`)

`proxy/tuic.go` parses `tuic://uuid:password@host:port` and
`proxy/tuic_dial.go` uses `github.com/sagernet/sing-quic/tuic`.
`SetTUIC(TUICMeta)` supplies UUID/password, `sni`, `alpn`, `insecure`,
`congestion_control`, `udp_relay_mode`, `zero_rtt`, and `heartbeat`.
Only `version=5`, `cubic`/`new_reno`/`bbr`, and `native`/`quic`/`disable` relay
modes are accepted; UDP relay itself is not exposed. `dialTUIC` skips TCP
pre-dial, opens UDP/QUIC with TLS keying-material exporter authentication, and
returns a normal TCP stream. It uses independent client setup context plus
per-call timeout, cancellation, `GuardedSend`, `RecoverPanic`, and client
cleanup. Canonical `tuic://` output round-trips through `ParseProxyLine`;
credentials and all transport metadata join `Candidate.key`. `schema=tuic`
export is supported. `proxy/tuic_test.go` covers unit, URL, extraction,
cancellation, concurrent stress, and real local `tuic.Service` e2e.

## 11. Admin UI Development

The UI lives in real files — `internal/app/adminweb/{index.html,admin.css,admin.js}` — embedded by `internal/app/adminassets.go` (`indexHTML`/`adminCSS`/`adminJS` are the embedded vars, not the source). Edit the files and rebuild the binary; no external assets/CDN.

### Adding a new tab
1. Add `<section id="newtab" class="panel">` + the tab button in `<nav class="tabs">` in `adminweb/index.html`
2. Add the API handler in the file for its subject (`admin_sources.go`, `adminproxies.go`, `adminapi.go`) and wire it into `routes()` in `admin.go`
3. Add `loadNewtab()` + render function in `adminJS` (i.e. in `adminweb/admin.js`)

### WebSocket protocol
```json
// Server → Client (on connect + every bucket change)
{"type": "state", "health": {...}, "proxies": [...], "sources": [...], "history": [...]}
{"type": "update", "health": {...}, "proxies": [...], "history": [...]}

// Client → Server: none (passive, keep-alive only)
```

## 12. Performance Tuning

| Bottleneck | Symptom | Fix |
|------------|---------|-----|
| Checker CPU 100% | `total_timeout` too high, too many self-IP URLs | Reduce `self_ip_urls` to 2-3, lower `total_timeout` |
| Pool fills, channel full | `pool_retry_batch` too large | Reduce to 1000 (3m interval = ~5.5/sec) |
| Collector starves checker | `max_candidates_per_site` too high | Cap at 1000, enable `max_sites_per_cycle=60` |
| Revalidation never finishes | `revalidate_max_per_pass` too low / queue too large | Increase to 30k-50k, enable `revalidate_fresh_servers` |
| Hot tail empty | `pick_fresh_window` < `revalidate_interval` | Set `pick_fresh_window=20m`, `revalidate_interval=15m` |
| Pool churns without cause | `reval_doubt_total` rising, `reval_dropped_total` flat | Checks are flaky, not the pool: raise `demote_after_fails` (2-3) or fix `self_ip_urls`; the startup `warnRevalCapacity` line names the sizing problem when it is capacity |
| Sources burn cycles silently | `collector_zero_yield_sources` > 0, stats log names them | Not a bug by itself: open `/api/sources`, then fix or remove the source. The line appears after `site_zero_yield_cycles` fetches and repeats at most every 10 min |

## 13. Release Checklist

```powershell
# From repo root
go fmt ./...
go vet ./...
go test ./... -count=1
go build ./...

# Update version in internal/app/proxy.go if needed
# Tag: git tag vX.Y.Z && git push --tags
```

## 14. Useful Commands

```powershell
# Format check
gofmt -l main proxy util

# Single test with race detector (no gcc on Windows — run via WSL, see §5)
wsl -d OracleLinux_7_9 -u root -- bash -lc 'cd /mnt/i/proj/protator && go test -race ./proxy/ -run TestName -count=1'

# Profile the running process (served on the admin port, behind admin_token)
go tool pprof http://127.0.0.1:9090/debug/pprof/profile?seconds=30

# Counters and rates (Prometheus scrape format)
curl -s "http://127.0.0.1:9090/api/metrics?format=text"

# Check config without starting
go run ./main -config config/config.toml -check
# Or: powershell -File .\main\start.ps1 -Check
```

---

*Keep this guide updated when adding features or changing architecture.*
