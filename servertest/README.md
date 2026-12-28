# servertest: does our proxy actually serve?

Runs `urls.txt` through the three front ends and reports PASS, FAIL or WARN
for each endpoint, including:

- the latency and HTTP status of each endpoint;
- which front served it (HTTP CONNECT, HTTPS or SOCKS5);
- **rotation** — how many distinct exit IPs the pool returned for N requests to
  an echo endpoint (a rotating forward proxy must return more than one);
- **leak check** — the body must not contain our own direct IP;
- **rule checks** — the config's `waste_hosts` short-circuit and
  `block_connect` rejection must still work.

## Usage

```powershell
# defaults: http=127.0.0.1:8888 https=127.0.0.1:8443 socks5=127.0.0.1:1080
powershell -File servertest/check.ps1

# custom front ends, more rotation samples, HTTPS only
powershell -File servertest/check.ps1 -HttpFront http://10.0.0.5:8888 `
    -HttpsFront https://127.0.0.1:8443 -Socks 127.0.0.1:1080 -Runs 12
```

```bash
chmod +x servertest/check.sh
./servertest/check.sh                       # defaults
RUNS=12 FRONTS=https ./servertest/check.sh  # 12 rotation samples, HTTPS only
```

`check.sh` reads its settings from environment variables (`HTTP_FRONT`,
`HTTPS_FRONT`, `SOCKS`, `ADMIN`, `URLS_FILE`, `TIMEOUT`, `RUNS`, `FRONTS`);
`check.ps1` accepts the matching parameters (`-HttpFront`, `-HttpsFront`,
`-Socks`, `-UrlsFile`, `-TimeoutSec`, `-Runs`, `-Fronts`).

The exit code is 0 when every test passes and 1 when any test fails or a
front end is unreachable.

`curl` is the only dependency (it ships with Windows 10+ and every Linux).

### Load test (`stress.sh` / `stress.ps1`)

`servertest/stress.sh` sends concurrent requests to one front and reports the
success rate, latency percentiles, distinct exit IPs and app counter deltas
(`FRONT=http|https|socks5`, `REQUESTS`, `CONC`, `URL`, `SUCCESS_PCT`, `P99_MS`,
`SETTLE`; endpoints via `HTTP_FRONT`, `HTTPS_FRONT`, `SOCKS`, `ADMIN`,
`TIMEOUT`). Set `ADMIN_TOKEN` to `server.admin_token` to collect metrics and
health counter deltas (`/health` is public; `/api/metrics` is token-gated).
Set `PROXY_AUTH` to a configured `server.proxy_auth` entry (`user:pass`) when
front auth is on; curl sends it via `--proxy-user` on all three fronts.
Percentiles use a portable awk sort (mawk has no `asort`).

`servertest/stress.ps1` runs the same load test on Windows with parameters
instead of env vars: `-Front`, `-Concurrency`, `-Requests`, `-Url`,
`-SuccessPct`, `-P99Ms`, `-SettleSec`, `-Admin`, `-HttpFront`, `-HttpsFront`,
`-Socks`, `-TimeoutSec`. It has no token or proxy-auth options; use `stress.sh`
when `admin_token` or `proxy_auth` is set.

```powershell
powershell -File servertest/stress.ps1 -Front socks5 -Concurrency 20 -Requests 400
```

### Two curl flags that are easy to get wrong

- **HTTPS proxy**: `-k` relaxes verification of the *target* only. The proxy's
  own self-signed certificate requires `--proxy-insecure`; without it, requests
  through the HTTPS front fail with `SEC_E_UNTRUSTED_ROOT` (curl exit 52/56).
  The scripts pass both flags.
- **HTTPS proxy support** requires curl 7.52 or later. With an older curl the
  `https` front cannot be tested; use `http` or SOCKS5. Check the version with
  `curl --version`. In PowerShell 5.1, `curl` on its own is an alias for
  `Invoke-WebRequest`, so run `curl.exe` or use the scripts.
