# Free proxy list — validated anonymous HTTP, HTTPS, SOCKS4 and SOCKS5

> Updated every 10 minutes. Every entry passed anonymity and connectivity checks; no credentials are included.

Updated (UTC): 2027-01-02T09:50:01Z

## Download

- [all.txt](https://raw.githubusercontent.com/hzcht/protator/proxies/all.txt)
- [fast.txt](https://raw.githubusercontent.com/hzcht/protator/proxies/fast.txt) — 14 proxies (2+ successful checks, latency ≤ 2s)
- [proxies.json](https://raw.githubusercontent.com/hzcht/protator/proxies/proxies.json) — schema/host/port/country/latency metadata
- [badge.json](https://raw.githubusercontent.com/hzcht/protator/proxies/badge.json) — shields.io endpoint badge
- [http.txt](https://raw.githubusercontent.com/hzcht/protator/proxies/http.txt) — 51 proxies
- [https.txt](https://raw.githubusercontent.com/hzcht/protator/proxies/https.txt) — 19 proxies
- [socks4.txt](https://raw.githubusercontent.com/hzcht/protator/proxies/socks4.txt) — 19 proxies
- [socks5.txt](https://raw.githubusercontent.com/hzcht/protator/proxies/socks5.txt) — 17 proxies

One `host:port` per line. `stats.json` carries counts and the stale flag.

| Protocol | Proxies |
| --- | ---: |
| http | 51 |
| https | 19 |
| socks4 | 19 |
| socks5 | 17 |
| **Total** | **106** |
| fast (≤2000 ms, ≥2 checks) | 14 |

## Validation

Entries come only from public sources listed in protator's `sites.txt` (never local files or subscription imports) and contain no credentials. Selection: proof of life within 30 minutes, at least 1 successful check with zero serving failure streaks, latency within budget, ranked by successful checks then latency, capped per protocol.

Built by [protator](https://github.com/hzcht/protator), a self-hosted rotating proxy collector and forward proxy.

## Responsible use, abuse and takedown

Provided for testing, research and personal use only. Use of any proxy is at the user's own responsibility. These are third-party hosts not operated by this project. To report abuse or request removal, open an issue at https://github.com/hzcht/protator/issues or contact the maintainer via https://github.com/hzcht.

Data in this directory is dedicated to the public domain under CC0 1.0 (see `LICENSE`).
