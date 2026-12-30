# Free proxy list — validated anonymous HTTP, HTTPS, SOCKS4 and SOCKS5

> Updated every 10 minutes. Every entry passed anonymity and connectivity checks; no credentials are included.

Updated (UTC): 2026-12-30T21:40:01Z

## Download

- [all.txt](https://raw.githubusercontent.com/hzcht/protator/master/protator-proxies/all.txt)
- [fast.txt](https://raw.githubusercontent.com/hzcht/protator/master/protator-proxies/fast.txt) — 2 proxies (2+ successful checks, latency ≤ 2s)
- [proxies.json](https://raw.githubusercontent.com/hzcht/protator/master/protator-proxies/proxies.json) — schema/host/port/country/latency metadata
- [badge.json](https://raw.githubusercontent.com/hzcht/protator/master/protator-proxies/badge.json) — shields.io endpoint badge
- [http.txt](https://raw.githubusercontent.com/hzcht/protator/master/protator-proxies/http.txt) — 2 proxies
- [https.txt](https://raw.githubusercontent.com/hzcht/protator/master/protator-proxies/https.txt) — 3 proxies
- [socks4.txt](https://raw.githubusercontent.com/hzcht/protator/master/protator-proxies/socks4.txt) — 10 proxies
- [socks5.txt](https://raw.githubusercontent.com/hzcht/protator/master/protator-proxies/socks5.txt) — 0 proxies

One `host:port` per line. `stats.json` carries counts and the stale flag.

| Protocol | Proxies |
| --- | ---: |
| http | 2 |
| https | 3 |
| socks4 | 10 |
| socks5 | 0 |
| **Total** | **15** |
| fast (≤2000 ms, ≥2 checks) | 2 |

## Validation

Entries come only from public sources listed in protator's `sites.txt` (never local files or subscription imports) and contain no credentials. Selection: proof of life within 30 minutes, at least 1 successful check with zero serving failure streaks, latency within budget, ranked by successful checks then latency, capped per protocol.

Built by [protator](https://github.com/hzcht/protator), a self-hosted rotating proxy collector and forward proxy.

## Responsible use, abuse and takedown

Provided for testing, research and personal use only. Use of any proxy is at the user's own responsibility. These are third-party hosts not operated by this project. To report abuse or request removal, open an issue at https://github.com/hzcht/protator/issues or contact the maintainer via https://github.com/hzcht.

Data in this directory is dedicated to the public domain under CC0 1.0 (see `LICENSE`).
