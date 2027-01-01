# Protator roadmap

This is a direction document, not a promise of dates. Priorities are ordered by
user value and operational risk; issues/PRs for items below are welcome.

## Current focus: v0.5.x

- Finish the v0.5.0 release soak and publish the final `v0.5.0` release with the
  self-contained binary and nested-module packaging.
- Operator polish: configurable alerts/webhook, export token + rate limits on the
  reference deployment, GeoIP refresh guidance.
- Documentation: task recipes, deployment guide, API examples and a static docs
  landing page (`docs/index.html`).

## Next: v0.6 (product)

Ordered by the review: deepen the moat and integrate with existing client
ecosystems rather than chasing Rust speed on plain HTTP/SOCKS.

- **Multi-user classes and quotas:** per-user mapping to public/private class,
  per-user monthly serve quota, optional bandwidth token bucket, per-user
  destination ACL with `open`/`report`/`enforce` modes and structured denied
  audit (smokescreen-style most-specific IP rules, allowlist mode).
- **Private subscriptions v2:** remote URL with credentials, per-source refresh
  schedule, dynamic add/delete via admin API (`POST /api/private`,
  `DELETE`), admin section with status/health badge (the `[private]` class and
  quota model are already in place).
- **Picker modes:** per-destination stickiness (one exit per target host,
  anti-bot), latency tolerance (do not switch while delta < N ms), and explicit
  `spread` mode for maximum per-request rotation; keep existing sticky-session.
- **Probe resistance / camouflage:** do not answer 407 on unauthenticated
  probes, mask the front under a normal site response, strip `Via`/`Forwarded`,
  PAC on a secret path (for censorship-facing deployments).
- **Checker triage with exploration:** rank checks by source/prefix/feature
  posterior (shadow model already records `shadow_p` and Brier calibration) with
  an explicit exploration quota; promote only after a two-week calibrated lift
  on first-seen and reprobe slices separately.
- **Adaptive revalidation interval:** derive next due time from observed lifetime
  hazard instead of a fixed cadence.
- **Export UX and caching:** Clash proxy-provider payload (plain `proxies` list)
  plus `profile-update-interval`, base64 `profile-title`, optional
  `subscription-userinfo`, `Content-Disposition`, `ETag`/`Last-Modified` → 304,
  `HEAD` and gzip.
- **Public list metadata:** normalized `reliability` (from ok/fail/hazard),
  anonymity class (elite/anonymous/transparent), TLS flag, exit country and
  `last_checked` in `proxies.json`.
- **Small HTTP affordances:** opt-in `export.cors_origins` allowlist.
- **GeoIP auto-update:** documented cron/script with the official MaxMind
  `geoipupdate` (and mirror fallback), respecting the MaxMind EULA.
- **Warm connection pool spike:** pre-dial only hot/proven/private upstreams,
  account every warmed dial in the private quota, preserve sticky pinning, keep
  it off by default.

## v0.7 flagship

- **Clash-compatible RESTful API** (mihomo external-controller subset:
  `/version`, `/proxies`, `/proxies/:name/delay`, `/connections`, `/traffic`
  and `/logs` WebSockets, `/configs` PATCH, Bearer secret) so existing
  dashboards (metacubexd, yacd, zashboard) work out of the box; never expose
  private entries or credentials.
- **Proxy-provider export** for mihomo/sing-box consumers with ETag/gzip and
  subscription headers.
- **Speed test and media/IP-risk unlock** (opt-in, stable/private only):
  self-hosted speed endpoint, `speed_mbps` and unlock flags, accounted in
  quotas.
- **CDN mirrors and SDK snippets:** Pages/jsDelivr mirrors for the public list,
  small npm/pip wrappers over the export API, and usage recipes
  (`curl`/requests/scrapy/Playwright).
- **Showcase and subscriptions UX:** per-protocol count badges, last-update
  badge, country files, csv/yaml formats, human-readable node names with flag
  and latency for Clash/sing-box, ready-to-paste config snippets.

## Growth (parallel, non-code)

- awesome-go PR (already open), awesome-selfhosted / awesome-proxy /
  awesome-v2ray listings.
- Habr, ntc.party, r/selfhosted posts built around SLO hysteresis, TLS honesty,
  source scheduler, hazard revalidation and the live list as an artifact.
- Watch `monosans/proxy-scraper-checker`: if it adds VLESS/subscriptions,
  accelerate the Clash API / provider export integrations as the counter-move.

## Later

- MCP (JSON-RPC 2.0) read-only tools over the admin API; mutating tools behind an
  explicit flag; never expose private entries or credentials.
- Install packaging: install script with checksum verification (shipped in
  `scripts/install.sh`), Homebrew tap, deb/rpm packages.
- Notifications fan-out: adapters for Telegram/Slack/Discord/ntfy (Apprise-style)
  on top of the existing `{kind,severity}` webhook.
- Optional public-list mirrors beyond the GitHub `proxies` branch (S3/R2/WebDAV).
- Protocol/transport backlog: `grpc`/`h2`/`xhttp` spikes with end-to-end
  fixtures, UDP relay where requested.
- Operations: log search, admin action audit, session API, LAN/mDNS discovery
  exploration.

## Explicit non-goals

- External ML service or ML in the serving/dial path.
- Splitting the `proxy/` package into many modules.
- WHOIS enrichment, multi-hop chaining, ACME in-binary, HTTP response caching, or
  a second process solely for private proxies.
- Redis/SSDB multi-node backend, TUN/eBPF data plane, desktop GUI, MITM/DSL
  manipulation, WARP/VPN-API upstreams, port hopping/SIP003, a full
  subconverter ruleset engine, or KCP/custom-AES transports.
