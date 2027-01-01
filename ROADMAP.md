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

- **Private subscriptions v2:** remote URL with credentials, per-source refresh
  schedule, admin section with status/health badge (the `[private]` class and
  quota model are already in place).
- **Multi-user classes and quotas:** per-user mapping to public/private class,
  per-user monthly serve quota, optional bandwidth token bucket.
- **Checker triage with exploration:** rank checks by source/prefix/feature
  posterior (shadow model already records `shadow_p` and Brier calibration) with
  an explicit exploration quota; promote only after a two-week calibrated lift.
- **Adaptive revalidation interval:** derive next due time from observed lifetime
  hazard instead of a fixed cadence.
- **Small HTTP affordances:** opt-in `export.cors_origins` allowlist, explicit
  picker mode `spread` for maximum IP rotation.
- **Warm connection pool spike:** pre-dial only hot/proven/private upstreams,
  account every warmed dial in the private quota, preserve sticky pinning, keep
  it off by default.

## Later

- MCP (JSON-RPC 2.0) read-only tools over the admin API; mutating tools behind an
  explicit flag; never expose private entries or credentials.
- Install packaging: install script with checksum verification (shipped in
  `scripts/install.sh`), Homebrew tap, deb/rpm packages.
- Protocol/transport backlog: `grpc`/`h2`/`xhttp` spikes with end-to-end fixtures,
  UDP relay where requested.
- Operations: log search, admin action audit, session API, LAN/mDNS discovery
  exploration.

## Explicit non-goals

- External ML service or ML in the serving/dial path.
- Splitting the `proxy/` package into many modules.
- WHOIS enrichment, multi-hop chaining, ACME in-binary, HTTP response caching, or
  a second process solely for private proxies.
