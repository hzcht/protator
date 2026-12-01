# Package map

`go list ./...` returns three packages. Regenerate this list after a package split.

- `protator/main` — service wiring: config, bucket seed, supervised checker workers, collector/revalidator/saver loops, the three forward-proxy fronts, admin API/UI/WS and the export listener.
- `protator/proxy` — engine: collection/extraction, checker probes, tiered bucket and pick policy, protocol dialers (HTTP/HTTPS/SOCKS4/5, trojan, VLESS/REALITY), atomic persistence, GeoIP/site telemetry and stats.
- `protator/util` — deprecated legacy helper; nothing in the current tree imports it.

Details per file live in `docs/ARCHITECTURE.md`.
