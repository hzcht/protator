# Package map

`go list ./...` returns five packages:

- `protator/main` — executable stub (`main.go` calls `internal/app.Run`).
- `protator/internal/app` — service wiring: config check, forward/admin/export listeners, admin UI/API/WebSocket, background loops, alerts, log sinks.
- `protator/internal/logx` — debug log gate (`SetDebug`, `Debugf`).
- `protator/proxy` — engine: collector, extractor, subscription import, checker probes, bucket/pick, protocol dialers, persistence, GeoIP/site telemetry and stats.
- `protator/util` — legacy stub; not imported by the current tree.

Per-file details are in `docs/ARCHITECTURE.md`.
