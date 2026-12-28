# Package map

`go list ./...` returns five packages:

- `protator/main` — executable stub (`main.go` calls `internal/app.Run`).
- `protator/internal/app` — service wiring: config checks, the forward, admin and export listeners, the admin UI, API and WebSocket, background loops, alerts and log sinks.
- `protator/internal/logx` — debug log gate (`SetDebug`, `Debugf`).
- `protator/proxy` — the engine: collector, extractor, subscription import, checker probes, bucket and picker, protocol dialers, persistence, GeoIP and site telemetry, and statistics.
- `protator/util` — legacy stub; not imported by the current tree.

Per-file details live in `docs/ARCHITECTURE.md`.
