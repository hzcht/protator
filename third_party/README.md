# Vendored replaced modules

Both directories are local `replace` targets in the root `go.mod`. Dependabot
does not see replaced modules, so updates are a manual task.

| Directory | Upstream | Version/state | Local patches and reason |
|---|---|---|---|
| `goproxy/` | `github.com/elazarl/goproxy` | v1.9.4 | `ConnectHijack` wraps `proxyClient` with `bufferedClientReader` so bytes a client pipelines after `CONNECT` (typically the TLS `ClientHello`) are replayed instead of dropped; pinned by `TestFrontTunnelsPipelinedConnectPayload`. |
| `hysteria/` | `github.com/apernet/hysteria/core/v2` | v2.14.0 | Audited vendored copy with advisory/length limits and govulncheck follow-up; see the `third_party/hysteria` tree and `docs/ARCHITECTURE.md` §3.3. |

## Sync policy

1. Before bumping, check upstream release notes/security advisories for the
   replaced version.
2. Copy the new upstream tree over the local directory, then re-apply the
   patches above (for goproxy, verify `case ConnectHijack` still wraps the
   client with `bufferedClientReader`; run the pipelined-CONNECT test).
3. Update the version in this table and the root `go.mod` requirement if the
   upstream module version changed.
4. Run the full gate (`go test ./... -count=1`, `go test -tags with_utls
   ./... -count=1`, `golangci-lint run`, `gosec`, `govulncheck`, `go mod
   verify`) before committing.
