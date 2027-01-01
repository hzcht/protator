# Forked modules

Both directories are nested Go modules in this repository. The root `go.mod`
requires them by module path and version tag (no local `replace`), so the
published root module zip works with `go install` and pkg.go.dev:

- `github.com/hzcht/protator/third_party/goproxy v1.9.4-protator.1`
  (tag `third_party/goproxy/v1.9.4-protator.1`)
- `github.com/hzcht/protator/third_party/hysteria v1.0.0-protator.1`
  (tag `third_party/hysteria/v1.0.0-protator.1`)

Dependabot does not update nested modules; bumps are manual.

| Directory | Upstream | Version/state | Local patches and reason |
|---|---|---|---|
| `goproxy/` | `github.com/elazarl/goproxy` | v1.9.4 | `ConnectHijack` wraps `proxyClient` with `bufferedClientReader` (and forwards half-close) so bytes a client pipelines after `CONNECT` (typically the TLS `ClientHello`) are replayed instead of dropped; pinned by `TestFrontTunnelsPipelinedConnectPayload`. |
| `hysteria/` | `github.com/apernet/hysteria/core/v2` | v2.14.0 | Unmodified upstream copy with the advisory/length limits (`MaxAddressLength`, `MaxMessageLength`, `MaxPaddingLength`) already present; kept under a distinct module path so the stale advisory range for the upstream path does not flag code we actually build. See the `third_party/hysteria` tree. |

## Sync policy

1. Before bumping, check upstream release notes/security advisories for the
   replaced version.
2. Copy the new upstream tree over the local directory (preserving the fork's
   `go.mod` module path), then re-apply the patches above (for goproxy, verify
   `case ConnectHijack` still wraps the client with `bufferedClientReader`; run
   the pipelined-CONNECT test).
3. Update the version/table, retag the affected nested module
   (`third_party/<name>/vX.Y.Z`), and bump the corresponding `require` in the
   root `go.mod`.
4. Run the full gate (`go test ./... -count=1`, `go test -tags with_utls
   ./... -count=1`, `golangci-lint run`, `gosec`, `govulncheck`, `go mod
   verify`) before committing.
5. After pushing the module commit, push the nested module tags too; they are
   what `proxy.golang.org` and pkg.go.dev resolve the `require` versions from.
   CI's `nested module tags match go.mod` step checks that every
   `third_party/...` requirement has a matching pushed tag, and the release
   pipeline runs a clean `go install ...@tag` to catch missing tags or local
   replaces that a checkout would hide.
