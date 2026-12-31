# Vendored Hysteria2 core

This is an unmodified copy of `github.com/apernet/hysteria/core/v2` at
**v2.14.0** (the checks in `internal/protocol/proxy.go` are upstream), published
as the nested module `github.com/hzcht/protator/third_party/hysteria` so it
rides the root module's source distribution and `go install` / pkg.go.dev work.

Why it is here:

- `GO-2026-5288` / `GHSA-9fw6-xgg2-mq9q` is an OOM in the server-side QUIC
  sniffer. The advisory lists vulnerable versions `<= 2.8.1` and no patched
  version, so the Go vulnerability database keeps flagging every later release
  even though v2.14.0 already contains the length limits (`MaxAddressLength`,
  `MaxMessageLength`, `MaxPaddingLength`) that close the allocation path.
  Importing the audited tree under a distinct module path lets `govulncheck`
  audit the code we actually build instead of the stale advisory range.

Do not edit this copy for local experiments. If upstream publishes a newer
release with a fixed advisory entry, update this tree and bump the nested module
tag (`third_party/hysteria/vX.Y.Z`) plus the root `go.mod` requirement.
