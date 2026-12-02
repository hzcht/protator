# Vendored Hysteria2 core

This is `github.com/apernet/hysteria/core/v2` at **v2.14.0**, vendored only so
the module can be built and audited locally.

Why it is here:

- `GO-2026-5288` / `GHSA-9fw6-xgg2-mq9q` is an OOM in the server-side QUIC
  sniffer. The advisory lists vulnerable versions `<= 2.8.1` and no patched
  version, so the Go vulnerability database keeps flagging every later release
  even though v2.14.0 already contains the length limits
  (`MaxAddressLength`, `MaxMessageLength`, `MaxPaddingLength`) that close the
  allocation path. Keeping the patched source in-tree with a `replace` lets
  `govulncheck` audit the code we actually build instead of the stale advisory
  range.
- The checks are in `internal/protocol/proxy.go`; this tree is otherwise an
  unmodified copy of the upstream v2.14.0 module.

Do not edit this copy for local experiments. If upstream publishes a newer
release with a fixed advisory entry, remove this directory and the `replace`
line in the root `go.mod` instead.
