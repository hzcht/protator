# Contributing

Thanks for helping improve Protator. The developer guide lives in
[docs/DEVELOPER.md](docs/DEVELOPER.md); read it before changing the collector,
checker, picker or protocol dialers.

## Quick workflow

1. Open an issue or discussion for large changes (new protocol, new config
   section, schema change) before writing code.
2. Create a branch from `master` and keep changes focused. Behavior changes
   need tests and an update to the matching doc (`README.md`, `README.ru.md`,
   `docs/ARCHITECTURE.md`, `docs/DEVELOPER.md`, `docs/OPS.md`, `CHANGELOG.md`,
   `config/config.toml`).
3. Run the gates from the repository root:

   ```bash
   gofumpt -l main internal proxy
   go build ./...
   go vet ./...
   go test ./... -count=1
   go test -tags with_utls ./... -count=1
   golangci-lint run ./...
   gosec ./main/... ./internal/... ./proxy/...
   govulncheck ./...
   go mod verify
   ```

4. Add a bullet under `## [Unreleased]` in `CHANGELOG.md`: one bullet per
   change, plain prose, no test-name lists.
5. Open a pull request using the template and describe the verification run.
   Never commit credentials, real proxy URLs, tokens or runtime `data/` files.

## Commit style

Use Conventional Commits in English (`fix(udp): ...`, `feat(publish): ...`,
`docs(ops): ...`). Keep one logical change per commit.

## Code conventions

- Chat/docs in Russian are fine for operator docs; code, identifiers, comments
  and commit messages are English.
- Keep bare goroutines guarded with `proxy.RecoverPanic`; use
  `writeFileAtomicTo` for file replacement; do not add `log.Fatalf` outside
  bind paths.
- New dependencies or schema changes require prior maintainer agreement.
- Do not add auto-deletion of sources from `config/sites.txt`.
