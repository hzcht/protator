## Summary

What changed and why (one or two sentences).

## Verification

- [ ] `gofumpt -l main internal proxy` is empty
- [ ] `go build ./...` and `go vet ./...`
- [ ] `go test ./... -count=1` and `go test -tags with_utls ./... -count=1`
- [ ] `golangci-lint run ./...`, `gosec ./main/... ./internal/... ./proxy/...`, `govulncheck ./...`
- [ ] Docs and `CHANGELOG.md` (`## [Unreleased]`) updated for behavior/config changes

## Notes

Risks, rollout/deploy notes, and anything reviewers should check. Never include
credentials, subscription URLs, tokens or live proxy URLs.
