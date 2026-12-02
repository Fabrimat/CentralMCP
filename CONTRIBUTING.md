# Contributing

## Checks

Every change must pass, locally and in CI:

```sh
test -z "$(gofmt -l .)"
go vet ./...
go mod tidy -diff
go test -race ./...
go run golang.org/x/vuln/cmd/govulncheck@v1.10.0 ./...
docker build -t centralmcp:dev .
```

CI also cross-builds the binary for arm64, since release images are multi-platform.

## Conventions

- Branches: `feat/<topic>`, `fix/<topic>`, `chore/<topic>`. No direct pushes to `main`; open a pull request.
- Commits: [Conventional Commits](https://www.conventionalcommits.org) (`feat:`, `fix:`, `test:`, `docs:`, `chore:`). Plain messages, no trailers.
- Dependencies: standard library first. A new module needs a reason in the PR description. No CGO: the image is distroless static.
- Memory budget: the gateway must stay under ~50 MB RSS with ~15 upstream servers. Avoid caches that grow without bound; prefer streaming over buffering.
- Secrets (bearer tokens, header values, OAuth tokens, client secrets) are encrypted at rest and never logged.
- Tests: table-driven where it fits; upstream MCP servers are faked with `httptest` servers built on the official SDK.
- Database changes go through numbered SQL migrations in `internal/store/migrations`; never edit an applied migration.
