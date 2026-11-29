# Implementation plan

Each milestone is one pull request, green CI, tests included.

## M0: skeleton (done)

- Go module, env config with validation, `/healthz`, `healthcheck` subcommand.
- Distroless Dockerfile, compose example, CI (gofmt, vet, race tests, build, image size).

## M1: storage and secrets (in review)

- `internal/secrets`: AES-256-GCM `Seal`/`Open` with a random nonce per value; tests for round trip, tamper detection, wrong key.
- `internal/store`: open SQLite (modernc.org/sqlite) in `CENTRALMCP_DATA_DIR`, WAL, `foreign_keys=ON`, busy timeout; embedded numbered migrations with a `schema_migrations` table; schema from `docs/design.md`.
- Repositories for servers, namespaces, namespace_servers, api_keys (create, list, get, update, delete). Secret fields sealed and opened at the repository boundary.
- API key generation (`cmcp_` prefix + 32 random bytes, base64url), SHA-256 hash, constant-time lookup.
- Tests against a temp-dir database.

## M2: upstream pool (none and static auth) (in review)

- `internal/upstream`: per-server client session via go-sdk (`StreamableClientTransport`, `SSEClientTransport`), `http.Client` with a round tripper that injects static bearer/headers.
- Health state machine, reconnect with capped backoff, tool list cache, `tools/list_changed` handling.
- Tests with fake upstream MCP servers on `httptest` (ok, 401, flapping, list change).

## M3: namespace gateway (in review)

- `internal/gateway`: per-namespace `mcp.Server` behind `mcp.StreamableHTTPHandler` at `/n/{slug}/mcp`.
- API key middleware (namespace scoped, `last_used_at` updated asynchronously).
- Aggregated `tools/list` (`<server>__<tool>`), routed `tools/call`, propagation of list-changed notifications to connected clients.
- End-to-end test: client SDK → gateway → two fake upstreams, one down.

## M4: admin UI (in review)

- Login with `CENTRALMCP_ADMIN_PASSWORD` (signed session cookie, CSRF token on forms).
- Pages: servers (list with health badge and last error, create/edit with explicit auth mode), namespaces (servers mapping), API keys (create shows the key once, revoke).
- `html/template` + embedded htmx + one small CSS file. No build step.

## M5: upstream OAuth (in review)

- Discovery (protected resource + authorization server metadata), DCR when advertised, manual client otherwise, PKCE, `state` in `oauth_pending` with expiry.
- `/oauth/callback` exchanges the code and stores sealed tokens.
- Refresh before expiry, one in-flight refresh per server; terminal failure → `needs_auth`.
- Admin: "Connect" / "Reconnect" / "Disconnect" per OAuth server.
- Tests with a fake authorization server (DCR supported, DCR unsupported → manual client required, refresh rotation, refresh rejected).

## M6: resources, prompts, hardening (in review)

- Aggregate `resources/*` and `prompts/*` like tools.
- Memory check script: start the image with N fake upstreams, report RSS.
- Release workflow building and pushing the image to GHCR on tags.
- Import helper from a MetaMCP database export (servers, namespaces; OAuth reconnected by hand).
