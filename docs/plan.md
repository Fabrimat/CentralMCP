# Implementation plan

Each milestone is one pull request, green CI, tests included.

## M0: skeleton (done)

- Go module, env config with validation, `/healthz`, `healthcheck` subcommand.
- Distroless Dockerfile, compose example, CI (gofmt, vet, race tests, build, image size).

## M1: storage and secrets (done)

- `internal/secrets`: AES-256-GCM `Seal`/`Open` with a random nonce per value; tests for round trip, tamper detection, wrong key.
- `internal/store`: open SQLite (modernc.org/sqlite) in `CENTRALMCP_DATA_DIR`, WAL, `foreign_keys=ON`, busy timeout; embedded numbered migrations with a `schema_migrations` table; schema from `docs/design.md`.
- Repositories for servers, namespaces, namespace_servers, api_keys (create, list, get, update, delete). Secret fields sealed and opened at the repository boundary.
- API key generation (`cmcp_` prefix + 32 random bytes, base64url), SHA-256 hash, constant-time lookup.
- Tests against a temp-dir database.

## M2: upstream pool (none and static auth) (done)

- `internal/upstream`: per-server client session via go-sdk (`StreamableClientTransport`, `SSEClientTransport`), `http.Client` with a round tripper that injects static bearer/headers.
- Health state machine, reconnect with capped backoff, tool list cache, `tools/list_changed` handling.
- Tests with fake upstream MCP servers on `httptest` (ok, 401, flapping, list change).

## M3: namespace gateway (done)

- `internal/gateway`: per-namespace `mcp.Server` behind `mcp.StreamableHTTPHandler` at `/n/{slug}/mcp`.
- API key middleware (namespace scoped, `last_used_at` updated asynchronously).
- Aggregated `tools/list` (`<server>__<tool>`), routed `tools/call`, propagation of list-changed notifications to connected clients.
- End-to-end test: client SDK → gateway → two fake upstreams, one down.

## M4: admin UI (done)

- Login with `CENTRALMCP_ADMIN_PASSWORD` (signed session cookie, CSRF token on forms).
- Pages: servers (list with health badge and last error, create/edit with explicit auth mode), namespaces (servers mapping), API keys (create shows the key once, revoke).
- `html/template` + embedded htmx + one small CSS file. No build step.

## M5: upstream OAuth (done)

- Discovery (protected resource + authorization server metadata), DCR when advertised, manual client otherwise, PKCE, `state` in `oauth_pending` with expiry.
- `/oauth/callback` exchanges the code and stores sealed tokens.
- Refresh before expiry, one in-flight refresh per server; terminal failure → `needs_auth`.
- Admin: "Connect" / "Reconnect" / "Disconnect" per OAuth server.
- Tests with a fake authorization server (DCR supported, DCR unsupported → manual client required, refresh rotation, refresh rejected).

## M6: resources, prompts, hardening (done)

- Aggregate `resources/*` and `prompts/*` like tools.
- Memory check script: start the image with N fake upstreams, report RSS.
- Release workflow building and pushing the image to GHCR on tags.
- Import helper from a MetaMCP database export (servers, namespaces; OAuth reconnected by hand).

## M7 to M13 (done)

OAuth provider support (M7), observability, outage webhook and last-known-good catalog (M8), admin MCP (M9), single endpoint and lazy tools (M10), built-in Tailscale (M11), OAuth robustness and keep-alive refresh (M12), health command and key profiles (M13). The proposals below are the plan they came from.

## Proposals (approved, scheduled as M7 to M11)

- **Built-in Tailscale (tsnet), optional at runtime.** A private tailnet listener (MCP endpoints, admin UI, admin MCP, HTTPS through Tailscale certificates) and an optional Funnel listener exposing only the public paths (`/oauth/callback`, the client ID metadata document). The plain listener stays for local use.
- **Client ID metadata documents (CIMD).** `client_id` as an HTTPS URL serving the client metadata, for providers that support it instead of dynamic registration.
- **Loopback-only redirect providers.** Some providers only accept a loopback redirect URI: register `http://127.0.0.1:<port>/...` and let the admin paste back the final redirect URL (code and state).
- **Per-server extra authorize parameters.** A generic map, for providers that need for example `prompt=consent` to issue a refresh token.
- **Last-known-good catalog.** Optionally keep listing the tools of a server that is down or needs authorization, answering calls with an explicit error, so clients do not silently see fewer tools.
- **Admin MCP endpoint.** An MCP endpoint for administering the gateway: health and recent events, checks and reconnects, server, namespace and key management (secrets write-only), starting and completing OAuth.
- **Outage notifications.** A webhook when a server stays down or needs authorization longer than a threshold, and on recovery.
- **One endpoint.** `/mcp` for every client, the API key selecting the namespace; `/n/{slug}/mcp` stays as an alias.
- **Lazy tools mode.** Per namespace, expose `search_tools` and `call_tool` instead of every tool.
