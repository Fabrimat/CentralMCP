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

## Proposals (not scheduled, waiting for a decision)

Collected from the MetaMCP production history (14 remote servers, 4 OAuth, several silently down). Nothing here is started.

- **Built-in Tailscale (tsnet).** A private tailnet listener (MCP endpoints, admin UI, admin MCP, HTTPS through Tailscale certs) and an optional Funnel listener exposing only the public paths (`/oauth/callback`, the CIMD document). Keep the plain listener for local use. Replaces cloudflared and a separate public OAuth container.
- **Client ID metadata documents (CIMD).** `client_id` as an HTTPS URL serving the client metadata, for providers without DCR that require it (ElevenLabs). Served from the public listener.
- **Loopback-only redirect providers.** Register a `http://127.0.0.1:<port>/...` redirect and let the admin paste back the final redirect URL (code and state) in the UI or through the admin MCP (Reclaim).
- **Per-server extra authorize parameters.** A generic map (for example `prompt=consent` for Railway).
- **Last-known-good catalog.** Optionally keep listing the cached tools of a down or needs_auth server, answering calls with an explicit error ("server X down since T: reason"), so clients do not silently see fewer tools. Today calls to a down member's tool already return such an error, but the tools leave the list.
- **Admin MCP endpoint.** Tailnet only, separate key or tailnet identity. Tools: list servers with health and down-since, recent events (in-memory ring buffer of errors and state changes), check or reconnect, enable or disable, create, update and delete servers (secrets write-only), start OAuth (returns the link), complete a pasted-back authorization, manage namespaces and keys, test a tool call.
- **Outage notifications.** A webhook (generic POST, ntfy, n8n) when a server stays down or needs_auth longer than N minutes, and on recovery.
- **One endpoint.** `/mcp` for every client, the API key (or the tailnet identity through tsnet WhoIs) selecting the namespace; `/n/{slug}/mcp` stays as an alias.
- **Lazy tools mode.** Per namespace, expose `search_tools` and `call_tool` instead of hundreds of tools.
