# CentralMCP design

## Problem

A personal MCP gateway: several remote MCP servers (SaaS APIs, self-hosted
tools) are configured once and exposed to MCP clients through a few
endpoints ("namespaces"). The gateway owns upstream credentials, so clients
only need one URL and one key per namespace.

Existing gateways solve this with a full web stack (Node backend, Next.js
frontend, PostgreSQL), which costs hundreds of MB of RAM and GBs of image for
a single-user deployment. Their auth state is also inferred from several
signals (stored tokens, sessions, flags), which breaks in non-obvious ways.

## Goals

1. Aggregate remote MCP servers (Streamable HTTP, legacy SSE) into one MCP endpoint per namespace.
2. Upstream auth per server, chosen explicitly: `none`, `static` (bearer token and/or custom headers), `oauth` (authorization code + PKCE, dynamic client registration when the provider supports it, a manual client otherwise, automatic refresh).
3. Health of each upstream visible at a glance, with the last error.
4. Minimal admin UI to manage servers, namespaces, API keys and OAuth connections.
5. Under ~50 MB RSS, one container, no external database.

## Non-goals (v1)

- STDIO upstream servers. They would run a child runtime (Node/Python) per server and break the memory budget. If needed later, run them as separate containers behind a stdio-to-HTTP bridge and register them as HTTP servers.
- Multi-user, roles, SSO. One admin, API keys per namespace.
- Acting as an OAuth authorization server for inbound clients. Clients authenticate with namespace API keys.
- Horizontal scaling, cross-process coordination. One process owns the state.
- Per-tool filtering and header forwarding (can be added later if needed).

## Architecture

```
MCP clients ──Bearer <api key>──▶ /mcp  (key selects the namespace; alias /n/{slug}/mcp)
                                        │
                                  Aggregator (per namespace)
                                        │ tools/list (cached), tools/call (routed)
                                        ▼
                                  Upstream pool ── one client session per server
                                        │            auth: none | static | oauth
                                        ▼
                                  remote MCP servers

Admin (browser) ──cookie──▶ /admin/*  (html/template + htmx)
OAuth providers ──────────▶ /oauth/callback
```

Single Go binary:

| Package | Role |
| --- | --- |
| `cmd/centralmcp` | entrypoint, signal handling, `healthcheck` subcommand |
| `internal/config` | env configuration |
| `internal/store` | SQLite (modernc.org/sqlite, WAL), embedded SQL migrations, repositories |
| `internal/secrets` | AES-256-GCM sealing of secrets with `CENTRALMCP_SECRET_KEY` |
| `internal/upstream` | client sessions to remote servers, auth injection, reconnect with backoff, health tracking, event log, tool list cache |
| `internal/notify` | outage webhook: one message per long outage and one on recovery |
| `internal/oauth` | upstream OAuth: discovery, DCR, PKCE, callback, refresh (built on `go-sdk/auth` and `go-sdk/oauthex`) |
| `internal/gateway` | per-namespace MCP servers behind `/mcp`: aggregated `tools/list`, routed `tools/call`, lazy tools mode, list-changed notifications, API key check |
| `internal/control` | the write layer shared by the web admin and the admin MCP: merge and secret rules, OAuth disconnects, validation, gateway reload after every config write, typed errors |
| `internal/admin` | admin UI handlers, templates and static assets via `go:embed` |
| `internal/adminmcp` | the admin MCP endpoint `/admin/mcp`: admin key check, tools |
| `internal/httpserver` | route wiring, `/healthz` |

MCP protocol: official SDK `github.com/modelcontextprotocol/go-sdk` (v1.8+):
`mcp.StreamableHTTPHandler` for the inbound side, `mcp.StreamableClientTransport`
/ `mcp.SSEClientTransport` for upstreams.

## Data model

```
servers(id, name UNIQUE, url, transport[streamable_http|sse],
        auth_mode[none|static|oauth], static_bearer_enc, static_headers_enc,
        oauth_client_id, oauth_client_secret_enc, oauth_scopes,
        oauth_redirect_uri, oauth_authorize_params,
        tool_timeout[seconds, 0 = none, default 0],
        enabled, created_at, updated_at)

oauth_credentials(server_id PK→servers, access_token_enc, refresh_token_enc,
        token_type, expires_at, client_registration_json, discovery_json,
        resource, client_secret_enc, updated_at,
        last_refresh_at, last_refresh_result, last_error_code,
        consecutive_failures, no_refresh_token, granted_scope, last_expires_in)

oauth_pending(state PK, server_id, code_verifier_enc, context_enc, created_at)   -- short-lived

namespaces(id, slug UNIQUE, name, keep_unavailable_tools[0|1, default 1],
           lazy_tools[0|1, default 0], description[text, max 4096 characters])
server_catalogs(server_id PK→servers ON DELETE CASCADE, url, tools_json, updated_at)
namespace_servers(namespace_id, server_id)
api_keys(id, namespace_id, name, prefix, hash, created_at, last_used_at)
namespace_identities(namespace_id, identity)  -- PK(namespace_id, identity), cascade
admin_api_keys(id, name, prefix, hash UNIQUE, created_at, last_used_at)
```

Rules:

- `auth_mode` is the only source of truth for how a server authenticates. An `oauth` server without valid credentials is "needs authorization"; a `static` server never consults OAuth tables.
- A failed or abandoned OAuth attempt only lives in `oauth_pending` and expires; it can never change how a server authenticates. Everything the callback needs (endpoints, client, scopes) is staged sealed in `oauth_pending.context_enc` and copied into `oauth_credentials` only when the attempt succeeds.
- `oauth_credentials.resource` is the server URL the tokens were issued for; tokens are never sent to another URL (after an edit, the server needs a new authorization). A dynamically registered client's secret is kept sealed in `client_secret_enc`, not in `client_registration_json`. (Added by migration 0002.)
- `namespaces.lazy_tools` switches a namespace to lazy tools mode (see "Single endpoint and lazy tools"). (Added by migration 0006.)
- `oauth_credentials` also holds the health of the tokens (migration 0008), without secrets: when a refresh last happened (`last_refresh_at`), its result (`ok`, or the redacted, truncated error), the code of the last failure (`last_error_code`: `invalid_grant`, `http_401`, `detail:<code>`, ...), how many failures of the same kind came in a row (`consecutive_failures`), whether the code exchange returned no refresh token, the scope string the provider granted and the last `expires_in`. Expiry and whether a refresh token exists come from the token columns. A new connection replaces all of it; a late status write after a disconnect is an UPDATE and finds no row, so it cannot bring the credentials back.
- `namespaces.description` (migration 0009) is served to clients as the MCP `instructions` of the namespace. At most 4096 characters (counted as characters, not bytes), checked by the store; the forms say that some clients show only the first 512, so that part should be self-contained. The MCP SDK reads `ServerOptions.Instructions` when the server is built, so the namespace sets it at construction and a receiving middleware puts the current text into every `initialize` (and discover) answer: a changed description reaches the sessions that start after the change, open sessions keep the text they were given, and nothing is rebuilt (rebuilding the server would cut its open sessions off from tool list updates). The MetaMCP import copies `namespaces.description`; a null one stays empty and an over-long one is cut to 4096 characters with a note in the report.
- `servers.tool_timeout` (migration 0010) is the per-call timeout, see Runtime behaviour. It is read per call and is not part of what makes two server configs "the same", so editing it never restarts a session.
- `server_catalogs` holds the last tool list a server offered, with the URL it was read from. It is only used while the server still has that URL. (Added by migration 0004.)
- `namespace_identities` (migration 0007) maps tailnet logins (`user@example.com`) and tags (`tag:example`) to namespaces, stored in lower case. See Tailscale.
- `admin_api_keys` (migration 0005) are the keys of the admin MCP endpoint: `cmcpa_` plus 32 random bytes, stored like namespace keys, in a separate table so the two kinds can never open each other's endpoint.
- Migrations are numbered SQL files embedded in the binary. At start every embedded migration missing from `schema_migrations` is applied in ascending order, each in its own transaction. The gateway refuses to start when the database records a version this binary does not embed (it was written by a different build).
- Secrets are sealed with AES-GCM; API keys are stored as SHA-256 hashes (keys are high entropy, so a fast hash is fine) and shown once.

## Runtime behaviour

- Every enabled server is connected as soon as it is added or changed (at start, and in every `Sync` after a configuration change), so an outage of a server nobody used yet is noticed too. `CENTRALMCP_LAZY_CONNECT=true` restores lazy behaviour: sessions are then opened on first use. Sessions are kept alive; on failure they reconnect with capped exponential backoff.
- Health per server: `ok`, `degraded` (last call failed, retrying), `down`, `needs_auth`, `disabled`, and `idle` (enabled, but no connection was attempted yet: the state before the first attempt, and the permanent state of an unused server in lazy mode), with last error, last success time and, during an outage, when it began (`down since`). Kept in memory, shown in the admin UI and in `/healthz` summary.
  - `down since` is set when a server leaves `ok` or `idle` for `degraded`, `down` or `needs_auth`, kept through further bad states and cleared when the server is `ok` again. A server that starts in `needs_auth` counts from that moment.
- The pool keeps the last 256 events in a ring buffer (state changes, and connect and call failures, with redacted and truncated messages) and shows the newest 50 on the servers page. Subscribers (the webhook watcher) get events through a buffered channel; when it is full the event is dropped and logged, so a slow subscriber never blocks a supervisor.
- Outage webhook: with `CENTRALMCP_WEBHOOK_URL` set, a server that stays in `down` or `needs_auth` for `CENTRALMCP_WEBHOOK_AFTER` (default 5m) causes one POST `{"event":"server_down","server","state","since","last_error","gateway"}` per outage; when it is `ok` again after such a message, one `{"event":"server_recovered",...,"down_for"}` follows. Outage tracking is in memory: a restart during an outage sends a second `server_down` after the delay, and a recovery across a restart is not announced. A short blip, a disabled or a removed server sends nothing; an edit or a reconnect of an enabled server keeps the outage open. Delivery is asynchronous through a bounded queue, with a 10 s timeout and up to 3 attempts with backoff; then it is logged and dropped. The URL is a secret: it is never logged, shown in the admin UI or reported by `/healthz`, and delivery failures are logged without it. The URL is owner-configured and may be on a private network, so the client has no SSRF guard.
  - A lost session or a failed call makes a server `degraded`; it turns `down` after a few failed reconnects, and at once when the upstream answers 401/403. Reconnects continue in the background with capped backoff; while waiting, calls fail fast instead of blocking.
  - Only transport failures change health. A tool returning an error, a JSON-RPC error and a caller cancelling are answers, not outages. A failed `tools/call` is never retried, since it may have run upstream.
  - `/healthz` returns 503 only when the process or the database is unhealthy; upstream counts are informational, so an upstream outage never restarts the gateway.
- Static credentials are sent only when `auth_mode` is `static`, and only to the server's own scheme and host, never to a redirect target on another origin.
- Some MCP servers carry a secret in their URL. URLs in stored and logged error text are reduced to scheme and host; server URLs may not contain `user:password`.
- Tool lists are cached per server, refreshed on connect, on `notifications/tools/list_changed`, and by a slow periodic refresh. A namespace `tools/list` is the union of its healthy servers' cached lists. For a member that is not healthy, a namespace with "keep listing tools of unavailable servers" (default on) keeps offering the server's last-known-good tool list, read from `server_catalogs` (so it also works after a restart), as long as the stored URL equals the server's current URL; with the option off, or without a stored list, an unavailable server is skipped and logged, not fatal. Only tools are kept, not prompts or resources. The list is stored whenever a server's tools are loaded or change, by a background writer that never blocks the pool.
- Tool names are exposed as `<server>__<tool>` (compatible with existing clients). `tools/call` is routed by the registered name; a name that is not registered is split on the first `__` to tell the client which member server is unavailable.
  Server names are therefore restricted to letters, digits and single `-` or `_` (no `__`), at most 64 characters.
- Each namespace has its own `mcp.Server` and its own `StreamableHTTPHandler`, so a session ID from one namespace is unknown to every other. The namespace server's tools mirror the healthy members' cached lists (plus the kept lists of unavailable members, when the namespace keeps them), applied as diffs, so the SDK sends list-changed notifications only when something really changed, on every protocol version.
- A `tools/list` first gives members without a session up to 3 s to connect; slower ones join later through list-changed. Upstream tools with a schema the SDK rejects are skipped and logged.
- A call to a kept tool of a server in an outage returns a tool result with `isError`, `upstream server <name> is <state> since <time>: <last error>` (redacted, truncated), without calling the pool. The same registrations serve live and kept tools, so a flapping server causes no list-changed notifications.
- A call to an unreachable upstream returns a tool result with `isError` and a redacted reason; a JSON-RPC error from the upstream is passed through unchanged.
- Endpoints check the API key (`Authorization: Bearer`) before the slug and answer every failure with the same 401. `last_used_at` is written in the background, at most once a minute per key. Client sessions that send no request for 2 hours are closed; the client then starts a new one.
- OAuth tokens are refreshed shortly before expiry with one in-flight refresh per server (a mutex is enough in a single process). A refresh rejected by the provider moves the server to `needs_auth`; see Upstream OAuth for what counts as rejected.
- Tool call timeout and progress. A server's `tool_timeout` (seconds, default 0, no timeout) bounds each `tools/call` to it, in lazy mode as well. The timeout is read when the call is made from the namespace's current member list, so an edit applies at once. It is a timeout on silence: whenever the upstream sends a progress notification for the call, the time starts again. When it runs out the gateway cancels the call and answers with a tool error, `upstream server <name> did not answer within <N> s`; the call is not retried, the server's health is not touched and the call does not count as a success either (`last_success` stays) (it was the caller side giving up, not a transport failure). A result that arrives at the same moment wins over the timeout. Progress is forwarded: the upstream call carries a progress token minted by the gateway (a string, so notifications are matched to the right call), and when the client's request had a progress token, each notification is relayed to the client's session under the client's own token, in order, from a goroutine per call with a bounded queue (a full queue drops a notification, progress being lossy by nature). Everything queued is sent before the result, never after it. The SDK runs notification handlers on a goroutine of its own, so the pool waits after each progress call until no handler is running and none arrived for 10 ms (at most 1 s) before returning the result; notifications the upstream sent before its result are thereby delivered before it.

## Single endpoint and lazy tools

- Every client uses `/mcp`. The API key (Bearer) is looked up first and selects the namespace; the request is then served by that namespace's own `mcp.Server` and `StreamableHTTPHandler`, so sessions stay isolated per namespace: a session ID opened with one key is unknown to every other namespace and gets 404 when replayed with another key, on `/mcp` or on the alias.
- `/n/{slug}/mcp` stays as an alias. It requires the key to belong to that slug. Both routes answer a missing, unknown or foreign key with the same 401 and `WWW-Authenticate`, and 503 once the gateway is closed. Both are mounted on the private handler only; the public handler answers 404 for them.
- Lazy tools mode (`namespaces.lazy_tools`, a checkbox on the namespace form) is for clients that struggle with a long tool list. The namespace server then exposes exactly two tools instead of the mirrored ones:
  - `search_tools` `{query, limit?}`: every whitespace-separated word of the query (case-insensitive) must occur in a tool's exposed name, description or server name; an empty query matches everything. At most `limit` matches (default 20, at most 100), sorted by name, each with name, description and input schema, as structured content and as compact JSON text. The structured content also carries the total number of matches.
  - `call_tool` `{name, arguments}`: `name` is resolved only through the namespace's own current tool table, the same one reconcile builds (healthy members' tools plus the kept last-known-good tools of unavailable ones), and the call goes through that entry's handler, so a kept tool of a server in an outage returns the explicit unavailable error without calling the pool. The name is never split to call a server directly, which would bypass membership. A name that is not in the table gets a tool error saying it is not in this namespace (or, for a member server that is unavailable, the usual unavailable message).
- Reconcile keeps computing the full tool table in lazy mode and holds it in memory, but registers only the two meta tools. Turning the flag on or off at reload swaps the registered tools in one batch, so connected clients get one list-changed notification each way and none in steady state. Prompts and resources are not affected.

## Prompts and resources

- Prompts are mirrored like tools, as `<server>__<prompt>`; `prompts/get` is routed to the upstream prompt.
- Resources and resource templates keep their URIs (renaming URIs would break the links inside their contents). On a clash, the member whose name sorts first keeps the URI; a template whose literal prefix overlaps a template of another member is skipped. Reads of a listed resource always go to the member that listed it, never to another member's template.
- Lists are loaded only from upstreams that advertise the capability, refreshed with the tool list and on their list-changed notifications. Resource subscriptions, completions and logging are not relayed.

## Upstream OAuth

- "Connect" on an oauth server: discover the protected resource metadata (RFC 9728, from the 401 challenge's `resource_metadata` or the well-known paths; the server's origin is the fallback issuer), then read the authorization server metadata (RFC 8414 or OIDC).
- Client choice, in this order: the client ID and secret configured on the server; a client ID metadata document (CIMD), only when switched on with `CENTRALMCP_OAUTH_CIMD=true` and the public URL is https (default off: the provider fetches `<PUBLIC_URL>/oauth/client-metadata.json` itself, so that path must be publicly reachable by it, which the private listener usually is not; with Tailscale Funnel enabled the Funnel listener serves exactly that, see Tailscale), the provider advertises `client_id_metadata_document_supported`, and the attempt uses the public callback; dynamic registration (RFC 7591) when the provider advertises a registration endpoint; otherwise "enter a client ID". The CIMD `client_id` is exactly the document URL. Every dynamic attempt registers a fresh client, so a client the provider deleted cannot trap a server in a reconnect loop. A registered client may come back with a secret and `client_secret_basic` or `client_secret_post`; the token endpoint authentication follows what the provider returned, never a probe, which could use up a single-use code.
- Authorization code flow with PKCE (S256). The `resource` parameter (RFC 8707) is sent at authorize, code exchange and refresh with the `resource` of the protected resource metadata when one was discovered, and omitted when none was: it is never invented from the server URL. The server URL stays the binding the tokens are checked against (at the callback and on every use). Extra authorize parameters set on the server (for example `prompt=consent`) are added to the authorization URL; the parameters the flow sets itself cannot be overridden. The admin gets a link to the provider (not a redirect, which CSP `form-action` and htmx would stop). An `iss` in the response must match the issuer (RFC 9207), and is required when the provider advertises it.
- Loopback redirect (paste-back): some providers only accept a loopback redirect URI. When the server has one (`http` on `127.0.0.1`, `localhost` or `[::1]`, no credentials or fragment), the attempt registers and uses it, and the admin UI asks the admin to paste back the address the browser ends up on after approving. `CompleteManual` accepts that address only if it is a valid loopback URL, its `state` takes a pending attempt (single use) of that same server, and its scheme, host and path equal the attempt's redirect URI (the query is ignored). Then it completes like the callback (issuer check, provider error, server still oauth at the same URL, exchange, store, restart outside the lock). Both addresses are compared after normalising: scheme and host case-insensitively, default port 80 as no port, empty path as `/`. The attempt is only taken once server and address match, so a wrong paste does not use up an attempt. The pasted address carries the code: it is never logged or shown again. The public callback rejects such attempts with the same invalid-state answer, and CIMD is not used for them.
- Two HTTP handlers: the private one serves everything (gateway, admin, health) and also the two public routes; the public one (`NewPublic`) serves only `GET /oauth/callback` and `GET /oauth/client-metadata.json` and answers 404 to anything else, so it can sit alone on an internet-facing listener. The client metadata document is `{client_id, client_name, redirect_uris: [public callback], grant_types, response_types, token_endpoint_auth_method: "none"}` with a short `Cache-Control`.
- `/oauth/callback` is public (it may be the only route exposed to the internet) and needs no admin session: the single-use, 10-minute `state` ties it to an attempt the admin started. It answers with a self-contained page, because the admin UI is often on another host. Unknown, expired and replayed states get the same answer. Before storing tokens the callback checks that the server still uses OAuth at the same URL.
- Attempt contexts carry a version; one stored before the resource indicator existed keeps sending the server URL as `resource` on refresh. `invalid_target` from a token endpoint parks the server like `invalid_grant`.
- Requests to the provider (discovery, registration, token) use a client that refuses non-public addresses and has a 10 s deadline.
- Tokens are added by the pool's round tripper on every request, for both transports. They are refreshed when they expire within a minute, with one refresh in flight per server. A 401 forces one refresh per connect attempt.
- Rotation is never lost. After a successful refresh the new tokens are set in memory first and then stored, with a few retries and a short backoff on a detached context. If storing still fails, the failure is logged loudly (no secrets), the session is marked "persist pending" (shown on the OAuth card and in the admin MCP) and the call still gets the new access token; the next `Token` call tries to store the tokens before anything else, and the next refresh uses the rotated refresh token from memory. A store that reports the credentials gone (a disconnect) is the one case that drops the session.
- What ends a grant. `invalid_grant`, `invalid_client`, `unauthorized_client` and `invalid_target` move the server to `needs_auth` at once and it stops retrying until it is reconnected (`invalid_grant` is never retried). Once a grant is known to be gone (a terminal code, or three strikes, kept in the stored status) no request with its refresh token is sent again, by a later call, the background refresher or after a restart: the next `Token` answers `needs_auth` from the stored status, until a new authorization replaces the credentials. That check comes before the cached access token is returned: a dead grant is cut off at once even while its access token has not expired (a deliberate choice, so health and the outage webhook see the outage when it happens). An answer without a usable error code is different: a blank or non-JSON body, or JSON without a standard `error` field (for example `{"detail": "..."}`), with status 400 or 401. Such an answer is only counted; the third consecutive failure of the same kind moves the server to `needs_auth` with "the provider refused the refresh 3 times: reconnect". "Of the same kind" means the same `last_error_code` (`http_400`, `http_401` or `detail:<code>`): a different soft code starts the count again at one. Counted soft strikes must be at least 60 s apart: a strike that arrives sooner after the previous counted one is recorded in `last_refresh_result` but not counted, so a short blip of the provider cannot kill a grant (the spacing is in memory; after a restart the next strike counts at once). A transient failure (5xx, network error, other error codes) never touches the count or breaks a streak: with a streak running it only updates `last_refresh_result`, otherwise it is also recorded as `last_error_code` with a count of zero, so 401, 503, 401, 503, 401 is three strikes. The count is the persisted `consecutive_failures`, kept in memory on the session as the authority and loaded from the database on a cold start; any success resets it, as does a new connection. The backoff between attempts comes from the pool. Callers that were waiting for the server's lock while a refresh failed share that failure instead of repeating the request (and a refresh that succeeded meanwhile is shared the same way), so concurrent callers cannot use up all strikes in one burst. Everything else (429, 5xx, network errors, other error codes) is retried with backoff and never counts.
- A token endpoint answer with JSON but no `error` field is logged with its top-level field names and a sanitized `detail` (control characters removed, cut to 120 characters, and fail-closed token redaction: every unbroken run of 20 or more characters of `[A-Za-z0-9._~+/=-]` is replaced unless it is a URL with a scheme whose pieces are short or word-like, or a snake_case, kebab-case or dotted word whose every segment is lower case letters only (at most 15) or a number of at most 4 digits, so segmented credentials such as `ab12cd34-ef56gh78` and mixed case runs are redacted, and URL query and fragment values that mix letters and digits are redacted at any length; URLs in provider detail are reduced to scheme and host first; long hex, single-case and digit runs and JWT-shaped strings are redacted; the granted scope gets the same filter per whitespace-separated item). `last_error_code` becomes `detail:<code>` when the detail is a short code and `http_400` otherwise.
- Instrumentation. Every code exchange and every refresh is logged at info with the server name, `expires_in`, whether a refresh token came back, whether it was rotated and the granted scope (the scope string the provider returned), never a token value. The same facts are stored per server (migration 0008) and shown on the admin OAuth card and in `list_servers`, `get_server` and `check_server` as a nested `oauth` object: connected, token expiry, whether it can refresh, last refresh time and result, last error code, consecutive failures, persist pending and warnings. Provider-derived text (the error of the last failed refresh, also in the error the pool shows as the server's last error and in the callback page's exchange error and the granted scope) is redacted, truncated, and returned only in fields named `untrusted_upstream_text` and `untrusted_granted_scope` in the admin MCP; the web page escapes it. The object is nested because `serverInfo` and `check_server` already have a top-level `untrusted_upstream_text`.
- Expiry unknown. `expires_in` is accepted as a JSON number or string. When the provider returned none, the stored expiry is empty and the status says "expiry unknown" (not "no expiry") in the UI and the admin MCP: the token is used until the upstream rejects it, which then forces a refresh.
- No refresh token. When a code exchange returns none, the gateway logs a warning and records it: the OAuth card and the admin MCP show "No refresh token was issued: reconnect when the access token expires", with the hint that some providers issue one only when the scopes include `offline_access` or the extra authorize parameters include `prompt=consent` (both can be set on the server; `offline_access` is also requested automatically when the provider lists it).
- Background refresh (keep-alive). Some providers expire a refresh token that was not used for a while, so one background refresher in the OAuth manager (started after `LoadIndex`, stopped on shutdown) refreshes every connected oauth server that has a refresh token and a known expiry at about 80% of the access token's lifetime, at least one minute after the last refresh and spread by a random +-10%, whether or not anybody calls the server. It uses the same per-server lock and the same sharing of a refresh that ran meanwhile as `Token`, so a credential is never refreshed twice at once, and the same failure rules: a grant that was rejected (terminal code, or three strikes) is left alone until the admin reconnects, and a failed attempt of any kind is retried after a backoff that doubles with every failure from 30 s, at most 10 minutes. A server whose expiry is unknown (zero `expires_at`) is not refreshed proactively: there is nothing to schedule. When the refresher's attempt ends the grant (a terminal code or the third strike), the manager restarts the server's session through the change hook, outside the server's lock: the restarted session asks for a token, which answers `needs_auth` from the stored status without a request, so pool health, the events and the outage webhook see the outage at once instead of when the access token expires. A refresh in flight is allowed to finish and store its tokens when the manager is closed, which then also makes one last bounded attempt to store tokens that are only in memory because a write failed (a restart during a store outage can still lose them). Servers that were disconnected, deleted or no longer use OAuth are dropped from the refresher.
- Changing an oauth server's URL or client, leaving the oauth mode, or deleting the server removes its tokens and pending attempts. The in-memory session is dropped only after the database delete succeeded; a failed delete is reported and changes nothing. Editing only the loopback redirect URI or the extra authorize parameters keeps the tokens; they apply to the next authorization.
- The SDK's `auth.AuthorizationCodeHandler` is not used: it runs the whole flow inside one call and waits for the code in-process, while here the flow spans two HTTP requests, possibly across a restart, so its state lives in the database. Its `OAuthHandler` is not used either: only the streamable transport supports it, and the gateway needs the same behaviour on SSE. Discovery and registration use the SDK's `oauthex` and `auth` helpers; code exchange and refresh use `golang.org/x/oauth2`.

## Admin UI

- One admin, password from `CENTRALMCP_ADMIN_PASSWORD`. The session cookie is HMAC-signed with a key generated at start, so a restart (needed to change the password) signs the admin out and old cookies, including logged-out ones, stop working. Cookies are `HttpOnly`, `SameSite=Lax`, scoped to `/admin`, and `Secure` when the request came over HTTPS (directly or with `X-Forwarded-Proto: https`); this is decided per request because the admin is often reached over plain HTTP on a private network while the public URL is HTTPS.
- Every non-GET request needs a CSRF token bound to the session, and passes Go's cross-origin check. Every route except the login page and static files needs a session; one wrapper applies both, so a route cannot be added without them.
- Logins are limited to 10 attempts per minute per client address (a client over its limit only locks itself out until the minute ends), with 0.5 s added to each failure. Addresses that never signed in successfully also share a hard cap of 100 attempts per minute, which bounds guessing from many addresses; addresses that signed in successfully in the last 30 days (remembered in memory, at most 64) are exempt from that cap, so a flood from elsewhere cannot lock the admin out. Proxy headers are not trusted for the address, so behind a reverse proxy all clients share one address.
- Strict CSP (`script-src 'self'`, no inline script or style); htmx runs with eval and injected styles disabled.
- The server form has the tool call timeout in seconds. The OAuth card shows the token expiry (or "expiry unknown"), the last refresh and its result, the last error code with the failure count, the granted scope, the missing refresh token warning and a pending store of refreshed tokens.
- Stored secrets are never sent back to the browser: forms show whether a secret is set, a blank field keeps it, and a checkbox removes it. Changing `auth_mode` deletes the secrets of the mode left behind.
- Every change to servers, namespaces or mappings ends with a gateway reload, done by `internal/control` (shared with the admin MCP). API keys are checked against the store per request, so creating or revoking one needs no reload; an event stream already open with a revoked key stays open until it ends. The Settings page lists, creates and revokes the admin API keys of the admin MCP endpoint.
- The server list and page show `down since` for unhealthy servers, and the servers page a "Recent events" section (last 50, newest first, escaped). A new server connects at once; with lazy connecting it stays `idle` until used, and "Check now" connects it on demand. The namespace form has the "Keep listing tools of unavailable servers" and "Lazy tools" checkboxes, and a Description field (the MCP instructions, at most 4096 characters, with the note about the first 512), and the page shows `<PUBLIC_URL>/mcp` as the endpoint with `/n/{slug}/mcp` as an alias.

## Admin MCP

An MCP endpoint, `/admin/mcp`, through which an MCP client administers the gateway. It exists for automation: the same operations as the web admin, without a browser.

- **Enablement.** Off unless `CENTRALMCP_ADMIN_MCP=true`; off means 404 on the private handler and, as always, on the public one (`NewPublic` has no such route). With Tailscale enabled it is served on the tailnet listener only (see Tailscale); without it, it sits on the same private listener as the admin UI.
- **Auth.** `Authorization: Bearer <admin key>`, checked before anything else; every failure gets the same 401 with `WWW-Authenticate` as on namespaces. Admin keys (`cmcpa_...`) are created and revoked only in the web admin (Settings page, session and CSRF), never through this endpoint, and are shown once. A namespace key does not open `/admin/mcp` and an admin key opens neither `/mcp` nor `/n/{slug}/mcp`. `last_used_at` is written in the background like namespace keys. The endpoint has no cookie and no CSRF token: it is mounted with a pattern more specific than `/admin/`, so the session wrapper never sees it. It has its own `mcp.Server` and `StreamableHTTPHandler`, with the same 2 hour idle session timeout as namespaces.
- **Tools.** `list_servers`, `get_server`, `recent_events`, `check_server`, `reconnect_server`, `set_server_enabled`, `create_server`, `update_server`, `delete_server` (needs `confirm`), `start_oauth`, `complete_oauth_manual`, `disconnect_oauth`, `list_namespaces`, `create_namespace`, `update_namespace` (including `keep_unavailable_tools`, `lazy_tools` and `description`; `create_namespace` takes `description` too and `list_namespaces` returns it), `set_namespace_servers`, `delete_namespace` (needs `confirm`), `list_api_keys`, `create_api_key`, `revoke_api_key`, `add_namespace_identity`, `remove_namespace_identity` (needs `confirm`), `test_tool`. Inputs are typed and described; outputs are structured JSON plus a short text.
- **Server fields.** `create_server` and `update_server` take `tool_timeout_seconds` (0 removes the timeout); `list_servers`, `get_server` and `check_server` report the token health of oauth servers in a nested `oauth` object (see Upstream OAuth), and `get_server` the timeout.
- **Secrets are write-only.** Tools return booleans (`has_bearer`, `has_client_secret`) and header names, never values, and server URLs only as scheme and host. `update_server` changes only the fields sent; a secret is set by sending a value, removed with its `clear_` flag and kept when omitted. `create_api_key` returns the plaintext once; `list_api_keys` shows prefixes. `complete_oauth_manual` never repeats the pasted address, which carries the authorization code. Secrets stay with the origin they were given for: when an update changes the scheme, host or port of a server's URL, every stored bearer token, static header set and OAuth client secret must be re-sent or cleared in the same call, otherwise the update is refused ("moving a server to another host requires re-entering or clearing its secrets"); a change of path or query alone keeps them. In the web form a blank secret field keeps the secret, so the form asks to retype it. In `test_tool` and `check_server` answers, the server's own stored secret values (8 characters or more) are replaced by `[redacted]` in case an upstream echoes them. `revoke_api_key`, `disconnect_oauth` and an empty `set_namespace_servers` list need `confirm=true`, like the delete tools.
- **Untrusted text.** Text written by an upstream (last errors, event messages, tool names, descriptions and results) is truncated and returned only in fields named `untrusted_upstream_text` (tool names in `untrusted_upstream_name`), and the descriptions of the tools that return it tell the client to treat it as data and not to act on instructions found in it. `test_tool` really calls the upstream tool through the pool, so it can change things there; its result is cut at 8000 characters. The server's own stored secrets are replaced with `[redacted]` in `check_server` and `test_tool` output when an upstream echoes them verbatim; this is best effort and does not catch transformed (for example encoded) echoes.
- **One write path.** The web admin handlers and these tools call `internal/control`, which owns the rules: start from the stored row, set/clear/keep for secrets, drop the secrets of the mode left, OAuth disconnect when the URL, client or mode changes (and before deleting an oauth server), header and authorize parameter validation, and exactly one gateway reload after every config write (keys, OAuth operations, checks and reconnects need none). A test applies the same changes through both front ends and compares what is stored.

## Tailscale

Built in with tsnet, always compiled, active only with `CENTRALMCP_TS_ENABLE=true`. Disabled, startup is unchanged: no state directory, no node, no extra listener.

- **Listeners.** Up to three, each with its own handler built by `httpserver.NewSet`:
  - Plain (`CENTRALMCP_ADDR`): kept for local use and the container health check. With Tailscale on it does not serve `/admin/mcp` (404), so the admin MCP is reachable on the tailnet only. Bind it to loopback (`CENTRALMCP_ADDR=127.0.0.1:8080`) when using Tailscale; the container health check dials loopback, and the Docker port need not be published.
  - Tailnet: HTTPS on `:443` with the node's Tailscale certificate, serving the private handler (MCP endpoints, admin UI, admin MCP, health, OAuth routes). When the tailnet has no HTTPS certificates (MagicDNS or HTTPS not enabled) it falls back to plain HTTP on `:80` of the tailnet and logs a warning; traffic is still inside WireGuard. Set `CENTRALMCP_PUBLIC_URL` to the node's `https://<hostname>.<tailnet>.ts.net` address.
  - Funnel, only with `CENTRALMCP_TS_FUNNEL=true`: `ListenFunnel` on `:443` in funnel-only mode (so it does not clash with the tailnet listener), serving `httpserver.NewPublic` only: `GET /oauth/callback` and `GET /oauth/client-metadata.json`. Never the private handler, never identity. Because it faces the internet it has its own server settings: 5 s header, 10 s read and write and 30 s idle timeouts, 8 KiB of headers, and at most 64 concurrent connections (excess ones are closed at once). The tailnet and plain servers keep no read, write or idle timeout, since MCP event streams stay open. This makes the client metadata document (CIMD) reachable by OAuth providers; to use it set `CENTRALMCP_OAUTH_CIMD=true` and a `CENTRALMCP_PUBLIC_URL` that is the Funnel address. Funnel must be allowed for the node in the tailnet policy and HTTPS enabled.
- **Start and stop.** The plain listener starts first and does not wait for the node: without an auth key and without state, bringing the node up waits for an interactive login whose URL is logged. A failure to bring the node up is logged and leaves the plain listener running. Shutdown closes every listener, then the node.
- **State.** `<CENTRALMCP_DATA_DIR>/tsnet` (created only when enabled; keep it on the data volume so the node keeps its identity). `CENTRALMCP_TS_AUTHKEY` registers the node on first start and is optional once state exists. It is the only credential source: when the node is created, `TS_AUTHKEY`, `TS_AUTH_KEY`, `TS_CLIENT_SECRET`, `TS_CLIENT_ID`, `TS_ID_TOKEN` and `TS_AUDIENCE` are removed from the process environment, so a stray variable cannot register or change the node. The key is never logged, shown or put in an error. Log upload to Tailscale's log service is off (tsnet's no-logs mode is set before the node starts) unless `CENTRALMCP_TS_LOG_UPLOAD=true`. tsnet's backend log is discarded; its status messages (login URL) go to the normal log at info level. The node is named `CENTRALMCP_TS_HOSTNAME` (default `centralmcp`). `CENTRALMCP_TS_CONTROL_URL` points it at a self-hosted coordination server; it is set explicitly and `TS_CONTROL_URL` is cleared like the other `TS_*` variables. With a custom coordination server, all identity trust (logins and tags used by the identity mapping) moves to that server. A tailnet with network flow logging enabled refuses nodes that do not upload logs: set `CENTRALMCP_TS_LOG_UPLOAD=true` there.
- **Identity instead of a key.** On the tailnet listener only, a request to `/mcp` with no `Authorization` header is identified by `WhoIs` of its remote address. The caller's login name (user-owned node) or tags (tagged node; Tailscale's placeholder login for those is never used) are looked up in `namespace_identities`. Exactly one namespace matching: served as that namespace. None or several: the usual 401. The lookup is per request against the store, so removing a mapping denies at once, and sessions stay isolated per namespace. A Bearer key, when the header is present, always wins and behaves as before; a present but invalid header is a 401, never a fallback to identity. The alias `/n/{slug}/mcp` always needs a key. Plain and Funnel listeners never use identity: the marker that enables it is set by a wrapper around the tailnet handler only (unexported context key). Which identity a peer stands for is one pure function: a user node is its owner's login; a tagged node is its tags only (Tailscale's placeholder login for tagged nodes never matches); a tagged node shared in from another tailnet (`Sharer` set) gets no identity at all, since its tags belong to the other tailnet; an answer without node or profile is an error and so a denial. Mappings are managed on the namespace page, in the control layer and with `add_namespace_identity` and `remove_namespace_identity`. They need no gateway reload. Default is deny: no mapping, no access. Whether tags of a node from another tailnet are stripped or marked as shared when it connects to this node through node sharing has not been verified against a real tailnet; until it is, avoid tag mappings on a gateway that is shared out to other tailnets (login mappings are unaffected).
- **Identity is ambient authority**, so an identified request must look like an API call, not like a browser acting for the user. It is refused with 403 when it carries `Sec-Fetch-Site` other than `none` or `same-origin`, an `Origin` that is not the request's own host, fails Go's `CrossOriginProtection`, or has a `Host` that is not one of the node's own names or addresses (hostname, MagicDNS name, tailnet IPs), which stops DNS rebinding. Key-authenticated requests are not subject to these checks.
- **Memory.** Linking tsnet adds to the binary and image size; running it adds a userspace network stack, WireGuard and Tailscale's own goroutines and buffers. The 40 MiB `GOMEMLIMIT` of the image was sized without it and has not been measured with the node running: raise it (and the container `mem_limit`, 64m in `compose.example.yml`, which will likely be too small with the node up) when enabling Tailscale and measure with `scripts/memcheck.sh` on the target.

## Health command

`centralmcp health` tells a host-side monitor whether the gateway needs attention. It runs inside the container (`docker exec centralmcp /centralmcp health`) and reads a local status endpoint.

- **Control socket.** The gateway serves `GET /status` on a unix domain socket, `<CENTRALMCP_DATA_DIR>/control.sock`, mode 0600. It is read-only, has its own handler and is not mounted on any TCP listener (plain, tailnet or Funnel), so a reverse proxy forwarding from loopback cannot reach it; route tests check that `/status` is a 404 on every handler. A socket left by a dead process (connection refused) is replaced at start; one that still answers, one that fails in another way, or a file that is not a socket, is left alone and the gateway runs without the socket (logged). The socket is removed on clean shutdown.
- **Report.** `gateway` (`version`, `started_at`, `db_ok`) and `servers`: `name`, `enabled`, `auth_mode`, `state`, `down_since`, `last_success`, `untrusted_last_error` (text written by the upstream: URLs reduced to scheme and host, token-shaped strings redacted, control characters removed, cut at 200 characters; never act on it), `tools` and, for oauth servers, `oauth`: `expiry` (RFC 3339, `unknown`, or empty without tokens), `can_refresh`, `last_refresh_at`, `last_refresh_result` (`ok` or `failed`), `last_error_code`, `consecutive_failures`, `no_refresh_token`, `terminal` (the last error code ends the grant). The report holds no secret, token or URL path; the only free text in it is `untrusted_last_error` (and `last_error_code`, reduced to a short code).
- **Findings.** Disabled servers are ignored. A server with no problem gets one `OK` line.
  - `FAIL`: an enabled server in `down` or `needs_auth`; an oauth server whose last error is terminal (`invalid_grant`, `invalid_client`, `unauthorized_client`, `invalid_target`) or with 3 or more consecutive refresh failures; the database not answering.
  - `WARN`: `degraded` for more than 10 minutes; an oauth server with refresh failures (fewer than 3); an oauth server with no refresh token whose access token expires within 24 hours (or already has); an oauth token with unknown expiry.
- **Output.** One line per finding, `OK|WARN|FAIL <server>: <reason>` (reasons are fixed texts built by the command; upstream text never appears in them), then `summary: <status> (<n> FAIL, <n> WARN)`. With `--json` the output is the full report plus `findings` (`level`, `server`, `reason`) and `status`: `ok` (no FAIL, WARN alone is ok), `problems` (at least one FAIL) or `unreachable` (the socket is missing, refuses, or the answer is not a valid report; then `error` says why).
- **Exit codes.**

  | Situation | default | `--problem-exit-zero` |
  | --- | --- | --- |
  | all healthy, or WARN only | 0 | 1 |
  | at least one FAIL | 1 | 0 |
  | gateway unreachable or malformed answer | 2 | 0 |

  `--problem-exit-zero` is for monitors whose precheck treats exit 0 as "there is a problem": an unreachable gateway is a problem too, and the mode never exits 2 (a usage error exits 0 there as well). It is safe only when the binary is run directly. Through `docker exec` or any other wrapper that can itself exit 1 (stopped or missing container, daemon down, OOM kill 137, timeout 124) a dead gateway would read as 1, "all healthy". Host-side monitors should instead invert the default mode in the wrapper, so every failure to run it counts as a problem (see the README). `--socket PATH` overrides the socket path. The gateway builds the report within 3 s and the client waits 5 s, so a slow database is reported as a database FAIL and not as unreachable.

## Profiles by blast radius

A single `/mcp` endpoint serves several namespaces; the API key selects the namespace, so one gateway can offer different capabilities to different callers without any client-side rule. Three profiles, each with its own keys:

- `default`: no tool that executes code, moves money or messages people. This is what every interactive client gets.
- `ops`: opt-in per project. Holds the servers that can do those things. Its namespace description carries the safety text (what is allowed, what needs confirmation); clients receive it as MCP instructions when a session starts.
- `bots`: unattended agents. The same as `default` or stricter (for example read-only servers only).

Enforcement is by membership in the gateway: a tool that is not in the namespace of the key does not exist for that caller, whatever the client is told or configured to do. Do not rely on client-side permission settings for this. Administration stays separate: admin keys and `/admin/mcp`, which namespace keys never open.

## Memory budget

- No CGO, pure Go SQLite, `GOMEMLIMIT=40MiB` in the image.
- No per-request buffering of whole upstream responses beyond what the SDK needs.
- The event history is a ring of 256 entries (messages cut to 300 characters), the webhook queue holds 32 messages, and there is one stored tool list per server, so none of them grows with uptime.
- Admin UI is server rendered; htmx (about 16 KB gzipped) is the only JS, embedded.
- Target is measured with ~15 upstream servers and a few hundred tools.

## Operations

- `scripts/memcheck.sh` starts the image with N fake upstream servers, configures them through the admin UI, drives client traffic and reports the container RSS.
- Releases: pushing a `v*` tag builds a multi-platform image and pushes it to GHCR (`.github/workflows/release.yml`).
- `centralmcp health` reports problems from the control socket (see Health command).
- `centralmcp import-metamcp FILE` imports servers and namespaces from a MetaMCP export file (see `docs/metamcp-import.md`); OAuth servers arrive without tokens.

## Deployment

Distroless static image, `/data` volume, health check through the binary.
Inbound access is expected over a private network (e.g. a VPN). OAuth
providers need to reach `<CENTRALMCP_PUBLIC_URL>/oauth/callback`; when the
gateway is private, expose only that path through a tunnel or reverse proxy.

Host networking (`network_mode: host`) lets the gateway reach upstream
servers that listen only on the host's loopback (for example
`http://127.0.0.1:8765/mcp` with auth mode `none`). Consequences:

- Compose `ports:` mappings are ignored; the gateway listens where
  `CENTRALMCP_ADDR` says, directly on the host. Bind it to loopback
  (`127.0.0.1:8080`); `:8080` would expose the admin UI and the keyed
  endpoints on every host interface.
- Reach it through the built-in Tailscale listener, which is independent of
  `CENTRALMCP_ADDR`, or through a proxy on the same host. A same-host proxy
  that forwards to `127.0.0.1:8080` with a non-local `Host` header is
  refused by the MCP SDK's DNS rebinding protection (403); the Tailscale
  listener is not affected because its requests do not arrive on loopback.
- Upstream URLs on loopback are connected to as given; there is no
  address filter on upstream connections (only on OAuth discovery and token
  requests).
