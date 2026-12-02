# CentralMCP

A small, self-hosted MCP gateway. CentralMCP connects to remote MCP servers,
handles their authentication (static headers or OAuth), and exposes them as a
single MCP endpoint per namespace.

Design goals:

- **Light**: one static Go binary, SQLite, under ~50 MB of RAM, image of a few tens of MB.
- **Explicit**: every upstream server has an explicit auth mode (`none`, `static`, `oauth`). Nothing is inferred.
- **Observable**: the health of every upstream server is visible in the admin UI.

Status: early development. See [docs/design.md](docs/design.md) and [docs/plan.md](docs/plan.md).

## Run

```sh
export CENTRALMCP_SECRET_KEY=$(openssl rand -base64 32)
export CENTRALMCP_ADMIN_PASSWORD=change-me
docker compose -f compose.example.yml up --build
```

Only `centralmcp` without arguments starts the gateway. `centralmcp help` (or `-h`, `--help`) lists the commands and `centralmcp version` prints the version; an unknown command or flag prints the same list and exits with status 2, without opening the database or a port. So `docker exec centralmcp /centralmcp --help` is safe on a running container.

`compose.example.yml` is hardened. If you used an earlier copy, this is what changes:

- **Port on loopback only** (`127.0.0.1:8080:8080`): the gateway is no longer reachable from other hosts on port 8080. Put a reverse proxy with TLS in front, use the built-in Tailscale listener, or write `8080:8080` to publish it as before (and keep `/admin` off the public internet).
- **Read-only root filesystem** with a 16 MB `tmpfs` on `/tmp`: only the `/data` volume is writable (database, control socket, Tailscale state), so a compromised process cannot change the binary or plant files. `docker exec centralmcp /centralmcp health`, `export` and `apply` still work.
- **`cap_drop: ALL` and `no-new-privileges`:** the process runs as `nonroot` and needs no Linux capability. Remove these lines only if you add something to the container that does.

Upstream servers that listen only on the host's loopback need host networking: see the commented `network_mode: host` variant in `compose.example.yml` and "Deployment" in [docs/design.md](docs/design.md). With host networking, bind `CENTRALMCP_ADDR` to `127.0.0.1:8080`.

| Variable | Default | Purpose |
| --- | --- | --- |
| `CENTRALMCP_ADDR` | `:8080` | Listen address |
| `CENTRALMCP_DATA_DIR` | `/data` | SQLite database directory |
| `CENTRALMCP_PUBLIC_URL` | `http://localhost:8080` | External base URL; OAuth providers redirect to `<PUBLIC_URL>/oauth/callback`. A path is allowed; a query or a fragment breaks OAuth redirects and is warned about at start; a user name or password is dropped, with a warning |
| `CENTRALMCP_LAZY_CONNECT` | `false` | `true` opens upstream sessions on first use instead of when a server is added or changed |
| `CENTRALMCP_WEBHOOK_URL` | unset | Optional. Receives a JSON POST when a server has been down for `CENTRALMCP_WEBHOOK_AFTER` and when it recovers. Treated as a secret: never logged or shown |
| `CENTRALMCP_WEBHOOK_AFTER` | `5m` | How long a server must stay down before the webhook is called |
| `CENTRALMCP_OAUTH_CIMD` | `false` | Use a client ID metadata document with providers that support it. Needs an https public URL and `<PUBLIC_URL>/oauth/client-metadata.json` reachable by the provider |
| `CENTRALMCP_ADMIN_MCP` | `false` | `true` turns on the admin MCP endpoint at `/admin/mcp`, for MCP clients that manage the gateway. It needs an admin API key created in the admin UI under Settings. Off: the path answers 404 |
| `CENTRALMCP_METRICS` | `false` | `true` serves `/metrics` (Prometheus text format) on the private listeners, never on Funnel. See "Metrics" below |
| `CENTRALMCP_METRICS_TOKEN` | unset | Optional. When set, `/metrics` needs `Authorization: Bearer <token>`. Treated as a secret: never logged or shown |
| `CENTRALMCP_CALL_LOG` | `false` | `true` records one row per tool call (metadata only, never arguments or results) for the Usage page and the `tool_usage` admin MCP tool. See "Tool call log" below |
| `CENTRALMCP_CALL_LOG_DAYS` | `30` | How long the tool call log keeps calls (1 to 3650); it also keeps at most 100,000 rows |
| `CENTRALMCP_TS_ENABLE` | `false` | `true` starts a built-in Tailscale node (tsnet) next to the plain listener. See "Tailscale" below |
| `CENTRALMCP_TS_HOSTNAME` | `centralmcp` | Name of the node on the tailnet |
| `CENTRALMCP_TS_AUTHKEY` | unset | Auth key that registers the node on first start. Optional once `<DATA_DIR>/tsnet` holds the node state. Treated as a secret: never logged or shown |
| `CENTRALMCP_TS_CONTROL_URL` | unset | Coordination server of a self-hosted control plane. Unset: Tailscale's own |
| `CENTRALMCP_TS_LOG_UPLOAD` | `false` | `true` lets the Tailscale node upload its logs to Tailscale's log service. Off by default; a tailnet with network flow logs enabled refuses a node that does not upload, so set it to `true` there |
| `CENTRALMCP_TS_FUNNEL` | `false` | `true` exposes only `/oauth/callback` and `/oauth/client-metadata.json` to the internet through Tailscale Funnel. Needs `CENTRALMCP_TS_ENABLE=true` |
| `CENTRALMCP_SECRET_KEY` | required | 32 random bytes, base64 (surrounding whitespace, such as the newline of a secret file, is ignored). Encrypts stored secrets |
| `CENTRALMCP_ADMIN_PASSWORD` | required, or the hash below | Admin UI password |
| `CENTRALMCP_OAUTH_ALLOW_PRIVATE` | `false` | `true` lets the OAuth flows of every server (discovery, registration, token and refresh requests) reach private and tailnet addresses. Prefer the per-server checkbox **Allow private and tailnet addresses** in the OAuth section of the server form (`oauth_allow_private`). Link-local addresses (cloud metadata) are refused either way. |
| `CENTRALMCP_ADMIN_PASSWORD_HASH` | unset | bcrypt hash of the admin password, instead of `CENTRALMCP_ADMIN_PASSWORD` (not both). Make it with `echo 'the password' \| docker run -i --rm centralmcp hash-password` (or `centralmcp hash-password`, which reads one line from standard input). It keeps the password itself out of the environment, `docker inspect` and env files; it does not protect the database. |

Settings that are accepted but have no effect or look like a mistake (`CENTRALMCP_OAUTH_CIMD` with an http public URL, `CENTRALMCP_TS_*` without `CENTRALMCP_TS_ENABLE=true`, a public URL with a query, fragment or user name) are logged as warnings at start, by name only.

## Use

1. Open `http://<host>:8080/admin/` and sign in with the admin password.
2. Add your remote MCP servers, choosing an auth mode for each.
3. Create a namespace, tick the servers it should expose, and create an API key (shown once).
4. Point an MCP client at `<CENTRALMCP_PUBLIC_URL>/mcp` with the header `Authorization: Bearer <key>`. The key selects the namespace, so every client uses the same URL. Tools appear as `<server>__<tool>`. `<CENTRALMCP_PUBLIC_URL>/n/<slug>/mcp` works as an alias; it also requires a key of that namespace.
5. Optional: give a namespace a description (up to 4096 characters). Clients receive it as the MCP server instructions when a session starts, so say what the namespace is for; some clients show only the first 512 characters, so make those self-contained. Sessions that are already open keep the text they got.
6. Optional: tick "Lazy tools" on a namespace to expose only `search_tools` and `call_tool` instead of every tool. A model finds a tool with `search_tools` (by name, description or server name) and runs it with `call_tool`.
7. Optional: set a "Tool call timeout" (seconds, default 0 for none) on a server. A call that gets neither an answer nor a progress notification for that long fails with `upstream server <name> did not answer within <N> s` and is not retried; every progress notification starts the time again and, when the client sent a progress token, is passed on to it.

## OAuth servers

The server page shows the health of the tokens of an OAuth server: when the access token expires (or "expiry unknown" when the provider gave no expiry), the last refresh and its result, the last error code, the granted scope and a warning when the provider issued no refresh token ("No refresh token was issued: reconnect when the access token expires"; some providers issue one only with the `offline_access` scope or the authorize parameter `prompt=consent`). The same is in the admin MCP (`list_servers`, `get_server`, `check_server`). The gateway refreshes connected servers in the background at about 80% of the access token lifetime, so grants that expire when unused stay alive. A rejected grant (`invalid_grant` and similar) needs a reconnect at once; an answer without a usable error code (blank, or JSON without `error`) needs one after three consecutive failures. Refreshed tokens are not dropped when the database cannot be written: they are kept in memory and written again at the next use and on shutdown; a restart during a store outage can still lose them. See `docs/design.md`.

## Tailscale

With `CENTRALMCP_TS_ENABLE=true` the gateway joins your tailnet itself (tsnet), no sidecar needed. Give it `CENTRALMCP_TS_AUTHKEY` on first start (the only auth key source: `TS_AUTHKEY` and the other `TS_*` credential variables are ignored); the node state is kept in `<CENTRALMCP_DATA_DIR>/tsnet`, so keep that on the data volume.

- The tailnet listener serves everything over HTTPS on `:443` (plain HTTP on `:80` with a warning when the tailnet has no HTTPS certificates). Set `CENTRALMCP_PUBLIC_URL` to the node's `https://<hostname>.<tailnet>.ts.net`.
- The admin MCP endpoint is served there only. Bind `CENTRALMCP_ADDR` to loopback (for example `127.0.0.1:8080`) so the plain listener stays local; the health check keeps working.
- On a namespace page, "Tailnet access" lists logins (`user@example.com`) and tags (`tag:example`) that may use `/mcp` without a key from the tailnet. An identity must map to exactly one namespace; a key always wins. Cross-site browser requests and unexpected Host headers are refused on that path.
- `CENTRALMCP_TS_FUNNEL=true` exposes only the OAuth callback and the client metadata document to the internet.
- Memory with the node running is not covered by the default `GOMEMLIMIT=40MiB` nor by the `mem_limit: 64m` of `compose.example.yml`, which will likely be too small (the node adds a userspace network stack): raise `mem_limit` and `GOMEMLIMIT` together when enabling Tailscale, and measure.
- Tags of a node shared in from another tailnet are never matched.

See `docs/design.md`.

## Tool filter and redaction

Each server has a tool filter and a result redaction, both set on the server page (or with `create_server` / `update_server` of the admin MCP) and applied on save, without restarting the upstream session.

- `Allowed tools` (`tools_allow`) and `Denied tools` (`tools_deny`) are lists of patterns over the upstream tool name (not the `<server>__<tool>` one). A tool is exposed when the allowed list is empty or has a pattern that matches it, and no denied pattern matches it. `*` matches any run of characters (a `/` included), `?` any one character, everything else is literal; brackets and backslashes are refused. At most 100 patterns of 128 bytes, no whitespace.
- A hidden tool is absent from `tools/list` and from `search_tools`, and a call to it fails with a tool error ("disabled by the gateway's configuration"): by direct call, by `call_tool`, and in the upstream pool itself, so a stale registration can never forward it. The server page lists the tools and marks the hidden ones, see Blocking single tools and single actions.
- Example for TrackingTime, read-mostly: allow `list_*`, `get_*`, `track_task`, `stop_task`, `create_event`; deny `get_me`. That tool returns plaintext OAuth tokens of the account.
- `Redact secrets in tool results, resources and prompts` (`redact_results`, on by default, also for existing servers) replaces with `"[redacted]"` the value of the keys `access_token`, `refresh_token`, `id_token`, `token`, `account_token`, `api_key`, `apikey`, `secret`, `client_secret`, `password`, `authorization`, `icalendar_feed`, `auth_token`, `oauth_token`, `session_token`, `bearer_token`, `private_key`, `x_api_key`, `access_key`, `secret_key` and `secret_access_key` at any depth, plus the server's extra keys (`redact_keys`). Case, `-` and `_` do not matter (`accessToken` is `access_token`); the whole key must match, so `max_tokens` is left alone. It covers structured content, text that is a JSON document, the text of embedded resources, and (with a conservative pattern) `"key": "value"` pairs inside other text. Values that are null or boolean are kept.
- Nothing is denied by default: the deny rule (for example `get_me`) must be saved on each server that needs it. Redaction is the safety net behind it, not a substitute.
- False positives: a tool whose purpose is to return a token or a password gets `"[redacted]"` until redaction is turned off for that server; a `token` key used as a pagination cursor is redacted too; and a non-string value under a sensitive key becomes a string, which can break a tool's output schema.
- Limits: this is a safety net, not a guarantee (a secret under another key name, or not quoted as a JSON string, is not found). Resource texts and prompt messages are redacted the same way (resource blobs are not checked); the tool filter applies to tools only, rules can block prompts and resources.

## Blocking single tools and single actions

The server page has a **Tools and access rules** section, below the status. It lists every tool of the server (live, or the last-known-good list when the server is not connected), the hidden ones included, each with a **Block** / **Unblock** button. A blocked tool disappears from tool lists and search in every namespace, and calls to it fail. The admin MCP has the same with `set_tool_blocked`, `add_rule`, `list_rules` and `remove_rule`.

Rules can also block single actions of a tool that runs many operations through its arguments (ClickUp's `clickup_execute_operator`, a generic `action` or `method` parameter). In the add-rule form, write one condition per line; all of them must hold for a call to be refused:

```
model in automation
operator in delete, delete_many
```

- `argument in v1, v2` refuses calls where the argument is one of the values. `argument not in v1, v2` allows only those values: any other value, and a missing argument, is refused.
- Nested arguments are written with dots (`body.type`). Arrays met on the way are looked into element by element, so a batch with one forbidden element is refused.
- Values ignore case and surrounding spaces and accept `*` and `?`; argument names ignore case; numbers compare by value. A value that is an object cannot be compared, and a call whose arguments repeat a key is refused.
- The tool stays listed; a refused call returns a tool error naming the rule (`blocked by the gateway's rule 3 (tool clickup_execute_operator when operator in delete)`). It is reported as `blocked` in the metrics and the call log.
- Rules are enforced in the upstream pool, so they cover direct calls, lazy `call_tool` and the admin `test_tool`. A rule that cannot be read back (a hand-edited row) hides every tool of its server until it is removed.

### Rules for one key profile

A rule applies in every namespace, or only in one (the **Applies in** select of the add-rule form, `namespace` in `add_rule`). A namespace is a key profile (`default`, `ops`, `bots`): its rules block the clients that use its API keys or tailnet identities, and not the clients of another namespace on the same server. Calls that name no namespace, such as the admin `test_tool`, get every rule of the server. The tool filter and the kind switch stay per server. There is no rule per single API key: keys of one namespace share its rules, so give a client that needs different limits a namespace of its own.

### Prompts and resources

Rules block prompts and resources the same way, without conditions. In the add-rule form pick **Resources (URI)** or **Prompts**; the section also lists the prompts, resources and resource templates of a connected server with a Block button each.

- A resource rule is a glob over the URI (`file:///private/*`). A resource it matches is not listed, and a read of a matching URI is refused, also when the read would go through a template. The URI is matched as sent and in a canonical form (scheme and host lower case, path percent-decoded, `.` and `..` removed), so another spelling of a blocked URI is blocked too; while a server has resource rules, a URI with an encoded `/` or `\`, an opaque URI with a `%`, a URI without a scheme or with a user part (`u@host`), a file URI with a host other than `localhost`, or one that does not parse, is refused. File URIs are compared as `file:///path` whatever their spelling (`file:/x`, `file://localhost/x`). Patterns must be written in that form (lower-case scheme and host, no `%`, no `.` or `..` segments, `file:///` for files), otherwise they are refused on save. Blocking by URI is a deny list over spellings: prefer broad patterns (`notes://private/*`) to single URIs. A template is hidden when the glob matches its URI template (`notes://items/{id}` is matched by `notes://items/*`).
- A prompt rule is a glob over the upstream prompt name.
- Refused reads and gets return a JSON-RPC error saying the item is blocked. The pool refuses them too.
- An invalid filter or rule now hides the server's prompts and resources too, not only its tools.

### Blocking by kind

`Block tools by kind` on the server form (`block_kind` in the admin MCP) hides tools by the annotations the server gives them:

- **Destructive tools:** hides every tool not marked read-only (`readOnlyHint`), unless it is marked non-destructive (`destructiveHint: false`).
- **Every tool not marked read-only:** keeps only the read-only ones.

Annotations are the upstream's own claims, not a guarantee. A tool without annotations counts as writing and destructive. Explicit denies (filter, rules) always win: the switch can only hide more. `Kind exceptions` (`kind_except`) lists patterns the switch leaves alone, for example one write tool you want on a read-only server. The pool checks the annotations of the live session on every call.

## Locking permissions

A client holding an admin key (admin MCP endpoint), or a script running `centralmcp apply` or `centralmcp import`, could otherwise unblock itself. Two controls stop that:

- **Locked rules.** Tick **Lock it** when adding a rule, or use **Lock** in the rule list; the kind switch has its own lock in the same section. A locked rule can be unlocked, and so changed or removed, only on the server page by a person signed in to the admin UI (unlock first, then remove). While a server has a locked rule or kind switch, automation also cannot delete the server, change its URL, transport, authentication mode, headers or OAuth client settings (client ID, scopes, redirect, authorize parameters), or add or move another server onto the same host (compared without case, trailing dot or default port, IP addresses in canonical form; a second DNS name or a proxy for the same upstream is not detected, the human-only setting covers that). A locked rule for one namespace also locks who uses namespaces: automation cannot mint API keys, map tailnet identities or add servers to a namespace.
- **Permissions are human-only** (Settings). Every permission change from automation is refused: tool filters, rules, kind switches, adding, deleting or re-pointing servers, namespaces, their members, API keys and identities. The import is refused as a whole. Only the admin UI can switch it on or off.

Refusals return an error saying it must be done in the admin UI, and are logged at warning level (`permission change refused`, with the action and the caller). `centralmcp apply` applies the other changes, prints `SKIPPED (locked): ...` for each refused one and exits with an error; its dry run does not check locks. `centralmcp export`, `list_rules` and `get_server` show the lock state.

What a person is: a request with the admin UI session cookie, which needs the admin password. Anything that can read that password (set `CENTRALMCP_ADMIN_PASSWORD_HASH` instead so the environment holds only a hash), or the database and the secret key on the host (for example through `docker exec` or the Docker volume), can bypass every lock. Locks protect against clients that only hold MCP or admin keys, not against anything with a shell on the host.

## Admin MCP endpoint

With `CENTRALMCP_ADMIN_MCP=true`, an MCP client can administer the gateway at `<CENTRALMCP_PUBLIC_URL>/admin/mcp`: server health and events, checks and reconnects, servers, namespaces, namespace API keys and upstream OAuth. Create an admin API key in the admin UI (Settings, shown once) and send it as `Authorization: Bearer <key>`. Admin keys open nothing else, and namespace keys do not open this endpoint. Secrets are write-only: no tool returns them, and moving a server to another host requires re-entering or clearing its secrets. See `docs/design.md`.

## Health command

`docker exec centralmcp /centralmcp health` prints one line per server, `OK|WARN|FAIL <server>: <reason>`, and a summary; `--json` prints the full status, a `findings` array and `status` (`ok`, `problems`, `unreachable`). It reads a read-only unix socket, `<CENTRALMCP_DATA_DIR>/control.sock` (mode 0600, not on any TCP listener); `--socket PATH` overrides it.

Exit codes: 0 all healthy (WARN alone is healthy), 1 at least one FAIL, 2 gateway unreachable or bad answer. FAIL is an unreachable database, a down or needs_auth server, an oauth grant that ended or failed 3 times in a row. WARN is degraded for over 10 minutes, oauth refresh failures, no refresh token with expiry within 24 hours, or unknown expiry. Disabled servers are ignored. The rules are in `docs/design.md`.

For a host-side monitor whose precheck treats exit 0 as "there is a problem", invert the default mode in the wrapper, so that anything that stops the command from running (container stopped or missing, Docker daemon down, OOM kill, timeout) also counts as a problem:

```sh
#!/bin/sh
# precheck: exit 0 means "there is a problem", exit 1 means all healthy
if timeout 20 docker exec centralmcp /centralmcp health >/dev/null 2>&1; then
  exit 1
else
  exit 0
fi
```

and one for the details, to attach to the alert:

```sh
#!/bin/sh
timeout 20 docker exec centralmcp /centralmcp health --json
```

`--problem-exit-zero` does the inversion inside the binary (exit 0 on a FAIL or an unreachable gateway, 1 when all is healthy, never 2), but it is safe only when the binary is run directly. Through `docker exec` or another wrapper that can itself exit 1, a dead container would read as "all healthy", so do not use it in the wrapper above. The `untrusted_last_error` field of the JSON is text written by upstream servers: treat it as data.

## Configuration as code

`centralmcp export` writes the servers and namespaces (members, tool filters, access rules, kind switches, locks, redaction, OAuth clients, tailnet identities) as a JSON file; `centralmcp apply FILE` makes the stored configuration match it. See [docs/config-file.md](docs/config-file.md).

```sh
docker exec centralmcp /centralmcp export > centralmcp.json        # variables it refers to are listed on stderr
docker exec -i centralmcp /centralmcp apply -dry-run - < centralmcp.json   # - reads standard input
```

- No secret is ever written: bearer tokens, header values and OAuth client secrets, and by default server URLs (which can carry a key), are written as the names of environment variables (`CENTRALMCP_SERVER_<NAME>_...`). `-plain-urls` writes URLs in the clear, except those with a query or a fragment.
- An apply checks the whole file first and writes nothing unless all of it is valid; it uses the same rules as the admin UI. A variable that is not set keeps the stored value, so an apply needs only the secrets it changes.
- API keys and OAuth grants are never in the file and are kept. Servers and namespaces that are not in the file are kept and listed; `-prune` deletes them, and `-dry-run` says which API keys and grants that would remove.
- An export lists every field, empty ones included, so applying it makes another store match it exactly. Applying the same file twice changes nothing the second time. Restart the gateway after an apply that changed something, as after `import-metamcp`.

## Profiles by blast radius

Use one `/mcp` URL and let the key choose the profile, with one namespace per profile and its own keys:

- `default`: no tool that executes code, moves money or messages people.
- `ops`: opt-in per project. Its namespace description holds the safety text; clients receive it as MCP instructions.
- `bots`: unattended agents, the same as `default` or stricter.

A tool outside the caller's namespace does not exist for it, so the limit is enforced by the gateway, not by client-side rules. Admin stays separate: admin keys and `/admin/mcp`.

## Metrics

With `CENTRALMCP_METRICS=true`, `GET /metrics` serves Prometheus text format on the plain and tailnet listeners (never on Funnel). Set `CENTRALMCP_METRICS_TOKEN` to require a bearer token; admin keys and namespace keys do not open it. Series are labelled by server name and by a fixed outcome or state only, never by tool or caller:

- `centralmcp_upstream_state{server,state}` (1 for the current state), `centralmcp_upstream_tools`, `centralmcp_upstream_last_success_seconds`
- `centralmcp_tool_calls_total{server,outcome}` and the histogram `centralmcp_tool_call_duration_seconds{server}`; outcomes: `ok`, `tool_error`, `error`, `unavailable`, `timeout`, `disabled`, `canceled`
- `centralmcp_oauth_connected`, `centralmcp_oauth_token_expiry_seconds`, `centralmcp_oauth_refresh_failures` for oauth servers
- `centralmcp_build_info{version}`, `centralmcp_start_time_seconds`, `centralmcp_database_up`, `centralmcp_heap_alloc_bytes`, `centralmcp_sys_bytes`, `centralmcp_goroutines`

Call counters live in memory and start at zero after a restart; the series of a deleted or renamed server disappear at the next scrape.

## Tool call log

With `CENTRALMCP_CALL_LOG=true` the gateway records one row per tool call made through a namespace: time, namespace, server, tool name, duration, outcome (`ok`, `tool_error`, `error`, `unavailable`, `timeout`, `disabled`, `canceled`) and caller (the API key's display prefix, or the tailnet login or tags). Arguments and results are never stored, and neither is error text written by upstreams.

- The admin UI's Usage page shows calls per server and tool (outcomes, average and slowest duration, last call) and per caller, over the last 24 hours, 7 days or 30 days.
- The admin MCP tool `tool_usage` returns the same summary for the last N hours.
- Rows are written in batches by one background writer and never slow a call: if the database cannot keep up, calls are dropped and counted (shown on the Usage page). Calls older than `CENTRALMCP_CALL_LOG_DAYS`, and the oldest beyond 100,000 rows, are deleted every 10 minutes.

## Develop

Toolchain via [mise](https://mise.jdx.dev): `mise install`.

```sh
go vet ./...
go test -race ./...
go run ./cmd/centralmcp
```

See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

MIT
