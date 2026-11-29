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

| Variable | Default | Purpose |
| --- | --- | --- |
| `CENTRALMCP_ADDR` | `:8080` | Listen address |
| `CENTRALMCP_DATA_DIR` | `/data` | SQLite database directory |
| `CENTRALMCP_PUBLIC_URL` | `http://localhost:8080` | External base URL; OAuth providers redirect to `<PUBLIC_URL>/oauth/callback` |
| `CENTRALMCP_LAZY_CONNECT` | `false` | `true` opens upstream sessions on first use instead of when a server is added or changed |
| `CENTRALMCP_WEBHOOK_URL` | unset | Optional. Receives a JSON POST when a server has been down for `CENTRALMCP_WEBHOOK_AFTER` and when it recovers. Treated as a secret: never logged or shown |
| `CENTRALMCP_WEBHOOK_AFTER` | `5m` | How long a server must stay down before the webhook is called |
| `CENTRALMCP_OAUTH_CIMD` | `false` | Use a client ID metadata document with providers that support it. Needs an https public URL and `<PUBLIC_URL>/oauth/client-metadata.json` reachable by the provider |
| `CENTRALMCP_ADMIN_MCP` | `false` | `true` turns on the admin MCP endpoint at `/admin/mcp`, for MCP clients that manage the gateway. It needs an admin API key created in the admin UI under Settings. Off: the path answers 404 |
| `CENTRALMCP_TS_ENABLE` | `false` | `true` starts a built-in Tailscale node (tsnet) next to the plain listener. See "Tailscale" below |
| `CENTRALMCP_TS_HOSTNAME` | `centralmcp` | Name of the node on the tailnet |
| `CENTRALMCP_TS_AUTHKEY` | unset | Auth key that registers the node on first start. Optional once `<DATA_DIR>/tsnet` holds the node state. Treated as a secret: never logged or shown |
| `CENTRALMCP_TS_FUNNEL` | `false` | `true` exposes only `/oauth/callback` and `/oauth/client-metadata.json` to the internet through Tailscale Funnel. Needs `CENTRALMCP_TS_ENABLE=true` |
| `CENTRALMCP_SECRET_KEY` | required | 32 random bytes, base64. Encrypts stored secrets |
| `CENTRALMCP_ADMIN_PASSWORD` | required | Admin UI password |

## Use

1. Open `http://<host>:8080/admin/` and sign in with the admin password.
2. Add your remote MCP servers, choosing an auth mode for each.
3. Create a namespace, tick the servers it should expose, and create an API key (shown once).
4. Point an MCP client at `<CENTRALMCP_PUBLIC_URL>/mcp` with the header `Authorization: Bearer <key>`. The key selects the namespace, so every client uses the same URL. Tools appear as `<server>__<tool>`. `<CENTRALMCP_PUBLIC_URL>/n/<slug>/mcp` works as an alias; it also requires a key of that namespace.
5. Optional: tick "Lazy tools" on a namespace to expose only `search_tools` and `call_tool` instead of every tool. A model finds a tool with `search_tools` (by name, description or server name) and runs it with `call_tool`.

## Admin MCP endpoint

With `CENTRALMCP_ADMIN_MCP=true`, an MCP client can administer the gateway at `<CENTRALMCP_PUBLIC_URL>/admin/mcp`: server health and events, checks and reconnects, servers, namespaces, namespace API keys and upstream OAuth. Create an admin API key in the admin UI (Settings, shown once) and send it as `Authorization: Bearer <key>`. Admin keys open nothing else, and namespace keys do not open this endpoint. Secrets are write-only: no tool returns them, and moving a server to another host requires re-entering or clearing its secrets. See `docs/design.md`.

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
