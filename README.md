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
| `CENTRALMCP_OAUTH_CIMD` | `false` | Use a client ID metadata document with providers that support it. Needs an https public URL and `<PUBLIC_URL>/oauth/client-metadata.json` reachable by the provider |
| `CENTRALMCP_SECRET_KEY` | required | 32 random bytes, base64. Encrypts stored secrets |
| `CENTRALMCP_ADMIN_PASSWORD` | required | Admin UI password |

## Use

1. Open `http://<host>:8080/admin/` and sign in with the admin password.
2. Add your remote MCP servers, choosing an auth mode for each.
3. Create a namespace, tick the servers it should expose, and create an API key (shown once).
4. Point an MCP client at `<CENTRALMCP_PUBLIC_URL>/n/<slug>/mcp` with the header `Authorization: Bearer <key>`. Tools appear as `<server>__<tool>`.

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
