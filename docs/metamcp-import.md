# Importing from MetaMCP

`centralmcp import-metamcp` copies servers and namespaces from a MetaMCP
export file. It never connects to MetaMCP: you produce the file, then import
it.

## 1. Export from the MetaMCP database

MetaMCP has no export feature, so the file is built from its Postgres
database. This query selects only the columns the import uses. OAuth tokens
are deliberately left out (only whether a server's OAuth session completed), so the
file still contains bearer tokens and header values: keep it private and
delete it after the import.

```sh
psql "$METAMCP_DATABASE_URL" -At -c "
select json_build_object(
  'mcp_servers', (select coalesce(json_agg(json_build_object(
      'uuid', s.uuid, 'name', s.name, 'type', s.type, 'url', s.url,
      'bearer_token', s.bearer_token, 'headers', s.headers)), '[]') from mcp_servers s),
  'namespaces', (select coalesce(json_agg(json_build_object(
      'uuid', n.uuid, 'name', n.name, 'description', n.description)), '[]') from namespaces n),
  'namespace_server_mappings', (select coalesce(json_agg(json_build_object(
      'namespace_uuid', m.namespace_uuid, 'mcp_server_uuid', m.mcp_server_uuid,
      'status', m.status)), '[]') from namespace_server_mappings m),
  'oauth_sessions', (select coalesce(json_agg(json_build_object(
      'mcp_server_uuid', o.mcp_server_uuid, 'has_tokens', o.tokens is not null)), '[]') from oauth_sessions o)
)" > metamcp-export.json
```

MetaMCP's server list format (`{"mcpServers": {"name": {"type": ..., "url": ...}}}`)
is accepted too; it carries servers only, no namespaces.

A namespace's `description` becomes its description in CentralMCP, which is served
to clients as the MCP instructions. A missing or null description stays empty; one
longer than 4096 characters is cut to that length and the report says so. An export
made with an older version of the query, without the `description` column, still
imports.

## 2. Import

With the same environment as the server (`CENTRALMCP_DATA_DIR`,
`CENTRALMCP_SECRET_KEY`, ...), preview first, then import:

```sh
centralmcp import-metamcp -dry-run metamcp-export.json
centralmcp import-metamcp metamcp-export.json
```

With Docker, using the data volume of the running gateway:

```sh
docker run --rm -v centralmcp-data:/data -v "$PWD/metamcp-export.json:/import.json:ro" \
  -e CENTRALMCP_SECRET_KEY -e CENTRALMCP_ADMIN_PASSWORD \
  ghcr.io/fabrimat/centralmcp:latest import-metamcp /import.json
```

Then restart CentralMCP so it loads the new configuration.

## What is imported

| MetaMCP | CentralMCP |
| --- | --- |
| `SSE` / `STREAMABLE_HTTP` server | server with the same transport |
| `STDIO` server | skipped (not supported) |
| bearer token or headers | auth mode `static` (headers the gateway sets itself, such as `Host`, are dropped; a server with a header the admin would refuse, such as a name with a space or a value with a line break, is skipped and reported) |
| server with a completed OAuth session | auth mode `oauth`, without tokens: press **Connect** in the admin UI |
| server with an unfinished OAuth session only | auth mode `none`, flagged in the report |
| anything else | auth mode `none` |
| namespace | namespace; the slug is the lowercased name with `-` separators |
| `ACTIVE` mapping | namespace member (`INACTIVE` mappings are skipped) |

Names are adjusted where CentralMCP is stricter: `__` (the tool separator)
becomes `_`, and leading or trailing separators are removed. Servers and
namespaces that already exist are kept as they are, so the import can be run
again. API keys are not imported: create them in the admin UI. The report
lists every decision and never prints secret values.
