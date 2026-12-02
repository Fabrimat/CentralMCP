# Configuration file

`centralmcp export` writes the configuration as JSON and `centralmcp apply FILE` applies it (`-` reads standard input). Both use the server's environment (`CENTRALMCP_DATA_DIR`, `CENTRALMCP_SECRET_KEY`); run them in the container or with the same data volume. Restart the gateway after an apply that changed something. `export` and `apply -dry-run` change no configuration and refuse a data dir without a database, so a wrong `CENTRALMCP_DATA_DIR` is an error, not an empty file. (Opening the database still applies pending schema migrations, as the gateway does at start.)

## Format

```json
{
  "version": 1,
  "servers": [
    {
      "name": "github",
      "url_env": "CENTRALMCP_SERVER_GITHUB_URL",
      "url_origin": "https://api.example.com",
      "transport": "streamable_http",
      "auth": "static",
      "enabled": true,
      "tool_timeout": 30,
      "bearer_env": "CENTRALMCP_SERVER_GITHUB_BEARER",
      "headers_env": { "X-Org": "CENTRALMCP_SERVER_GITHUB_HEADER_X_ORG" },
      "tools_deny": ["delete_*"],
      "redact_results": true,
      "redact_keys": ["feed_url"]
    },
    {
      "name": "calendar",
      "url": "https://calendar.example.com/mcp",
      "transport": "sse",
      "auth": "oauth",
      "oauth": {
        "client_id": "my-client",
        "client_secret_env": "CENTRALMCP_SERVER_CALENDAR_CLIENT_SECRET",
        "scopes": "read offline_access",
        "authorize_params": { "prompt": "consent" }
      }
    }
  ],
  "namespaces": [
    {
      "slug": "dev",
      "name": "Development",
      "description": "Tools for coding sessions.",
      "lazy_tools": false,
      "keep_unavailable_tools": true,
      "servers": ["github", "calendar"],
      "tailnet_identities": ["tag:ci"]
    }
  ]
}
```

- Unknown fields, another `version` and trailing data are refused.
- A server is matched by `name`, a namespace by `slug`. Renaming is not supported: a new name is a new object.
- Absent fields keep what is stored (for a new server: streamable HTTP, auth `none`, enabled, redaction on; for a new namespace: keep unavailable tools on). A list or map that is present replaces the stored one; an empty one (`[]`, `{}`) clears it.
- An export writes every field, with `[]`, `{}` or `""` where there is nothing, so applying it onto another store removes members, identities, filters and secrets that the exported store does not have.
- `url` gives the URL in the clear, `url_env` the variable that holds it (not both). `url_origin` is optional; when set, the URL must have that scheme and host, which catches a variable that points at the wrong server.
- `bearer_env`, `headers_env` and `oauth.client_secret_env` name the variables of the secrets; `""` removes the secret. A variable that is not set keeps the stored value; for a new server, or a secret that is not stored yet, it is an error.

## Rules of an apply

- The whole file is checked before anything is written: variables resolved, every server merged and validated with the same code as the admin UI and the admin MCP (header names, reserved headers, authorize parameters, tool patterns, the rule that moving a server to another host needs its secrets again), namespaces validated, members and identities checked. Any error stops the apply with every problem listed and nothing written. Error messages name variables and fields, never values.
- A server that moves to another host (its URL changes scheme or host) must get its secrets again: an unset variable is then an error, never the stored value, so stored secrets are not sent to the new host. This is the admin's rule too.
- OAuth grants are dropped only where the admin would drop them: when a server's URL, client ID, client secret or auth mode changes.
- API keys are never in the file and never changed.
- Servers and namespaces that are not in the file are kept and listed. `-prune` deletes them; the plan (also with `-dry-run`) says how many API keys each namespace has and which servers have an OAuth grant.
- The plan names what changes field by field (`update server gh: enabled, tools_deny`), never with values.

## Export

- Servers are sorted by name and namespaces by slug, so exports diff well.
- Variables are named `CENTRALMCP_SERVER_<NAME>_URL`, `..._BEARER`, `..._HEADER_<HEADER>` and `..._CLIENT_SECRET`, with every character that is not a letter or digit as `_` and a numeric suffix on a clash. They are listed on standard error with what each must hold.
- `-plain-urls` writes URLs in the clear, except a URL with a query or a fragment, which stays a reference.
- `-o FILE` writes the file with mode 0600.
