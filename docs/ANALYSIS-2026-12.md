# Code analysis, December 2026

Scope: the whole repository at the tip of the open stack (`feat/tool-filter`,
PR #14, on top of M1 to M13). Every non-test Go file was read; tests were
read for coverage of the critical paths. `gofmt`, `go vet` and
`go test -race ./...` are clean on that tip.

## Summary

The codebase is in good shape for its size (about 26k lines of Go, tests
included). Secrets are sealed at rest and write-only in every interface,
session cookies are signed with expiry and revocation, CSRF covers every
non-GET admin route, the CSP allows no inline code, OAuth state is single
use, and the SDK already enforces PKCE metadata, issuer and resource
equality and body limits on discovery. No high-severity issue was found.

The findings that matter most are in three areas:

1. **Outbound OAuth requests** follow redirects with their POST body, which
   can carry a refresh token and a client secret to another host.
2. **Upstream session lifecycle**: a server that drops its session right
   after connecting is reconnected about once a second forever, and a
   transient error on a list refresh wipes that server's prompts or
   resources.
3. **Inbound limits**: the admin routes have no body size limit, and the
   plain and tailnet listeners never close idle keep-alive connections.

Coverage by package (`go test -cover` on `feat/tool-filter`): httpserver
98%, config 97%, gateway 91%, notify 91%, metamcp 90%, status 88%,
secrets 87%, adminmcp 86%, oauth 86%, store 85%, admin 80%, upstream 77%,
control 54%, cmd/centralmcp 42%, tailnet 33%.

## Findings, ranked by impact

Severity: **M** medium, **L** low. "Unverified" means the scenario was
traced on paper but not reproduced.

| # | Sev | Area | Finding | Proposal |
| --- | --- | --- | --- | --- |
| 1 | M | oauth | `guardedClient` follows up to 3 redirects for every method. On a 307/308 Go replays the POST body, so a token endpoint (or DCR endpoint) that redirects to another host receives the refresh token and, with `client_secret_post`, the client secret. Only `Authorization` and cookies are stripped. | P1 |
| 2 | M | upstream | `run()` resets `failures` to 0 after every successful connect and sleeps `backoff(1)` (about 1 s) after the session ends. An upstream that accepts `initialize` and `tools/list` and then drops the session (idle kill, proxy reset) is reconnected about once a second forever. Each cycle sends list-changed to every client, adds events to the 256-entry ring and churns the outage watcher. | P2 |
| 3 | M | upstream | During the periodic refresh, a non-transport error on `prompts/list`, `resources/list` or `resources/templates/list` (rate limit, internal error) sets that section to nil. The prompts or resources vanish from every namespace until the next refresh and clients get two list-changed notifications. Tool refresh already keeps the previous list in the same case. | P3 |
| 4 | M | admin, http | No `http.MaxBytesReader` on admin forms: Go's defaults allow 10 MB for urlencoded bodies, and `/admin/login` is reachable without a session. The plain and tailnet servers set only `ReadHeaderTimeout`, so idle keep-alive connections are never closed. (A read or write timeout would break event streams, an idle timeout does not.) | P4 |
| 5 | M | ci, release | `ci.yml` has no `permissions:` block (the token gets the repository default), no `govulncheck`, and the arm64 image is first built on a release tag. `release.yml` tags every `v*` tag as `latest`, so a `v1.2.0-rc1` moves `:latest` to a release candidate. | P5, P6 |
| 6 | M | metamcp import | Imported static headers are not validated (names with spaces, values with control characters, reserved names). The server is stored and every connect then fails. The validation lives only in `internal/control`, and the reserved-header list is duplicated in the importer. | P7 |
| 7 | L | adminmcp | `scrub` (which removes the server's own stored secret values) is applied to `check_server` and `test_tool` output but not to `last_error`, OAuth refresh text and event messages in `list_servers`, `get_server` and `recent_events`. An upstream that echoes its credentials in an error message would hand them to the admin MCP client. | P8 |
| 8 | L | cmd | On SIGTERM, if a connection is still open after the 10 s shutdown window, `run()` returns `context.DeadlineExceeded` and the process exits 1, so a normal stop is reported as a crash. | P9 |
| 9 | L | upstream | `Pool.Restart` reads `fresh.state` after releasing the pool lock, while another goroutine can already have started the fresh supervisor. | P10 |
| 10 | L | config | `CENTRALMCP_OAUTH_CIMD=true` with an `http` public URL is silently ignored. A query or fragment in `CENTRALMCP_PUBLIC_URL` is kept and produces a broken redirect URI (`https://x/?a=b/oauth/callback`). A trailing newline in `CENTRALMCP_SECRET_KEY` (common with secret files) gives "must be 32 bytes". | P11 |
| 11 | L | memory | Each tool list is held several times as full JSON: `catalogs.written` keeps `url + entire tools JSON` per server, and each namespace keeps a full marshalled copy of every tool as its fingerprint. With a few hundred large schemas this is several MB of the 50 MB budget. `reconcile` also re-marshals every tool on every list call. | P12 |
| 12 | L | gateway | Exposed names (`<server>__<tool>`) are not length-checked. Server names go up to 64 characters and tool names are uncapped; several clients and model APIs reject tool names over 64 characters, which can fail the whole `tools/list`. | needs decision |
| 13 | L | oauth | The refresh request sends the requested scopes (including the added `offline_access`), not the granted ones. A provider that rejects that answers `invalid_scope`, which is classified as transient and retried forever. Unverified; some providers require `scope` on refresh, so the fix needs a decision. | needs decision |
| 14 | L | oauth | The SSRF guard refuses private and CGNAT (Tailscale) addresses with no override, so a self-hosted authorization server on a LAN or tailnet cannot be used. Loopback is allowed. | needs decision |
| 15 | L | admin | The login throttle keys on `RemoteAddr`. Behind a reverse proxy every visitor shares one bucket, so a stranger sending bad passwords locks the admin out for as long as they keep going. | needs decision |
| 16 | L | notify | If the pool's event channel is full and the recovery event is dropped, the watcher keeps the outage as sent and also suppresses the next outage's message. Unverified. | later |
| 17 | L | oauth | Without the keep-alive, a transient refresh failure is retried by every subsequent tool call (serialised, up to 10 s each), with no backoff. | later |
| 18 | L | store | `UpdateOAuthTokens` updates by `server_id` only; a refresh that finishes after a reconnect could overwrite the new tokens. The manager's per-server lock appears to serialise both paths. Unverified. | later |
| 19 | L | oauth | Expired `oauth_pending` rows are purged only inside the callback, which therefore writes to SQLite on every request, including invalid ones on the Funnel listener. | later |
| 20 | L | import | `import-metamcp -dry-run` opens (and creates and migrates) the database, and `config.Load` requires settings the import never uses. | later |
| 21 | L | secrets | Sealed values have no associated data, so a ciphertext can be moved between columns or rows by someone with write access to the database. Needs a format version and a migration. | needs decision |
| 22 | L | docs | `docs/plan.md` still marks M1 to M6 "in review"; the README's FAIL list omits "database not reachable". | P13 |
| 23 | M | upstream (#14) | The result redaction of #14 runs only in `Pool.CallToolProgress`. `resources/read` and `prompts/get` are passed through unredacted, so a server that exposes the same data as a resource (an account resource with tokens) bypasses it. The tool filter and redaction are otherwise enforced on every call path (namespace calls, lazy `call_tool`, admin MCP `test_tool`), since all go through the pool. | P14 |
| 24 | L | upstream (#14) | `resultRedactor.value` returns a value unredacted when it cannot be marshalled (the `default` case), which fails open, unlike the panic guard next to it. | P14 |
| 25 | L | upstream (#14) | `normalizeKey` builds a `strings.Replacer` on every call, i.e. for every key of every result. | P14 |

Checked and found sound: migrations (one transaction each, unknown versions
refused, immediate transaction lock), cascades, nullable handling, UTC time
handling, the `<server>__<tool>` split (server names cannot contain `__`),
credentials not sent to other origins, bounded event ring, webhook queue and
dirty channel, inbound MCP request bodies (capped by the SDK), constant-time
key comparisons, the secrets-on-host-change guard.

### Test gaps

- `cmd/centralmcp`: `run()` and the shutdown path have no test.
- `internal/tailnet`: everything that needs a live node (`Up`, `Listen`,
  `ListenFunnel`, the HTTPS fallback).
- `internal/upstream`: the 401, forced refresh, park sequence in `run()`; a
  session that dies right after connect; a transient list error.
- `internal/oauth`: `guardedClient` itself (private ranges, CGNAT,
  redirects) is not tested; tests inject their own clients.
- `internal/admin`: session expiry and tampered cookies with the injectable
  clock; throttle window rollover.

## Proposals

Fixes and additions, in the order they are worth doing. Effort: S under a
day, M a few days.

| # | Proposal | Value | Effort | Risk |
| --- | --- | --- | --- | --- |
| P1 | Refuse redirects on non-GET OAuth requests (token, refresh, DCR); keep them for discovery GETs. Test `guardedClient` itself. | Closes the only path that sends a refresh token or client secret to another host. | S | Low: token endpoints do not redirect POSTs in practice. |
| P2 | Count a session that lived less than a minimum uptime (30 s) as a failure, so the normal backoff applies. | Stops reconnect storms and the list-changed spam they cause. | S | Low. |
| P3 | On a non-transport list error during refresh, keep the previous prompts, resources or templates. | Stable catalogs under rate limits. | S | Low. |
| P4 | Body limit on admin and admin MCP requests; `IdleTimeout` on the plain and tailnet servers. | Bounds memory and connections from unauthenticated clients. | S | Low: no form is near the limit. |
| P5 | CI: least-privilege `permissions`, `govulncheck`, and a cross-build of the arm64 binary. | Catches vulnerable dependencies and arm64 breaks before a tag. | S | Low. |
| P6 | Release: tag `latest` only for tags without a pre-release suffix. | `:latest` never points at a release candidate. | S | Low. |
| P7 | Validate imported headers with the same rules as the admin (one shared reserved list); report and skip invalid servers. | No permanently broken servers after an import. | S | Low. |
| P8 | Apply `scrub` to health, OAuth and event text in the admin MCP. | Defence in depth for stored secrets. | S | Low. |
| P9 | A shutdown that hits its deadline closes the remaining connections and exits 0. | Restarts are not reported as crashes. | S | Low. |
| P10 | Read the fresh upstream's state under the lock in `Pool.Restart`. | Removes a data race. | S | Low. |
| P11 | Config: trim the secret key; warn (not refuse, a gateway without OAuth servers works with them) about a public URL with a query, a fragment or user info, and drop the user info; warn when CIMD is on with an http public URL or Tailscale settings are set without Tailscale. | Clear messages for common mistakes; no secret in logs. | S | Low: warnings only, nothing that boots today stops booting. |
| P12 | Keep digests instead of full JSON copies for the catalog writer and the namespace fingerprints. Computing them once per list (CPU) is left for a separate change. | Memory headroom with large catalogs. | S | Low: same comparisons, on digests. |
| P13 | Docs drift: plan status, README FAIL list. | Accurate docs. | S | None. |
| P14 | On top of #14: redact `resources/read` contents (and prompt messages) with the same redactor, fail closed when a value cannot be marshalled, build the key normaliser once. | Redaction that cannot be bypassed through resources. | S | Low; best done by the owner of #14. |

### Pull requests

Each is based on `feat/tool-filter` (#14) and independent of the others,
except #31, which is stacked on #30. They merge together without conflicts.

| Proposal | Pull request |
| --- | --- |
| P1 | #16 |
| P2 | #17 |
| P3 | #18 |
| P4 | #19 |
| P5 | #20 |
| P6 | #21 |
| P7 | #22 |
| P8 | #24 |
| P9 | #23 |
| P10 | #25 |
| P11 | #26 |
| P12 | #29 |
| P13 | #27 |
| P14 | #28 |
| Direction 3: metrics endpoint | #30 |
| Direction 1: tool call log and usage view | #31 (stacked on #30) |
| Direction 2: configuration as code | #32 |

Direction 4 (inbound OAuth for clients) is not started: it is a new
security surface and a stated non-goal of v1.

### New directions

1. **Tool call log and usage view.** A bounded table (for example 10,000
   rows or 30 days) of tool calls: time, namespace, key name, server, tool,
   duration, outcome; never arguments or results. A page and an admin MCP
   tool answer "which tools are used, by which key, how often do they fail
   and how slow are they". Value: high for deciding what each profile needs
   and spotting failing tools before users do. Effort M. Risk: low if
   arguments are never stored; write cost bounded by batching.
2. **Configuration as code.** `centralmcp export` and `centralmcp apply FILE`
   for servers, namespaces and tool filters in a YAML or JSON file, secrets
   given by reference (environment variable names) and never written out.
   Value: reviewable changes, rebuilds from scratch, a diff before applying.
   Effort M. Risk: medium (apply must be idempotent and must not drop OAuth
   grants of unchanged servers).
3. **Metrics endpoint.** OpenMetrics text on the private listeners (not on
   Funnel): per-server state, call counts and latency histograms, refresh
   results, token expiry. Value: plugs into existing monitoring instead of
   the health command alone. Effort S to M. Risk: low; standard library
   only, no new module needed.
4. **Inbound OAuth for clients.** Act as an OAuth authorization server for
   MCP clients that cannot send a static bearer header (some web clients
   only support OAuth connectors), issuing tokens bound to a namespace.
   Value: more clients can use the gateway. Effort M to L. Risk: high: a
   new security surface, and a stated non-goal of v1.

### Needs a decision from the maintainer

- Exposed tool names over 64 characters: truncate with a stable hash suffix,
  skip, or only warn (finding 12).
- Scope on refresh requests: omit, send the granted scope, or keep (finding 13).
- An opt-in to let OAuth reach private and tailnet addresses (finding 14).
- A trusted-proxy setting for the login throttle (finding 15).
- Associated data and a format version for sealed secrets (finding 21).
- Hardening defaults in `compose.example.yml` (loopback port binding,
  read-only root, dropped capabilities), which change how the example runs.
- Inbound OAuth for clients (direction 4).
- Storing tool call arguments or results in the call log (#31 stores metadata only; payloads need redaction, sealing at rest and a size cap).
