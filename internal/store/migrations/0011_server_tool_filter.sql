-- Per-server tool filter and result redaction.
--
-- tools_allow:    a JSON array of glob patterns (path.Match) over upstream
--                 tool names; empty means every tool is allowed.
-- tools_deny:     a JSON array of glob patterns, applied after tools_allow.
-- redact_results: 1 replaces the values of sensitive keys (tokens, secrets,
--                 passwords) in tool results with "[redacted]". On for every
--                 server, existing ones included.
-- redact_keys:    a JSON array of extra key names to redact.

ALTER TABLE servers ADD COLUMN tools_allow TEXT NOT NULL DEFAULT '';
ALTER TABLE servers ADD COLUMN tools_deny TEXT NOT NULL DEFAULT '';
ALTER TABLE servers ADD COLUMN redact_results INTEGER NOT NULL DEFAULT 1;
ALTER TABLE servers ADD COLUMN redact_keys TEXT NOT NULL DEFAULT '';
