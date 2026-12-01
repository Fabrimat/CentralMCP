-- Health of a server's OAuth tokens, shown in the admin UI and admin MCP.
-- No secrets: only counters, times and sanitized provider error codes.
--
-- last_refresh_at:      when a refresh last succeeded or failed (Unix seconds).
-- last_refresh_result:  "ok", or the redacted, truncated error of the last
--                       failed refresh.
-- last_error_code:      machine readable code of the last failure
--                       (invalid_grant, http_401, detail:<code>, ...), empty
--                       after a success.
-- consecutive_failures: failures of the same kind in a row; reset by any
--                       success and by a new connection.
-- no_refresh_token:     the code exchange returned no refresh token.
-- granted_scope:        the scope string the provider returned.
-- last_expires_in:      expires_in (seconds) of the last token response, 0
--                       when the provider gave none.

ALTER TABLE oauth_credentials ADD COLUMN last_refresh_at INTEGER;
ALTER TABLE oauth_credentials ADD COLUMN last_refresh_result TEXT NOT NULL DEFAULT '';
ALTER TABLE oauth_credentials ADD COLUMN last_error_code TEXT NOT NULL DEFAULT '';
ALTER TABLE oauth_credentials ADD COLUMN consecutive_failures INTEGER NOT NULL DEFAULT 0;
ALTER TABLE oauth_credentials ADD COLUMN no_refresh_token INTEGER NOT NULL DEFAULT 0;
ALTER TABLE oauth_credentials ADD COLUMN granted_scope TEXT NOT NULL DEFAULT '';
ALTER TABLE oauth_credentials ADD COLUMN last_expires_in INTEGER NOT NULL DEFAULT 0;
