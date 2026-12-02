-- Tool call log: one row per tool call made through a namespace, written in
-- batches when CENTRALMCP_CALL_LOG=true and pruned by age and row count.
-- Metadata only: never arguments or results.
--
-- at:          start of the call, Unix milliseconds
-- namespace:   the namespace slug at the time of the call
-- server:      the server name at the time of the call (no foreign key, so
--              the history outlives a deleted server)
-- tool:        the upstream tool name as called, cut to 128 characters
-- outcome:     ok, tool_error, error, unavailable, timeout, disabled,
--              canceled
-- key_id:      the namespace API key, NULL for a tailnet identity
-- key_prefix:  the key's display prefix
-- identity:    the tailnet login or tag, '' for a key

CREATE TABLE tool_calls (
    id          INTEGER PRIMARY KEY,
    at          INTEGER NOT NULL,
    namespace   TEXT    NOT NULL,
    server      TEXT    NOT NULL,
    tool        TEXT    NOT NULL,
    duration_ms INTEGER NOT NULL,
    outcome     TEXT    NOT NULL,
    key_id      INTEGER,
    key_prefix  TEXT    NOT NULL DEFAULT '',
    identity    TEXT    NOT NULL DEFAULT ''
);
CREATE INDEX tool_calls_at ON tool_calls (at);
