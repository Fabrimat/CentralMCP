-- Access rules: what a server's callers may not do, beyond its tool filter.
--
-- target:     what the rule blocks. 'tool': tools whose upstream name
--             matches pattern.
-- pattern:    a glob over the target's name (see MatchTool).
-- conditions: '' blocks the whole target. Otherwise a JSON array of
--             {"path", "not_in", "values"} objects over the call's arguments;
--             the call is refused when every condition holds.
-- note:       why the rule exists, shown in the admin UI.
--
-- Ids are never reused, so a rule id in a log or an error names one rule.
-- server_id has no ON DELETE CASCADE: a server's rules are removed
-- explicitly, by the code that deletes it, never as a side effect.

CREATE TABLE access_rules (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    server_id  INTEGER NOT NULL REFERENCES servers (id),
    target     TEXT    NOT NULL,
    pattern    TEXT    NOT NULL,
    conditions TEXT    NOT NULL DEFAULT '',
    note       TEXT    NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL
);

CREATE INDEX access_rules_server_id ON access_rules (server_id);
