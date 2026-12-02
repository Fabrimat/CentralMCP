-- Locks on permission rules.
--
-- access_rules.locked: 1 means the rule can be unlocked, and so changed or
--                      removed, only by a person signed in to the admin UI.
-- servers.kind_locked: the same for the server's kind switch (block_kind and
--                      kind_except).
-- settings:            gateway-wide switches set in the admin UI. The key
--                      'permissions_human_only' = '1' makes every permission
--                      change human-only.

ALTER TABLE access_rules ADD COLUMN locked INTEGER NOT NULL DEFAULT 0 CHECK (locked IN (0, 1));
ALTER TABLE servers ADD COLUMN kind_locked INTEGER NOT NULL DEFAULT 0 CHECK (kind_locked IN (0, 1));

CREATE TABLE settings (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
