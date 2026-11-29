-- Keys for the admin MCP endpoint. Separate from api_keys: a namespace key
-- never opens the admin endpoint and an admin key never opens a namespace.
-- Like api_keys, only the SHA-256 hash and a display prefix are stored.

CREATE TABLE admin_api_keys (
    id           INTEGER PRIMARY KEY,
    name         TEXT    NOT NULL,
    prefix       TEXT    NOT NULL,
    hash         BLOB    NOT NULL UNIQUE,
    created_at   INTEGER NOT NULL,
    last_used_at INTEGER
);
