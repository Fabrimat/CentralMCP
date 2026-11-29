-- Initial schema, see the "Data model" section of docs/design.md.
-- Timestamps are Unix seconds. Columns ending in _enc hold values sealed by
-- internal/secrets (nonce || ciphertext || tag); NULL means "not set".

CREATE TABLE servers (
    id                      INTEGER PRIMARY KEY,
    name                    TEXT    NOT NULL UNIQUE,
    url                     TEXT    NOT NULL,
    transport               TEXT    NOT NULL CHECK (transport IN ('streamable_http', 'sse')),
    auth_mode               TEXT    NOT NULL CHECK (auth_mode IN ('none', 'static', 'oauth')),
    static_bearer_enc       BLOB,
    static_headers_enc      BLOB,
    oauth_client_id         TEXT    NOT NULL DEFAULT '',
    oauth_client_secret_enc BLOB,
    oauth_scopes            TEXT    NOT NULL DEFAULT '',
    enabled                 INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
    created_at              INTEGER NOT NULL,
    updated_at              INTEGER NOT NULL
);

CREATE TABLE oauth_credentials (
    server_id                INTEGER PRIMARY KEY REFERENCES servers (id) ON DELETE CASCADE,
    access_token_enc         BLOB,
    refresh_token_enc        BLOB,
    token_type               TEXT    NOT NULL DEFAULT '',
    expires_at               INTEGER,
    client_registration_json TEXT,
    discovery_json           TEXT,
    updated_at               INTEGER NOT NULL
);

-- Short-lived: one row per OAuth authorization attempt in flight.
CREATE TABLE oauth_pending (
    state             TEXT    PRIMARY KEY,
    server_id         INTEGER NOT NULL REFERENCES servers (id) ON DELETE CASCADE,
    code_verifier_enc BLOB    NOT NULL,
    created_at        INTEGER NOT NULL
);

CREATE INDEX oauth_pending_server_id ON oauth_pending (server_id);

CREATE TABLE namespaces (
    id   INTEGER PRIMARY KEY,
    slug TEXT    NOT NULL UNIQUE,
    name TEXT    NOT NULL
);

CREATE TABLE namespace_servers (
    namespace_id INTEGER NOT NULL REFERENCES namespaces (id) ON DELETE CASCADE,
    server_id    INTEGER NOT NULL REFERENCES servers (id) ON DELETE CASCADE,
    PRIMARY KEY (namespace_id, server_id)
);

CREATE INDEX namespace_servers_server_id ON namespace_servers (server_id);

CREATE TABLE api_keys (
    id           INTEGER PRIMARY KEY,
    namespace_id INTEGER NOT NULL REFERENCES namespaces (id) ON DELETE CASCADE,
    name         TEXT    NOT NULL,
    prefix       TEXT    NOT NULL,
    hash         BLOB    NOT NULL UNIQUE,
    created_at   INTEGER NOT NULL,
    last_used_at INTEGER
);

CREATE INDEX api_keys_namespace_id ON api_keys (namespace_id);
