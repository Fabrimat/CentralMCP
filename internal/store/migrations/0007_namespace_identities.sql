-- namespace_identities: tailnet identities that may use a namespace without
-- an API key, on the tailnet listener only. identity is a Tailscale login
-- name (user@example.com) or a tag (tag:example), stored in lower case.

CREATE TABLE namespace_identities (
    namespace_id INTEGER NOT NULL REFERENCES namespaces(id) ON DELETE CASCADE,
    identity     TEXT    NOT NULL,
    PRIMARY KEY (namespace_id, identity)
);

CREATE INDEX namespace_identities_identity ON namespace_identities(identity);
