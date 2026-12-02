-- Last-known-good tool lists.
--
-- server_catalogs: the tool list a server last offered, with the URL it was
--                  read from. A catalog is only used while the server still
--                  has that URL.
-- namespaces.keep_unavailable_tools: keep listing the tools of unavailable
--                  servers from their last-known-good list (default on).

CREATE TABLE server_catalogs (
    server_id  INTEGER PRIMARY KEY REFERENCES servers(id) ON DELETE CASCADE,
    url        TEXT    NOT NULL,
    tools_json TEXT    NOT NULL,
    updated_at INTEGER NOT NULL
);

ALTER TABLE namespaces ADD COLUMN keep_unavailable_tools INTEGER NOT NULL DEFAULT 1
    CHECK (keep_unavailable_tools IN (0, 1));
