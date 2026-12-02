-- oauth_allow_private: 1 lets the OAuth flows of this server (discovery,
-- registration, token and refresh requests) reach private and tailnet
-- (CGNAT) addresses, for a self-hosted authorization server on a LAN or a
-- tailnet. Link-local addresses (cloud metadata) stay refused. Off by
-- default.

ALTER TABLE servers ADD COLUMN oauth_allow_private INTEGER NOT NULL DEFAULT 0 CHECK (oauth_allow_private IN (0, 1));
