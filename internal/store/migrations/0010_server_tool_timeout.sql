-- tool_timeout: seconds a tool call to the server may stay silent before the
-- gateway gives up on it; every progress notification of the call starts the
-- time again. 0 means no timeout.

ALTER TABLE servers ADD COLUMN tool_timeout INTEGER NOT NULL DEFAULT 0;
