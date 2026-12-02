-- Per-server OAuth options.
--
-- oauth_redirect_uri:     a loopback redirect URI for providers that only
--                         accept those; empty means the gateway's public
--                         /oauth/callback. With a loopback URI the admin
--                         pastes the final redirect URL back.
-- oauth_authorize_params: extra authorization request parameters, a JSON
--                         object of strings (for example {"prompt":"consent"}).

ALTER TABLE servers ADD COLUMN oauth_redirect_uri TEXT NOT NULL DEFAULT '';
ALTER TABLE servers ADD COLUMN oauth_authorize_params TEXT NOT NULL DEFAULT '';
