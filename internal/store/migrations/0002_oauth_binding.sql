-- OAuth state that must not be stored in clear, and the binding of
-- credentials to the server URL they were issued for.
--
-- resource:          the server URL the tokens were obtained for; tokens are
--                    never sent anywhere else.
-- client_secret_enc: the client secret returned by dynamic client
--                    registration, sealed (client_registration_json keeps the
--                    rest of the registration, without the secret).
-- context_enc:       everything an authorization attempt needs at callback
--                    time (endpoints, client, scopes), sealed. It is copied
--                    into oauth_credentials only when the attempt succeeds,
--                    so an abandoned attempt never changes a working server.

ALTER TABLE oauth_credentials ADD COLUMN resource TEXT NOT NULL DEFAULT '';
ALTER TABLE oauth_credentials ADD COLUMN client_secret_enc BLOB;
ALTER TABLE oauth_pending ADD COLUMN context_enc BLOB;
