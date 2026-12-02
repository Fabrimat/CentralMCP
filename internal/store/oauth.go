package store

import (
	"context"
	"database/sql"
	"time"
)

// OAuthCredentials are the tokens and client of an oauth server. Secret
// fields hold plaintext; they are sealed when written and opened when read.
type OAuthCredentials struct {
	ServerID     int64
	AccessToken  string
	RefreshToken string
	TokenType    string
	// ExpiresAt is zero when the provider gave no expiry.
	ExpiresAt time.Time
	// ClientRegistrationJSON describes the OAuth client (id, auth method,
	// redirect URI), without its secret.
	ClientRegistrationJSON string
	// ClientSecret is the secret of a dynamically registered client.
	ClientSecret string
	// DiscoveryJSON holds the authorization server endpoints.
	DiscoveryJSON string
	// Resource is the server URL the tokens were issued for.
	Resource  string
	UpdatedAt time.Time
	// Status is the health of the tokens; see OAuthStatus.
	Status OAuthStatus
}

// OAuthStatus is what is known about the tokens' health. It holds no
// secret. A new connection starts with the zero value (plus what the code
// exchange told).
type OAuthStatus struct {
	// LastRefreshAt is when a refresh last succeeded or failed.
	LastRefreshAt time.Time
	// LastRefreshResult is "ok" or the redacted, truncated error of the
	// last failed refresh.
	LastRefreshResult string
	// LastErrorCode is the code of the last failure, empty after a success.
	LastErrorCode string
	// ConsecutiveFailures counts failures of the same kind in a row.
	ConsecutiveFailures int
	// NoRefreshToken: the code exchange returned no refresh token.
	NoRefreshToken bool
	// GrantedScope is the scope string the provider returned.
	GrantedScope string
	// LastExpiresIn is expires_in of the last token response, 0 if none.
	LastExpiresIn int64
}

// UpdateOAuthStatus replaces the status of existing credentials. It is a
// plain update: it returns ErrNotFound when the credentials were deleted
// meanwhile, so a late write cannot bring a row back.
func (s *Store) UpdateOAuthStatus(ctx context.Context, serverID int64, st OAuthStatus) error {
	return affected(s.db.ExecContext(ctx, `UPDATE oauth_credentials SET
		last_refresh_at = ?, last_refresh_result = ?, last_error_code = ?, consecutive_failures = ?,
		no_refresh_token = ?, granted_scope = ?, last_expires_in = ?
		WHERE server_id = ?`,
		unixOrNull(st.LastRefreshAt), st.LastRefreshResult, st.LastErrorCode, st.ConsecutiveFailures,
		boolInt(st.NoRefreshToken), st.GrantedScope, st.LastExpiresIn, serverID))
}

// PutOAuthCredentials stores the credentials of a server, replacing any.
func (s *Store) PutOAuthCredentials(ctx context.Context, c *OAuthCredentials) error {
	access, err := s.sealString(c.AccessToken)
	if err != nil {
		return err
	}
	refresh, err := s.sealString(c.RefreshToken)
	if err != nil {
		return err
	}
	secret, err := s.sealString(c.ClientSecret)
	if err != nil {
		return err
	}
	ts := now()
	_, err = s.db.ExecContext(ctx, `INSERT INTO oauth_credentials
		(server_id, access_token_enc, refresh_token_enc, token_type, expires_at,
		 client_registration_json, client_secret_enc, discovery_json, resource, updated_at,
		 last_refresh_at, last_refresh_result, last_error_code, consecutive_failures,
		 no_refresh_token, granted_scope, last_expires_in)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (server_id) DO UPDATE SET
		 access_token_enc = excluded.access_token_enc, refresh_token_enc = excluded.refresh_token_enc,
		 token_type = excluded.token_type, expires_at = excluded.expires_at,
		 client_registration_json = excluded.client_registration_json,
		 client_secret_enc = excluded.client_secret_enc, discovery_json = excluded.discovery_json,
		 resource = excluded.resource, updated_at = excluded.updated_at,
		 last_refresh_at = excluded.last_refresh_at, last_refresh_result = excluded.last_refresh_result,
		 last_error_code = excluded.last_error_code, consecutive_failures = excluded.consecutive_failures,
		 no_refresh_token = excluded.no_refresh_token, granted_scope = excluded.granted_scope,
		 last_expires_in = excluded.last_expires_in`,
		c.ServerID, access, refresh, c.TokenType, unixOrNull(c.ExpiresAt),
		c.ClientRegistrationJSON, secret, c.DiscoveryJSON, c.Resource, ts,
		unixOrNull(c.Status.LastRefreshAt), c.Status.LastRefreshResult, c.Status.LastErrorCode,
		c.Status.ConsecutiveFailures, boolInt(c.Status.NoRefreshToken), c.Status.GrantedScope, c.Status.LastExpiresIn)
	if err != nil {
		return mapErr(err)
	}
	c.UpdatedAt = fromUnix(ts)
	return nil
}

// UpdateOAuthTokens replaces the tokens of existing credentials, after a
// refresh. It returns ErrNotFound when the credentials were deleted
// meanwhile, so a late refresh cannot bring them back.
func (s *Store) UpdateOAuthTokens(ctx context.Context, serverID int64, accessToken, refreshToken, tokenType string, expiresAt time.Time) error {
	access, err := s.sealString(accessToken)
	if err != nil {
		return err
	}
	refresh, err := s.sealString(refreshToken)
	if err != nil {
		return err
	}
	return affected(s.db.ExecContext(ctx, `UPDATE oauth_credentials SET
		access_token_enc = ?, refresh_token_enc = ?, token_type = ?, expires_at = ?, updated_at = ?
		WHERE server_id = ?`, access, refresh, tokenType, unixOrNull(expiresAt), now(), serverID))
}

// GetOAuthCredentials returns the credentials of a server.
func (s *Store) GetOAuthCredentials(ctx context.Context, serverID int64) (*OAuthCredentials, error) {
	var (
		c                       OAuthCredentials
		access, refresh, secret []byte
		expires                 sql.NullInt64
		reg, disc               sql.NullString
		updated                 int64
		lastRefresh             sql.NullInt64
		noRefresh               int
	)
	err := s.db.QueryRowContext(ctx, `SELECT server_id, access_token_enc, refresh_token_enc, token_type,
		expires_at, client_registration_json, client_secret_enc, discovery_json, resource, updated_at,
		last_refresh_at, last_refresh_result, last_error_code, consecutive_failures,
		no_refresh_token, granted_scope, last_expires_in
		FROM oauth_credentials WHERE server_id = ?`, serverID).Scan(&c.ServerID, &access, &refresh,
		&c.TokenType, &expires, &reg, &secret, &disc, &c.Resource, &updated,
		&lastRefresh, &c.Status.LastRefreshResult, &c.Status.LastErrorCode, &c.Status.ConsecutiveFailures,
		&noRefresh, &c.Status.GrantedScope, &c.Status.LastExpiresIn)
	if err != nil {
		return nil, mapErr(err)
	}
	if c.AccessToken, err = s.openString(access); err != nil {
		return nil, err
	}
	if c.RefreshToken, err = s.openString(refresh); err != nil {
		return nil, err
	}
	if c.ClientSecret, err = s.openString(secret); err != nil {
		return nil, err
	}
	if expires.Valid {
		c.ExpiresAt = fromUnix(expires.Int64)
	}
	if lastRefresh.Valid {
		c.Status.LastRefreshAt = fromUnix(lastRefresh.Int64)
	}
	c.Status.NoRefreshToken = noRefresh != 0
	c.ClientRegistrationJSON, c.DiscoveryJSON = reg.String, disc.String
	c.UpdatedAt = fromUnix(updated)
	return &c, nil
}

// DeleteOAuthState removes a server's credentials and its pending
// authorization attempts, in one transaction.
func (s *Store) DeleteOAuthState(ctx context.Context, serverID int64) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, "DELETE FROM oauth_credentials WHERE server_id = ?", serverID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM oauth_pending WHERE server_id = ?", serverID); err != nil {
		return err
	}
	return tx.Commit()
}

// OAuthPending is an authorization attempt waiting for its callback.
type OAuthPending struct {
	State    string
	ServerID int64
	// CodeVerifier is the PKCE verifier.
	CodeVerifier string
	// Context is what the callback needs (endpoints, client, scopes).
	Context   []byte
	CreatedAt time.Time
}

// CreateOAuthPending records an attempt. Verifier and context are sealed.
func (s *Store) CreateOAuthPending(ctx context.Context, p *OAuthPending) error {
	verifier, err := s.box.Seal([]byte(p.CodeVerifier))
	if err != nil {
		return err
	}
	sealedCtx, err := s.box.Seal(p.Context)
	if err != nil {
		return err
	}
	ts := now()
	_, err = s.db.ExecContext(ctx, `INSERT INTO oauth_pending (state, server_id, code_verifier_enc, context_enc, created_at)
		VALUES (?, ?, ?, ?, ?)`, p.State, p.ServerID, verifier, sealedCtx, ts)
	if err != nil {
		return mapErr(err)
	}
	p.CreatedAt = fromUnix(ts)
	return nil
}

// GetOAuthPending returns the attempt with the given state without using it
// up. Attempts older than maxAge are treated as missing.
func (s *Store) GetOAuthPending(ctx context.Context, state string, maxAge time.Duration) (*OAuthPending, error) {
	var (
		p                 OAuthPending
		verifier, sealCtx []byte
		created           int64
	)
	err := s.db.QueryRowContext(ctx, `SELECT state, server_id, code_verifier_enc, context_enc, created_at
		FROM oauth_pending WHERE state = ? AND created_at >= ?`, state, time.Now().Add(-maxAge).Unix()).
		Scan(&p.State, &p.ServerID, &verifier, &sealCtx, &created)
	if err != nil {
		return nil, mapErr(err)
	}
	v, err := s.box.Open(verifier)
	if err != nil {
		return nil, err
	}
	p.CodeVerifier = string(v)
	if sealCtx != nil {
		if p.Context, err = s.box.Open(sealCtx); err != nil {
			return nil, err
		}
	}
	p.CreatedAt = fromUnix(created)
	return &p, nil
}

// TakeOAuthPending removes and returns the attempt with the given state,
// so a state can be used once. Attempts older than maxAge are treated as
// missing; every expired attempt is purged on the way.
func (s *Store) TakeOAuthPending(ctx context.Context, state string, maxAge time.Duration) (*OAuthPending, error) {
	cutoff := time.Now().Add(-maxAge).Unix()
	if _, err := s.db.ExecContext(ctx, "DELETE FROM oauth_pending WHERE created_at < ?", cutoff); err != nil {
		return nil, err
	}
	var (
		p                 OAuthPending
		verifier, sealCtx []byte
		created           int64
	)
	err := s.db.QueryRowContext(ctx, `DELETE FROM oauth_pending WHERE state = ?
		RETURNING state, server_id, code_verifier_enc, context_enc, created_at`, state).
		Scan(&p.State, &p.ServerID, &verifier, &sealCtx, &created)
	if err != nil {
		return nil, mapErr(err)
	}
	v, err := s.box.Open(verifier)
	if err != nil {
		return nil, err
	}
	p.CodeVerifier = string(v)
	if sealCtx != nil {
		if p.Context, err = s.box.Open(sealCtx); err != nil {
			return nil, err
		}
	}
	p.CreatedAt = fromUnix(created)
	return &p, nil
}

func unixOrNull(t time.Time) any {
	if t.IsZero() {
		return nil
	}
	return t.Unix()
}
