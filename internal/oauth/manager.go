// Package oauth connects upstream servers that use OAuth: discovery,
// dynamic client registration or a manual client, the authorization code
// flow with PKCE, the callback, and token refresh.
//
// The SDK's auth.AuthorizationCodeHandler is not used: it runs the whole
// flow inside one call and waits for the code in-process, while here the
// flow spans two HTTP requests (the admin's "Connect" and the provider's
// redirect to /oauth/callback), possibly with a restart in between, so its
// state lives in the database (oauth_pending). Tokens are injected by the
// upstream pool's own round tripper, for both transports, instead of the
// SDK's OAuthHandler (which only the streamable transport supports).
package oauth

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/oauthex"
	"golang.org/x/oauth2"

	"github.com/Fabrimat/CentralMCP/internal/store"
	"github.com/Fabrimat/CentralMCP/internal/upstream"
)

// PendingMaxAge is how long an authorization attempt waits for its callback.
const PendingMaxAge = 10 * time.Minute

// refreshMargin: tokens are refreshed when they expire within this time.
const refreshMargin = time.Minute

var (
	// ErrManualClientRequired: the provider does not support dynamic client
	// registration and the server has no client ID configured.
	ErrManualClientRequired = errors.New("the provider does not support dynamic client registration: enter a client ID (and secret) for this server")
	// ErrNotOAuth: the server's auth mode is not oauth.
	ErrNotOAuth = errors.New("the server does not use OAuth")
	// ErrInvalidState is returned for unknown, expired or replayed callbacks.
	ErrInvalidState = errors.New("this authorization link is invalid or has expired; start again from the admin page")
)

// Store is the part of the store the manager uses.
type Store interface {
	GetServer(ctx context.Context, id int64) (*store.Server, error)
	GetOAuthCredentials(ctx context.Context, serverID int64) (*store.OAuthCredentials, error)
	PutOAuthCredentials(ctx context.Context, c *store.OAuthCredentials) error
	UpdateOAuthTokens(ctx context.Context, serverID int64, access, refresh, tokenType string, expiresAt time.Time) error
	DeleteOAuthState(ctx context.Context, serverID int64) error
	CreateOAuthPending(ctx context.Context, p *store.OAuthPending) error
	TakeOAuthPending(ctx context.Context, state string, maxAge time.Duration) (*store.OAuthPending, error)
}

// Options configures a Manager.
type Options struct {
	// RedirectURI is <public URL>/oauth/callback.
	RedirectURI string
	// HTTPClient is used for discovery, registration and token requests.
	// Defaults to a client with a 15s timeout.
	HTTPClient *http.Client
	Logger     *slog.Logger
	Version    string
}

// Manager runs OAuth flows and supplies tokens to the upstream pool. It is
// safe for concurrent use.
type Manager struct {
	store    Store
	redirect string
	http     *http.Client
	log      *slog.Logger
	version  string

	onChange func(serverID int64) // restarts the server's session

	mu     sync.Mutex
	locks  map[int64]*sync.Mutex
	cached map[int64]*session // guarded by the server's lock
	hasCr  map[int64]string   // server -> resource with credentials, guarded by mu
}

// session is the in-memory copy of a server's credentials.
type session struct {
	creds *store.OAuthCredentials
	cfg   *oauth2.Config
	ctx   attemptContext
}

// New returns a manager. Call LoadIndex before the pool's first Sync so
// servers with stored credentials connect at start.
func New(st Store, opts Options) *Manager {
	if opts.HTTPClient == nil {
		opts.HTTPClient = &http.Client{Timeout: 15 * time.Second}
	}
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	return &Manager{
		store: st, redirect: opts.RedirectURI, http: opts.HTTPClient, log: opts.Logger, version: opts.Version,
		locks: map[int64]*sync.Mutex{}, cached: map[int64]*session{}, hasCr: map[int64]string{},
	}
}

// SetOnChange registers the function called when a server's credentials
// change (connected, disconnected), typically upstream.Pool.Restart.
func (m *Manager) SetOnChange(f func(serverID int64)) { m.onChange = f }

func (m *Manager) changed(serverID int64) {
	if m.onChange != nil {
		m.onChange(serverID)
	}
}

func (m *Manager) lock(serverID int64) *sync.Mutex {
	m.mu.Lock()
	defer m.mu.Unlock()
	l, ok := m.locks[serverID]
	if !ok {
		l = &sync.Mutex{}
		m.locks[serverID] = l
	}
	return l
}

// LoadIndex records which servers have stored credentials, so the pool can
// tell needs_auth from idle without a database call.
func (m *Manager) LoadIndex(ctx context.Context, servers []*store.Server) error {
	for _, sv := range servers {
		if sv.AuthMode != store.AuthOAuth {
			continue
		}
		c, err := m.store.GetOAuthCredentials(ctx, sv.ID)
		if errors.Is(err, store.ErrNotFound) {
			continue
		}
		if err != nil {
			return err
		}
		m.mu.Lock()
		m.hasCr[sv.ID] = c.Resource
		m.mu.Unlock()
	}
	return nil
}

// HasCredentials implements upstream.TokenProvider.
func (m *Manager) HasCredentials(serverID int64, resource string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.hasCr[serverID]
	return ok && r == resource
}

func (m *Manager) setIndex(serverID int64, resource string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if resource == "" {
		delete(m.hasCr, serverID)
	} else {
		m.hasCr[serverID] = resource
	}
}

// attemptContext is everything the callback and later refreshes need. It is
// stored sealed with the pending attempt and, on success, in the credentials.
type attemptContext struct {
	Discovery    discovery `json:"discovery"`
	ClientID     string    `json:"client_id"`
	ClientSecret string    `json:"client_secret,omitempty"`
	AuthMethod   string    `json:"auth_method,omitempty"`
	Registered   bool      `json:"registered,omitempty"` // dynamic registration
	RedirectURI  string    `json:"redirect_uri"`
	Scopes       []string  `json:"scopes,omitempty"`
	Resource     string    `json:"resource"`
}

func (a *attemptContext) config() *oauth2.Config {
	style := oauth2.AuthStyleAutoDetect
	switch a.AuthMethod {
	case "client_secret_basic":
		style = oauth2.AuthStyleInHeader
	case "client_secret_post", "none":
		style = oauth2.AuthStyleInParams
	}
	return &oauth2.Config{
		ClientID:     a.ClientID,
		ClientSecret: a.ClientSecret,
		Endpoint: oauth2.Endpoint{
			AuthURL:   a.Discovery.AuthorizationEndpoint,
			TokenURL:  a.Discovery.TokenEndpoint,
			AuthStyle: style,
		},
		RedirectURL: a.RedirectURI,
		Scopes:      a.Scopes,
	}
}

// Start begins an authorization for a server and returns the provider URL
// the admin must open. Nothing about the server's current credentials
// changes until the callback succeeds.
func (m *Manager) Start(ctx context.Context, serverID int64) (string, error) {
	sv, err := m.store.GetServer(ctx, serverID)
	if err != nil {
		return "", err
	}
	if sv.AuthMode != store.AuthOAuth {
		return "", ErrNotOAuth
	}
	d, err := m.discover(ctx, sv.URL)
	if err != nil {
		return "", fmt.Errorf("discovery: %w", err)
	}
	ac := attemptContext{Discovery: *d, RedirectURI: m.redirect, Resource: sv.URL}
	switch {
	case sv.OAuthScopes != "":
		ac.Scopes = strings.Fields(sv.OAuthScopes)
	case len(d.ResourceScopesSupported) > 0:
		ac.Scopes = d.ResourceScopesSupported
	}

	switch {
	case sv.OAuthClientID != "":
		ac.ClientID, ac.ClientSecret = sv.OAuthClientID, sv.OAuthClientSecret
	case d.RegistrationEndpoint != "":
		// Register a fresh client for every attempt: a client the provider
		// has since deleted can never trap the server in a reconnect loop,
		// and the client a live refresh token belongs to is only replaced
		// when this attempt succeeds.
		reg, err := oauthex.RegisterClient(ctx, d.RegistrationEndpoint, &oauthex.ClientRegistrationMetadata{
			RedirectURIs:            []string{m.redirect},
			TokenEndpointAuthMethod: "none",
			GrantTypes:              []string{"authorization_code", "refresh_token"},
			ResponseTypes:           []string{"code"},
			ClientName:              "CentralMCP",
			SoftwareVersion:         m.version,
			Scope:                   strings.Join(ac.Scopes, " "),
		}, m.http)
		if err != nil {
			return "", fmt.Errorf("dynamic client registration: %w", err)
		}
		ac.ClientID, ac.ClientSecret, ac.Registered = reg.ClientID, reg.ClientSecret, true
		ac.AuthMethod = reg.TokenEndpointAuthMethod
		if ac.AuthMethod == "" && reg.ClientSecret == "" {
			ac.AuthMethod = "none"
		}
	default:
		return "", ErrManualClientRequired
	}

	state, err := randomString(32)
	if err != nil {
		return "", err
	}
	verifier := oauth2.GenerateVerifier()
	raw, err := json.Marshal(ac)
	if err != nil {
		return "", err
	}
	if err := m.store.CreateOAuthPending(ctx, &store.OAuthPending{
		State: state, ServerID: sv.ID, CodeVerifier: verifier, Context: raw,
	}); err != nil {
		return "", err
	}
	return ac.config().AuthCodeURL(state,
		oauth2.S256ChallengeOption(verifier),
		oauth2.SetAuthURLParam("resource", ac.Resource),
	), nil
}

// CallbackError carries a message that is safe to show on the public
// callback page.
type CallbackError struct{ Msg string }

func (e *CallbackError) Error() string { return e.Msg }

// Callback completes an authorization from the provider's redirect
// parameters. It returns the server ID on success.
func (m *Manager) Callback(ctx context.Context, state, code, iss, providerErr, providerErrDesc string) (int64, error) {
	if state == "" {
		return 0, ErrInvalidState
	}
	p, err := m.store.TakeOAuthPending(ctx, state, PendingMaxAge)
	if errors.Is(err, store.ErrNotFound) {
		return 0, ErrInvalidState
	}
	if err != nil {
		return 0, err
	}
	if providerErr != "" {
		msg := "The provider refused the authorization: " + providerErr
		if providerErrDesc != "" {
			msg += " (" + providerErrDesc + ")"
		}
		return 0, &CallbackError{Msg: msg}
	}
	if code == "" {
		return 0, ErrInvalidState
	}
	var ac attemptContext
	if err := json.Unmarshal(p.Context, &ac); err != nil {
		return 0, fmt.Errorf("pending attempt: %w", err)
	}
	// RFC 9207: when the provider says who it is, it must be the issuer the
	// attempt started with.
	if iss != "" && strings.TrimRight(iss, "/") != strings.TrimRight(ac.Discovery.Issuer, "/") {
		return 0, &CallbackError{Msg: "The authorization response came from an unexpected issuer."}
	}
	if iss == "" && ac.Discovery.IssParameterSupported {
		return 0, &CallbackError{Msg: "The authorization response is missing its issuer."}
	}

	l := m.lock(p.ServerID)
	l.Lock()
	defer l.Unlock()

	// The server may have changed while the admin was at the provider.
	sv, err := m.store.GetServer(ctx, p.ServerID)
	if err != nil {
		return 0, &CallbackError{Msg: "The server no longer exists."}
	}
	if sv.AuthMode != store.AuthOAuth || sv.URL != ac.Resource {
		return 0, &CallbackError{Msg: "The server's settings changed after the authorization started; connect it again."}
	}

	tok, err := ac.config().Exchange(context.WithValue(ctx, oauth2.HTTPClient, m.http), code,
		oauth2.VerifierOption(p.CodeVerifier),
		oauth2.SetAuthURLParam("resource", ac.Resource),
	)
	if err != nil {
		return 0, &CallbackError{Msg: "Exchanging the authorization code failed: " + upstream.RedactURLs(oauthErrorText(err))}
	}

	creds, err := credentialsFrom(sv.ID, &ac, tok)
	if err != nil {
		return 0, err
	}
	if err := m.store.PutOAuthCredentials(ctx, creds); err != nil {
		return 0, err
	}
	m.mu.Lock()
	m.cached[sv.ID] = &session{creds: creds, cfg: ac.config(), ctx: ac}
	m.mu.Unlock()
	m.setIndex(sv.ID, sv.URL)
	m.log.Info("oauth server connected", "server", sv.Name)
	m.changed(sv.ID)
	return sv.ID, nil
}

func credentialsFrom(serverID int64, ac *attemptContext, tok *oauth2.Token) (*store.OAuthCredentials, error) {
	public := *ac
	public.ClientSecret = "" // stored sealed, separately
	reg, err := json.Marshal(public)
	if err != nil {
		return nil, err
	}
	disc, err := json.Marshal(ac.Discovery)
	if err != nil {
		return nil, err
	}
	tokenType := tok.TokenType
	if tokenType == "" {
		tokenType = "Bearer"
	}
	return &store.OAuthCredentials{
		ServerID:               serverID,
		AccessToken:            tok.AccessToken,
		RefreshToken:           tok.RefreshToken,
		TokenType:              tokenType,
		ExpiresAt:              tok.Expiry,
		ClientRegistrationJSON: string(reg),
		ClientSecret:           ac.ClientSecret,
		DiscoveryJSON:          string(disc),
		Resource:               ac.Resource,
	}, nil
}

// Disconnect deletes a server's credentials and pending attempts. Its
// session restarts in needs_auth.
func (m *Manager) Disconnect(ctx context.Context, serverID int64) error {
	l := m.lock(serverID)
	l.Lock()
	err := m.store.DeleteOAuthState(ctx, serverID)
	m.mu.Lock()
	delete(m.cached, serverID)
	m.mu.Unlock()
	m.setIndex(serverID, "")
	l.Unlock()
	if err != nil {
		return err
	}
	m.changed(serverID)
	return nil
}

// Status describes a server's OAuth connection for the admin UI.
type Status struct {
	Connected  bool
	ExpiresAt  time.Time
	CanRefresh bool
	Issuer     string
	Registered bool // the client was registered dynamically
}

// Status reports whether a server has credentials.
func (m *Manager) Status(ctx context.Context, sv *store.Server) Status {
	c, err := m.store.GetOAuthCredentials(ctx, sv.ID)
	if err != nil || c.Resource != sv.URL {
		return Status{}
	}
	var ac attemptContext
	_ = json.Unmarshal([]byte(c.ClientRegistrationJSON), &ac)
	return Status{Connected: true, ExpiresAt: c.ExpiresAt, CanRefresh: c.RefreshToken != "",
		Issuer: ac.Discovery.Issuer, Registered: ac.Registered}
}

// Token implements upstream.TokenProvider. One refresh at a time runs per
// server; concurrent callers wait for it and share its result.
func (m *Manager) Token(ctx context.Context, sv *store.Server, force bool) (string, error) {
	l := m.lock(sv.ID)
	l.Lock()
	defer l.Unlock()

	m.mu.Lock()
	s := m.cached[sv.ID]
	m.mu.Unlock()
	if s == nil {
		c, err := m.store.GetOAuthCredentials(ctx, sv.ID)
		if errors.Is(err, store.ErrNotFound) {
			return "", fmt.Errorf("%w: not connected", upstream.ErrNeedsAuth)
		}
		if err != nil {
			return "", err
		}
		var ac attemptContext
		if err := json.Unmarshal([]byte(c.ClientRegistrationJSON), &ac); err != nil {
			return "", fmt.Errorf("%w: stored client is unreadable", upstream.ErrNeedsAuth)
		}
		ac.ClientSecret = c.ClientSecret
		s = &session{creds: c, cfg: ac.config(), ctx: ac}
		m.mu.Lock()
		m.cached[sv.ID] = s
		m.mu.Unlock()
	}
	// Tokens are bound to the URL they were issued for: never send them
	// anywhere else, for example after the server URL was edited.
	if s.creds.Resource != sv.URL {
		return "", fmt.Errorf("%w: the credentials were issued for another URL", upstream.ErrNeedsAuth)
	}

	expired := !s.creds.ExpiresAt.IsZero() && time.Until(s.creds.ExpiresAt) < refreshMargin
	if !force && !expired && s.creds.AccessToken != "" {
		return s.creds.AccessToken, nil
	}
	if s.creds.RefreshToken == "" {
		return "", fmt.Errorf("%w: the access token expired and there is no refresh token", upstream.ErrNeedsAuth)
	}

	src := s.cfg.TokenSource(context.WithValue(ctx, oauth2.HTTPClient, m.http),
		&oauth2.Token{RefreshToken: s.creds.RefreshToken, Expiry: time.Unix(1, 0)})
	tok, err := src.Token()
	if err != nil {
		if terminal(err) {
			m.log.Warn("oauth refresh rejected", "server", sv.Name, "err", oauthErrorText(err))
			return "", fmt.Errorf("%w: refresh rejected: %s", upstream.ErrNeedsAuth, oauthErrorText(err))
		}
		return "", fmt.Errorf("token refresh: %s", upstream.RedactURLs(oauthErrorText(err)))
	}
	refresh := tok.RefreshToken
	if refresh == "" {
		refresh = s.creds.RefreshToken // not rotated
	}
	tokenType := tok.TokenType
	if tokenType == "" {
		tokenType = "Bearer"
	}
	// Persist before use: with rotation, the old refresh token is now dead.
	if err := m.store.UpdateOAuthTokens(ctx, sv.ID, tok.AccessToken, refresh, tokenType, tok.Expiry); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			m.mu.Lock()
			delete(m.cached, sv.ID)
			m.mu.Unlock()
			return "", fmt.Errorf("%w: disconnected", upstream.ErrNeedsAuth)
		}
		return "", err
	}
	updated := *s.creds
	updated.AccessToken, updated.RefreshToken, updated.TokenType, updated.ExpiresAt = tok.AccessToken, refresh, tokenType, tok.Expiry
	s.creds = &updated
	m.log.Info("oauth token refreshed", "server", sv.Name)
	return tok.AccessToken, nil
}

// terminal reports whether a token endpoint error means the grant or client
// is gone for good, as opposed to a transient failure worth retrying.
func terminal(err error) bool {
	var re *oauth2.RetrieveError
	if !errors.As(err, &re) {
		return false
	}
	switch re.ErrorCode {
	case "invalid_grant", "invalid_client", "unauthorized_client":
		return true
	}
	return false
}

func oauthErrorText(err error) string {
	var re *oauth2.RetrieveError
	if errors.As(err, &re) && re.ErrorCode != "" {
		s := re.ErrorCode
		if re.ErrorDescription != "" {
			s += ": " + re.ErrorDescription
		}
		return s
	}
	return err.Error()
}

func randomString(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}
