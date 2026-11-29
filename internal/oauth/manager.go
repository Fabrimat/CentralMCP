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
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"syscall"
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
	GetOAuthPending(ctx context.Context, state string, maxAge time.Duration) (*store.OAuthPending, error)
	TakeOAuthPending(ctx context.Context, state string, maxAge time.Duration) (*store.OAuthPending, error)
}

// Options configures a Manager.
type Options struct {
	// RedirectURI is <public URL>/oauth/callback.
	RedirectURI string
	// ClientMetadataURL is the public https URL of the client ID metadata
	// document (see ClientMetadataURL). Empty disables that client type.
	ClientMetadataURL string
	// HTTPClient is used for discovery, registration and token requests.
	// Defaults to a client with a 10s timeout.
	HTTPClient *http.Client
	Logger     *slog.Logger
	Version    string
}

// Manager runs OAuth flows and supplies tokens to the upstream pool. It is
// safe for concurrent use.
type Manager struct {
	store    Store
	redirect string
	metaURL  string
	http     *http.Client
	log      *slog.Logger
	version  string

	onChange func(serverID int64) // restarts the server's session

	// persistBackoff are the pauses between attempts to store refreshed
	// tokens; one more attempt follows each pause.
	persistBackoff []time.Duration

	mu     sync.Mutex
	locks  map[int64]*sync.Mutex
	cached map[int64]*session // guarded by the server's lock
	hasCr  map[int64]string   // server -> resource with credentials, guarded by mu
}

// session is the in-memory copy of a server's credentials.
type session struct {
	creds *store.OAuthCredentials
	ctx   attemptContext
	// persistPending: the tokens in creds are newer than the stored ones
	// because writing them failed. The next Token call writes them first.
	persistPending bool
}

// New returns a manager. Call LoadIndex before the pool's first Sync so
// servers with stored credentials connect at start.
func New(st Store, opts Options) *Manager {
	if opts.HTTPClient == nil {
		opts.HTTPClient = guardedClient()
	}
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	return &Manager{
		store: st, redirect: opts.RedirectURI, metaURL: opts.ClientMetadataURL, http: opts.HTTPClient, log: opts.Logger, version: opts.Version,
		locks: map[int64]*sync.Mutex{}, cached: map[int64]*session{}, hasCr: map[int64]string{},
		persistBackoff: []time.Duration{100 * time.Millisecond, 500 * time.Millisecond},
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
	// V is the context version. Contexts written before version 2 sent the
	// server URL as the resource parameter; see migrate.
	V            int       `json:"v,omitempty"`
	Discovery    discovery `json:"discovery"`
	ClientID     string    `json:"client_id"`
	ClientSecret string    `json:"client_secret,omitempty"`
	AuthMethod   string    `json:"auth_method,omitempty"`
	Registered   bool      `json:"registered,omitempty"` // dynamic registration
	RedirectURI  string    `json:"redirect_uri"`
	Scopes       []string  `json:"scopes,omitempty"`
	// Resource is the binding: the server URL the tokens are for. It is
	// compared at the callback and in Token, and never sent to the provider.
	Resource string `json:"resource"`
	// ResourceIndicator is the RFC 8707 resource parameter: the resource of
	// the protected resource metadata, empty when none was discovered.
	ResourceIndicator string            `json:"resource_indicator,omitempty"`
	AuthorizeParams   map[string]string `json:"authorize_params,omitempty"`
}

// contextVersion is written into every new attempt context.
const contextVersion = 2

// migrate upgrades a context read from storage: before version 2 the
// resource parameter was the server URL, and refreshes of credentials
// stored then must keep sending it.
func (a *attemptContext) migrate() {
	if a.V < contextVersion {
		a.ResourceIndicator = a.Resource
	}
}

// authStyle picks how the client authenticates at the token endpoint. It
// is never auto-detected: a failed first probe could use up the single-use
// authorization code.
func (a *attemptContext) authStyle() oauth2.AuthStyle {
	switch {
	case a.ClientSecret == "" || a.AuthMethod == "none" || a.AuthMethod == "client_secret_post":
		return oauth2.AuthStyleInParams
	case a.AuthMethod == "client_secret_basic":
		return oauth2.AuthStyleInHeader
	case len(a.Discovery.TokenAuthMethods) > 0 && !contains(a.Discovery.TokenAuthMethods, "client_secret_basic") &&
		contains(a.Discovery.TokenAuthMethods, "client_secret_post"):
		return oauth2.AuthStyleInParams
	default:
		return oauth2.AuthStyleInHeader // the RFC 6749 default
	}
}

func (a *attemptContext) config() *oauth2.Config {
	style := a.authStyle()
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

// StartResult is what Start returns.
type StartResult struct {
	// AuthURL is the provider URL the admin must open.
	AuthURL string
	// ManualCompletion: the attempt redirects to a loopback address, so the
	// admin must paste the address the browser ends up on (CompleteManual).
	ManualCompletion bool
}

// Start begins an authorization for a server. Nothing about the server's
// current credentials changes until the attempt completes.
func (m *Manager) Start(ctx context.Context, serverID int64) (*StartResult, error) {
	sv, err := m.store.GetServer(ctx, serverID)
	if err != nil {
		return nil, err
	}
	if sv.AuthMode != store.AuthOAuth {
		return nil, ErrNotOAuth
	}
	d, err := m.discover(ctx, sv.URL)
	if err != nil {
		return nil, fmt.Errorf("discovery: %w", err)
	}
	ac := attemptContext{V: contextVersion, Discovery: *d, RedirectURI: m.redirect, Resource: sv.URL, ResourceIndicator: d.ResourceIndicator}
	if sv.OAuthRedirectURI != "" {
		ac.RedirectURI = sv.OAuthRedirectURI
	}
	if len(sv.OAuthAuthorizeParams) > 0 {
		ac.AuthorizeParams = make(map[string]string, len(sv.OAuthAuthorizeParams))
		for k, v := range sv.OAuthAuthorizeParams {
			ac.AuthorizeParams[k] = v
		}
	}
	switch {
	case sv.OAuthScopes != "":
		ac.Scopes = strings.Fields(sv.OAuthScopes)
	case len(d.ResourceScopesSupported) > 0:
		ac.Scopes = append([]string(nil), d.ResourceScopesSupported...)
	}
	// Ask for a refresh token where the provider wants it asked for, so
	// the server does not need a new authorization at the first expiry.
	if contains(d.ScopesSupported, "offline_access") && !contains(ac.Scopes, "offline_access") {
		ac.Scopes = append(ac.Scopes, "offline_access")
	}

	// Client choice: a configured client, then a client ID metadata document
	// (only with the public callback, which is what the document lists),
	// then dynamic registration.
	switch {
	case sv.OAuthClientID != "":
		ac.ClientID, ac.ClientSecret = sv.OAuthClientID, sv.OAuthClientSecret
	case m.metaURL != "" && d.ClientIDMetadataSupported && ac.RedirectURI == m.redirect:
		ac.ClientID, ac.AuthMethod = m.metaURL, "none"
	case d.RegistrationEndpoint != "":
		// Register a fresh client for every attempt: a client the provider
		// has since deleted can never trap the server in a reconnect loop,
		// and the client a live refresh token belongs to is only replaced
		// when this attempt succeeds.
		reg, err := oauthex.RegisterClient(ctx, d.RegistrationEndpoint, &oauthex.ClientRegistrationMetadata{
			RedirectURIs:            []string{ac.RedirectURI},
			TokenEndpointAuthMethod: "none",
			GrantTypes:              []string{"authorization_code", "refresh_token"},
			ResponseTypes:           []string{"code"},
			ClientName:              "CentralMCP",
			SoftwareVersion:         m.version,
			Scope:                   strings.Join(ac.Scopes, " "),
		}, m.http)
		if err != nil {
			return nil, fmt.Errorf("dynamic client registration: %w", err)
		}
		ac.ClientID, ac.ClientSecret, ac.Registered = reg.ClientID, reg.ClientSecret, true
		ac.AuthMethod = reg.TokenEndpointAuthMethod
		if ac.AuthMethod == "" && reg.ClientSecret == "" {
			ac.AuthMethod = "none"
		}
	default:
		return nil, ErrManualClientRequired
	}

	state, err := randomString(32)
	if err != nil {
		return nil, err
	}
	verifier := oauth2.GenerateVerifier()
	raw, err := json.Marshal(ac)
	if err != nil {
		return nil, err
	}
	if err := m.store.CreateOAuthPending(ctx, &store.OAuthPending{
		State: state, ServerID: sv.ID, CodeVerifier: verifier, Context: raw,
	}); err != nil {
		return nil, err
	}
	opts := []oauth2.AuthCodeOption{oauth2.S256ChallengeOption(verifier)}
	for k, v := range ac.AuthorizeParams {
		if !store.ReservedAuthorizeParams[k] {
			opts = append(opts, oauth2.SetAuthURLParam(k, v))
		}
	}
	opts = append(opts, ac.resourceOptions()...)
	return &StartResult{AuthURL: ac.config().AuthCodeURL(state, opts...), ManualCompletion: ac.RedirectURI != m.redirect}, nil
}

// resourceOptions is the resource parameter of authorize and token requests,
// absent when the provider never named one.
func (a *attemptContext) resourceOptions() []oauth2.AuthCodeOption {
	if a.ResourceIndicator == "" {
		return nil
	}
	return []oauth2.AuthCodeOption{oauth2.SetAuthURLParam("resource", a.ResourceIndicator)}
}

// CallbackError carries a message that is safe to show on the public
// callback page.
type CallbackError struct{ Msg string }

func (e *CallbackError) Error() string { return e.Msg }

// Callback completes an authorization from the provider's redirect
// parameters. It returns the server ID on success. Attempts that redirect to
// a loopback address are never completed here.
func (m *Manager) Callback(ctx context.Context, state, code, iss, providerErr, providerErrDesc string) (int64, error) {
	if state == "" {
		return 0, ErrInvalidState
	}
	p, ac, err := m.takePending(ctx, state)
	if err != nil {
		return 0, err
	}
	if ac.RedirectURI != m.redirect {
		return 0, ErrInvalidState
	}
	return m.finish(ctx, p, ac, code, iss, providerErr, providerErrDesc)
}

// CompleteManual completes a loopback attempt from the address the admin's
// browser ended up on. The pasted URL is never logged or echoed.
func (m *Manager) CompleteManual(ctx context.Context, serverID int64, pastedURL string) error {
	pastedURL = strings.TrimSpace(pastedURL)
	if err := store.ValidateLoopbackRedirect(pastedURL); err != nil {
		return &CallbackError{Msg: "The pasted address is not a loopback address (http://127.0.0.1, localhost or [::1]) without a fragment."}
	}
	u, err := url.Parse(pastedURL)
	if err != nil {
		return &CallbackError{Msg: "The pasted address is not a valid URL."}
	}
	q := u.Query()
	state := q.Get("state")
	if state == "" {
		return ErrInvalidState
	}
	// Look before taking: a paste for the wrong server or address must not
	// use up an attempt that belongs to someone else.
	peek, err := m.store.GetOAuthPending(ctx, state, PendingMaxAge)
	if errors.Is(err, store.ErrNotFound) {
		return ErrInvalidState
	}
	if err != nil {
		return err
	}
	if peek.ServerID != serverID {
		return ErrInvalidState
	}
	pac, err := decodeContext(peek.Context)
	if err != nil {
		return err
	}
	if !m.matchesRedirect(pac, u) {
		return &CallbackError{Msg: "The pasted address does not match the redirect address of this authorization."}
	}
	p, ac, err := m.takePending(ctx, state)
	if err != nil {
		return err
	}
	if p.ServerID != serverID || !m.matchesRedirect(ac, u) {
		return ErrInvalidState
	}
	_, err = m.finish(ctx, p, ac, q.Get("code"), q.Get("iss"), q.Get("error"), q.Get("error_description"))
	return err
}

func decodeContext(raw []byte) (*attemptContext, error) {
	var ac attemptContext
	if err := json.Unmarshal(raw, &ac); err != nil {
		return nil, fmt.Errorf("pending attempt: %w", err)
	}
	ac.migrate()
	return &ac, nil
}

// sameLoopback compares two loopback URLs ignoring query: scheme and host
// case-insensitively, the default port as no port, an empty path as "/".
func sameLoopback(a, b *url.URL) bool {
	norm := func(u *url.URL) (string, string, string, string) {
		port := u.Port()
		if port == "80" && strings.EqualFold(u.Scheme, "http") {
			port = ""
		}
		path := u.Path
		if path == "" {
			path = "/"
		}
		return strings.ToLower(u.Scheme), strings.ToLower(u.Hostname()), port, path
	}
	as, ah, ap, apath := norm(a)
	bs, bh, bp, bpath := norm(b)
	return as == bs && ah == bh && ap == bp && apath == bpath
}

func (m *Manager) matchesRedirect(ac *attemptContext, pasted *url.URL) bool {
	want, err := url.Parse(ac.RedirectURI)
	return err == nil && ac.RedirectURI != m.redirect && sameLoopback(pasted, want)
}

// takePending consumes a pending attempt (single use).
func (m *Manager) takePending(ctx context.Context, state string) (*store.OAuthPending, *attemptContext, error) {
	p, err := m.store.TakeOAuthPending(ctx, state, PendingMaxAge)
	if errors.Is(err, store.ErrNotFound) {
		return nil, nil, ErrInvalidState
	}
	if err != nil {
		return nil, nil, err
	}
	ac, err := decodeContext(p.Context)
	if err != nil {
		return nil, nil, err
	}
	return p, ac, nil
}

// finish is the part of the completion both entry points share.
func (m *Manager) finish(ctx context.Context, p *store.OAuthPending, ac *attemptContext, code, iss, providerErr, providerErrDesc string) (int64, error) {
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
	// RFC 9207: when the provider says who it is, it must be the issuer the
	// attempt started with.
	if iss != "" && strings.TrimRight(iss, "/") != strings.TrimRight(ac.Discovery.Issuer, "/") {
		return 0, &CallbackError{Msg: "The authorization response came from an unexpected issuer."}
	}
	if iss == "" && ac.Discovery.IssParameterSupported {
		return 0, &CallbackError{Msg: "The authorization response is missing its issuer."}
	}

	name, err := m.complete(ctx, p, ac, code)
	if err != nil {
		return 0, err
	}
	m.log.Info("oauth server connected", "server", name)
	// Outside the server lock: restarting the session may need a token.
	m.changed(p.ServerID)
	return p.ServerID, nil
}

// complete exchanges the code and stores the credentials, under the
// server's lock.
func (m *Manager) complete(ctx context.Context, p *store.OAuthPending, ac *attemptContext, code string) (string, error) {
	l := m.lock(p.ServerID)
	l.Lock()
	defer l.Unlock()

	// The server may have changed while the admin was at the provider.
	sv, err := m.store.GetServer(ctx, p.ServerID)
	if err != nil {
		return "", &CallbackError{Msg: "The server no longer exists."}
	}
	if sv.AuthMode != store.AuthOAuth || sv.URL != ac.Resource {
		return "", &CallbackError{Msg: "The server's settings changed after the authorization started; connect it again."}
	}

	tok, err := ac.config().Exchange(context.WithValue(ctx, oauth2.HTTPClient, m.http), code,
		append([]oauth2.AuthCodeOption{oauth2.VerifierOption(p.CodeVerifier)}, ac.resourceOptions()...)...)
	if err != nil {
		return "", &CallbackError{Msg: "Exchanging the authorization code failed: " + upstream.RedactURLs(oauthErrorText(err))}
	}

	creds, err := credentialsFrom(sv.ID, ac, tok)
	if err != nil {
		return "", err
	}
	if err := m.store.PutOAuthCredentials(ctx, creds); err != nil {
		return "", err
	}
	m.mu.Lock()
	m.cached[sv.ID] = &session{creds: creds, ctx: *ac}
	m.mu.Unlock()
	m.setIndex(sv.ID, sv.URL)
	return sv.Name, nil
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
		ac, err := decodeContext([]byte(c.ClientRegistrationJSON))
		if err != nil {
			return "", fmt.Errorf("%w: stored client is unreadable", upstream.ErrNeedsAuth)
		}
		ac.ClientSecret = c.ClientSecret
		s = &session{creds: c, ctx: *ac}
		m.mu.Lock()
		m.cached[sv.ID] = s
		m.mu.Unlock()
	}
	// Tokens are bound to the URL they were issued for: never send them
	// anywhere else, for example after the server URL was edited.
	if s.creds.Resource != sv.URL {
		return "", fmt.Errorf("%w: the credentials were issued for another URL", upstream.ErrNeedsAuth)
	}

	// Tokens a failed write left only in memory are stored before anything
	// else; a failure here changes nothing for this call.
	if s.persistPending {
		if err := m.persist(ctx, sv, s); errors.Is(err, store.ErrNotFound) {
			return "", fmt.Errorf("%w: disconnected", upstream.ErrNeedsAuth)
		}
	}

	expired := !s.creds.ExpiresAt.IsZero() && time.Until(s.creds.ExpiresAt) < refreshMargin
	if !force && !expired && s.creds.AccessToken != "" {
		return s.creds.AccessToken, nil
	}
	if s.creds.RefreshToken == "" {
		return "", fmt.Errorf("%w: the access token expired and there is no refresh token", upstream.ErrNeedsAuth)
	}

	// Refresh and persist even if this caller gives up: once the provider
	// has rotated the refresh token, losing the new one would strand the
	// server.
	rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	ctx = rctx
	tok, err := m.refresh(ctx, &s.ctx, s.creds.RefreshToken)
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
	// The new tokens go into memory first: with rotation the old refresh
	// token is dead now, so a failed write must never lose the new one.
	updated := *s.creds
	updated.AccessToken, updated.RefreshToken, updated.TokenType, updated.ExpiresAt = tok.AccessToken, refresh, tokenType, tok.Expiry
	s.creds = &updated
	s.persistPending = true
	m.log.Info("oauth token refreshed", "server", sv.Name)
	if err := m.persist(ctx, sv, s); errors.Is(err, store.ErrNotFound) {
		return "", fmt.Errorf("%w: disconnected", upstream.ErrNeedsAuth)
	}
	return tok.AccessToken, nil
}

// persist writes the session's tokens, retrying a few times with a short
// backoff. On success persistPending is cleared. On failure it stays set
// and the failure is logged (the error text of the store holds no token).
// ErrNotFound means the credentials were deleted meanwhile: the session is
// dropped so a late refresh cannot bring them back. The caller holds the
// server's lock.
func (m *Manager) persist(ctx context.Context, sv *store.Server, s *session) error {
	ctx = context.WithoutCancel(ctx)
	c := s.creds
	var err error
	for attempt := 0; ; attempt++ {
		wctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		err = m.store.UpdateOAuthTokens(wctx, sv.ID, c.AccessToken, c.RefreshToken, c.TokenType, c.ExpiresAt)
		cancel()
		if err == nil {
			s.persistPending = false
			return nil
		}
		if errors.Is(err, store.ErrNotFound) {
			m.mu.Lock()
			delete(m.cached, sv.ID)
			m.mu.Unlock()
			return err
		}
		if attempt >= len(m.persistBackoff) {
			break
		}
		time.Sleep(m.persistBackoff[attempt])
	}
	m.log.Error("oauth: could not store refreshed tokens; they are kept in memory and stored at the next use",
		"server", sv.Name, "err", upstream.RedactURLs(err.Error()))
	return err
}

// terminal reports whether a token endpoint error means the grant or client
// is gone for good, as opposed to a transient failure worth retrying.
func terminal(err error) bool {
	var re *oauth2.RetrieveError
	if !errors.As(err, &re) {
		return false
	}
	switch re.ErrorCode {
	case "invalid_grant", "invalid_client", "unauthorized_client", "invalid_target":
		return true
	case "":
		// No usable error body (blank or not JSON): judge by the status.
		// 400 and 401 mean the grant or the client was refused; anything
		// else (429, 5xx) is worth retrying.
		return re.Response != nil &&
			(re.Response.StatusCode == http.StatusBadRequest || re.Response.StatusCode == http.StatusUnauthorized)
	}
	return false
}

func oauthErrorText(err error) string {
	var re *oauth2.RetrieveError
	if errors.As(err, &re) {
		if re.ErrorCode != "" {
			s := re.ErrorCode
			if re.ErrorDescription != "" {
				s += ": " + re.ErrorDescription
			}
			return s
		}
		// No error code: do not echo the provider's response body.
		if re.Response != nil {
			return "the token endpoint answered HTTP " + re.Response.Status
		}
		return "the token endpoint request failed"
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

// refresh exchanges a refresh token. It is done by hand rather than with
// oauth2.TokenSource so the request can carry the resource parameter
// (RFC 8707), which the MCP authorization spec requires on token requests.
func (m *Manager) refresh(ctx context.Context, ac *attemptContext, refreshToken string) (*oauth2.Token, error) {
	form := url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {refreshToken},
	}
	if ac.ResourceIndicator != "" {
		form.Set("resource", ac.ResourceIndicator)
	}
	if len(ac.Scopes) > 0 {
		form.Set("scope", strings.Join(ac.Scopes, " "))
	}
	style := ac.authStyle()
	if style == oauth2.AuthStyleInParams {
		form.Set("client_id", ac.ClientID)
		if ac.ClientSecret != "" {
			form.Set("client_secret", ac.ClientSecret)
		}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, ac.Discovery.TokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	if style == oauth2.AuthStyleInHeader {
		req.SetBasicAuth(url.QueryEscape(ac.ClientID), url.QueryEscape(ac.ClientSecret))
	}
	resp, err := m.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	var out struct {
		AccessToken      string `json:"access_token"`
		TokenType        string `json:"token_type"`
		RefreshToken     string `json:"refresh_token"`
		ExpiresIn        int64  `json:"expires_in"`
		Error            string `json:"error"`
		ErrorDescription string `json:"error_description"`
	}
	_ = json.Unmarshal(body, &out)
	if resp.StatusCode < 200 || resp.StatusCode > 299 || out.AccessToken == "" {
		return nil, &oauth2.RetrieveError{Response: resp, ErrorCode: out.Error, ErrorDescription: out.ErrorDescription}
	}
	tok := &oauth2.Token{AccessToken: out.AccessToken, TokenType: out.TokenType, RefreshToken: out.RefreshToken}
	if out.ExpiresIn > 0 {
		tok.Expiry = time.Now().Add(time.Duration(out.ExpiresIn) * time.Second)
	}
	return tok, nil
}

// guardedClient refuses to connect to private, link-local and other
// reserved addresses, like the SDK does for discovery, so a token endpoint
// advertised by an upstream cannot point the gateway at the private
// network. Loopback stays allowed, as in the SDK.
func guardedClient() *http.Client {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = nil
	tr.DialContext = (&net.Dialer{
		Timeout: 10 * time.Second,
		Control: func(_, address string, _ syscall.RawConn) error {
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				host = address
			}
			ip, err := netip.ParseAddr(host)
			if err != nil {
				return fmt.Errorf("non-ip address %q", host)
			}
			ip = ip.Unmap()
			if ip.IsLoopback() {
				return nil
			}
			if ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() ||
				ip.IsMulticast() || ip.IsInterfaceLocalMulticast() || cgnat.Contains(ip) {
				return fmt.Errorf("refusing to connect to non-public address %s", ip)
			}
			return nil
		},
	}).DialContext
	return &http.Client{
		Transport: tr,
		Timeout:   10 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 3 {
				return errors.New("too many redirects")
			}
			return nil
		},
	}
}

var cgnat = netip.MustParsePrefix("100.64.0.0/10")
