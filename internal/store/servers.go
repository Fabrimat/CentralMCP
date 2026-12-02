package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// Transport is how CentralMCP talks to an upstream server.
type Transport string

// Supported transports.
const (
	TransportStreamableHTTP Transport = "streamable_http"
	TransportSSE            Transport = "sse"
)

// Valid reports whether t is a supported transport.
func (t Transport) Valid() bool {
	return t == TransportStreamableHTTP || t == TransportSSE
}

// AuthMode is how CentralMCP authenticates to an upstream server. It is the
// only source of truth for that decision.
type AuthMode string

// Supported auth modes.
const (
	AuthNone   AuthMode = "none"
	AuthStatic AuthMode = "static"
	AuthOAuth  AuthMode = "oauth"
)

// Valid reports whether m is a supported auth mode.
func (m AuthMode) Valid() bool {
	return m == AuthNone || m == AuthStatic || m == AuthOAuth
}

// Server is an upstream MCP server. Secret fields hold plaintext; they are
// sealed when written and opened when read.
type Server struct {
	ID        int64
	Name      string
	URL       string
	Transport Transport
	AuthMode  AuthMode

	// StaticBearer is sent as "Authorization: Bearer <token>" in static mode.
	StaticBearer string
	// StaticHeaders are extra request headers in static mode.
	StaticHeaders map[string]string

	// OAuth client settings, used in oauth mode when the provider does not
	// support dynamic client registration.
	OAuthClientID     string
	OAuthClientSecret string
	OAuthScopes       string
	// OAuthRedirectURI is a loopback redirect URI for providers that accept
	// only those; empty means the gateway's /oauth/callback.
	OAuthRedirectURI string
	// OAuthAuthorizeParams are extra authorization request parameters.
	OAuthAuthorizeParams map[string]string
	// OAuthAllowPrivate lets the OAuth flows reach private and tailnet
	// addresses (see oauth.Manager). Off by default.
	OAuthAllowPrivate bool

	// ToolTimeout is how many seconds a tool call may go without an answer
	// or a progress notification before the gateway gives up on it. 0 means
	// no timeout. It is read per call, so changing it never restarts the
	// server's session.
	ToolTimeout int

	// ToolsAllow and ToolsDeny are glob patterns over upstream tool names
	// ('*' any run of characters, '/' included; '?' one character; the rest
	// literal, see MatchTool). A tool is exposed when ToolsAllow is empty or
	// matches it, and ToolsDeny does not. They are read at exposure and call
	// time, so changing them never restarts the server's session.
	ToolsAllow []string
	ToolsDeny  []string
	// RedactResults replaces the values of sensitive keys in tool results
	// with "[redacted]"; RedactKeys adds key names to the built-in ones.
	RedactResults bool
	RedactKeys    []string

	// BlockKind hides tools by their annotations: "" none, BlockDestructive
	// or BlockWrite. Annotations are the upstream's own claims: explicit
	// denies always win, and a tool without annotations counts as neither
	// read-only nor non-destructive. KindExcept lists globs the switch
	// leaves alone.
	BlockKind  BlockKind
	KindExcept []string
	// KindLocked: the kind switch and its exceptions can be changed only by
	// a person in the admin UI. It is written only by SetKindLocked;
	// UpdateServer keeps the stored value.
	KindLocked bool

	// Rules are the server's access rules, filled in by the methods that
	// read servers. They are written only through CreateRule and
	// DeleteRule; CreateServer and UpdateServer ignore them.
	Rules []Rule

	Enabled   bool
	CreatedAt time.Time
	UpdatedAt time.Time
}

// Limits of the tool filter and the redaction keys.
const (
	MaxToolPatterns   = 100
	MaxToolPatternLen = 128
	MaxRedactKeys     = 50
	MaxRedactKeyLen   = 64
)

// MaxToolTimeout is the largest tool timeout, in seconds (one day).
const MaxToolTimeout = 86400

// serverNameRE keeps names usable as the "<server>__<tool>" prefix: no
// double underscore, so splitting a tool name on the first "__" is
// unambiguous.
var serverNameRE = regexp.MustCompile(`^[A-Za-z0-9]+(?:[-_][A-Za-z0-9]+)*$`)

// Validate reports whether sv would be accepted by CreateServer.
func (sv *Server) Validate() error { return sv.validate() }

func (sv *Server) validate() error {
	if len(sv.Name) > 64 || !serverNameRE.MatchString(sv.Name) {
		return invalid("server name %q must be 1-64 letters, digits, single '-' or '_'", sv.Name)
	}
	u, err := url.Parse(sv.URL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return invalid("server url must be an absolute http(s) URL")
	}
	if u.User != nil {
		// The url column is not sealed; credentials belong in static auth.
		return invalid("server url must not contain user:password; use static auth instead")
	}
	if !sv.Transport.Valid() {
		return invalid("transport %q must be %q or %q", sv.Transport, TransportStreamableHTTP, TransportSSE)
	}
	if !sv.AuthMode.Valid() {
		return invalid("auth_mode %q must be %q, %q or %q", sv.AuthMode, AuthNone, AuthStatic, AuthOAuth)
	}
	if sv.ToolTimeout < 0 || sv.ToolTimeout > MaxToolTimeout {
		return invalid("tool timeout must be between 0 (none) and %d seconds", MaxToolTimeout)
	}
	if err := ValidateToolPatterns("allow", sv.ToolsAllow); err != nil {
		return err
	}
	if err := ValidateToolPatterns("deny", sv.ToolsDeny); err != nil {
		return err
	}
	if err := ValidateRedactKeys(sv.RedactKeys); err != nil {
		return err
	}
	if !sv.BlockKind.Valid() {
		return invalid("block kind %q must be empty, %q or %q", sv.BlockKind, BlockDestructive, BlockWrite)
	}
	if err := ValidateToolPatterns("kind exception", sv.KindExcept); err != nil {
		return err
	}
	if sv.OAuthRedirectURI != "" {
		if err := ValidateLoopbackRedirect(sv.OAuthRedirectURI); err != nil {
			return invalid("oauth redirect URI: %v", err)
		}
	}
	for k := range sv.OAuthAuthorizeParams {
		if k == "" || ReservedAuthorizeParams[k] {
			return invalid("authorize parameter %q is set by the gateway and cannot be overridden", k)
		}
	}
	return nil
}

// ReservedAuthorizeParams are authorization request parameters the OAuth
// flow sets itself.
var ReservedAuthorizeParams = map[string]bool{
	"state": true, "code_challenge": true, "code_challenge_method": true, "redirect_uri": true,
	"client_id": true, "response_type": true, "resource": true, "scope": true,
}

// ValidateLoopbackRedirect accepts only http URLs on 127.0.0.1, localhost
// or [::1] (any port, no fragment, no credentials). Anything else could
// send an authorization code to another host.
func ValidateLoopbackRedirect(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return errors.New("not a URL")
	}
	if u.Scheme != "http" {
		return errors.New("must use http (loopback)")
	}
	if u.User != nil || u.Fragment != "" || u.RawFragment != "" || strings.Contains(raw, "#") {
		return errors.New("must not contain credentials or a fragment")
	}
	switch strings.ToLower(u.Hostname()) {
	case "127.0.0.1", "localhost", "::1":
	default:
		return errors.New("host must be 127.0.0.1, localhost or [::1]")
	}
	return nil
}

func encodeParams(p map[string]string) string {
	if len(p) == 0 {
		return ""
	}
	b, _ := json.Marshal(p)
	return string(b)
}

// encodeList stores a list of strings as a JSON array, or "" when empty.
func encodeList(l []string) string {
	if len(l) == 0 {
		return ""
	}
	b, _ := json.Marshal(l)
	return string(b)
}

// sealedServer holds the sealed column values of a server.
type sealedServer struct {
	bearer, headers, clientSecret any
}

func (s *Store) sealServer(sv *Server) (sealedServer, error) {
	var out sealedServer
	var err error
	if out.bearer, err = s.sealString(sv.StaticBearer); err != nil {
		return out, err
	}
	if len(sv.StaticHeaders) > 0 {
		raw, err := json.Marshal(sv.StaticHeaders)
		if err != nil {
			return out, err
		}
		if out.headers, err = s.box.Seal(raw); err != nil {
			return out, err
		}
	}
	if out.clientSecret, err = s.sealString(sv.OAuthClientSecret); err != nil {
		return out, err
	}
	return out, nil
}

// CreateServer inserts sv and sets its ID and timestamps.
func (s *Store) CreateServer(ctx context.Context, sv *Server) error {
	if err := sv.validate(); err != nil {
		return err
	}
	sealed, err := s.sealServer(sv)
	if err != nil {
		return err
	}
	ts := now()
	res, err := s.db.ExecContext(ctx, `INSERT INTO servers
		(name, url, transport, auth_mode, static_bearer_enc, static_headers_enc,
		 oauth_client_id, oauth_client_secret_enc, oauth_scopes, enabled, created_at, updated_at,
		 oauth_redirect_uri, oauth_authorize_params, tool_timeout,
		 tools_allow, tools_deny, redact_results, redact_keys, block_kind, kind_except, oauth_allow_private)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		sv.Name, sv.URL, sv.Transport, sv.AuthMode, sealed.bearer, sealed.headers,
		sv.OAuthClientID, sealed.clientSecret, sv.OAuthScopes, sv.Enabled, ts, ts,
		sv.OAuthRedirectURI, encodeParams(sv.OAuthAuthorizeParams), sv.ToolTimeout,
		encodeList(sv.ToolsAllow), encodeList(sv.ToolsDeny), sv.RedactResults, encodeList(sv.RedactKeys),
		sv.BlockKind, encodeList(sv.KindExcept), sv.OAuthAllowPrivate)
	if err != nil {
		return mapErr(err)
	}
	if sv.ID, err = res.LastInsertId(); err != nil {
		return err
	}
	sv.CreatedAt, sv.UpdatedAt = fromUnix(ts), fromUnix(ts)
	return nil
}

// UpdateServer writes every field of sv to the row with sv.ID and bumps
// UpdatedAt.
func (s *Store) UpdateServer(ctx context.Context, sv *Server) error {
	if err := sv.validate(); err != nil {
		return err
	}
	sealed, err := s.sealServer(sv)
	if err != nil {
		return err
	}
	ts := now()
	err = affected(s.db.ExecContext(ctx, `UPDATE servers SET
		name = ?, url = ?, transport = ?, auth_mode = ?, static_bearer_enc = ?, static_headers_enc = ?,
		oauth_client_id = ?, oauth_client_secret_enc = ?, oauth_scopes = ?, enabled = ?, updated_at = ?,
		oauth_redirect_uri = ?, oauth_authorize_params = ?, tool_timeout = ?,
		tools_allow = ?, tools_deny = ?, redact_results = ?, redact_keys = ?, block_kind = ?, kind_except = ?, oauth_allow_private = ?
		WHERE id = ?`,
		sv.Name, sv.URL, sv.Transport, sv.AuthMode, sealed.bearer, sealed.headers,
		sv.OAuthClientID, sealed.clientSecret, sv.OAuthScopes, sv.Enabled, ts,
		sv.OAuthRedirectURI, encodeParams(sv.OAuthAuthorizeParams), sv.ToolTimeout,
		encodeList(sv.ToolsAllow), encodeList(sv.ToolsDeny), sv.RedactResults, encodeList(sv.RedactKeys),
		sv.BlockKind, encodeList(sv.KindExcept), sv.OAuthAllowPrivate, sv.ID))
	if err != nil {
		return err
	}
	sv.UpdatedAt = fromUnix(ts)
	return nil
}

// SetKindLocked locks or unlocks a server's kind switch.
func (s *Store) SetKindLocked(ctx context.Context, serverID int64, locked bool) error {
	return affected(s.db.ExecContext(ctx, "UPDATE servers SET kind_locked = ? WHERE id = ?", locked, serverID))
}

// DeleteServer removes a server. Its namespace mappings and OAuth state are
// removed with it.
// Its access rules are removed too, in the same transaction.
func (s *Store) DeleteServer(ctx context.Context, id int64) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, "DELETE FROM access_rules WHERE server_id = ?", id); err != nil {
		return err
	}
	if err := affected(tx.ExecContext(ctx, "DELETE FROM servers WHERE id = ?", id)); err != nil {
		return err
	}
	return tx.Commit()
}

const serverColumns = `s.id, s.name, s.url, s.transport, s.auth_mode, s.static_bearer_enc,
	s.static_headers_enc, s.oauth_client_id, s.oauth_client_secret_enc, s.oauth_scopes,
	s.enabled, s.created_at, s.updated_at, s.oauth_redirect_uri, s.oauth_authorize_params, s.tool_timeout,
	s.tools_allow, s.tools_deny, s.redact_results, s.redact_keys, s.block_kind, s.kind_except, s.kind_locked, s.oauth_allow_private`

// GetServer returns the server with the given ID.
func (s *Store) GetServer(ctx context.Context, id int64) (*Server, error) {
	return s.withRules(ctx)(s.scanServer(s.db.QueryRowContext(ctx,
		"SELECT "+serverColumns+" FROM servers s WHERE s.id = ?", id)))
}

// withRules returns a function that attaches the rules to a server just
// read, passing errors through.
func (s *Store) withRules(ctx context.Context) func(*Server, error) (*Server, error) {
	return func(sv *Server, err error) (*Server, error) {
		if err != nil {
			return nil, err
		}
		if err := s.attachRules(ctx, []*Server{sv}); err != nil {
			return nil, err
		}
		return sv, nil
	}
}

// GetServerByName returns the server with the given name.
func (s *Store) GetServerByName(ctx context.Context, name string) (*Server, error) {
	return s.withRules(ctx)(s.scanServer(s.db.QueryRowContext(ctx,
		"SELECT "+serverColumns+" FROM servers s WHERE s.name = ?", name)))
}

// ListServers returns every server ordered by name.
func (s *Store) ListServers(ctx context.Context) ([]*Server, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT "+serverColumns+" FROM servers s ORDER BY s.name")
	if err != nil {
		return nil, err
	}
	return s.scanServers(ctx, rows)
}

type rowScanner interface {
	Scan(dest ...any) error
}

func (s *Store) scanServer(row rowScanner) (*Server, error) {
	var (
		sv                            Server
		bearer, headers, clientSecret []byte
		created, updated              int64
		params                        string
		allow, deny, redactKeys       string
		kindExcept                    string
	)
	err := row.Scan(&sv.ID, &sv.Name, &sv.URL, &sv.Transport, &sv.AuthMode, &bearer,
		&headers, &sv.OAuthClientID, &clientSecret, &sv.OAuthScopes,
		&sv.Enabled, &created, &updated, &sv.OAuthRedirectURI, &params, &sv.ToolTimeout,
		&allow, &deny, &sv.RedactResults, &redactKeys, &sv.BlockKind, &kindExcept, &sv.KindLocked, &sv.OAuthAllowPrivate)
	if err != nil {
		return nil, mapErr(err)
	}
	if params != "" {
		if err := json.Unmarshal([]byte(params), &sv.OAuthAuthorizeParams); err != nil {
			return nil, fmt.Errorf("server %d oauth_authorize_params: %w", sv.ID, err)
		}
	}
	for _, f := range []struct {
		col  string
		text string
		dst  *[]string
	}{{"tools_allow", allow, &sv.ToolsAllow}, {"tools_deny", deny, &sv.ToolsDeny}, {"redact_keys", redactKeys, &sv.RedactKeys},
		{"kind_except", kindExcept, &sv.KindExcept}} {
		if f.text == "" {
			continue
		}
		if err := json.Unmarshal([]byte(f.text), f.dst); err != nil {
			// One corrupt column must not break listing every server. The
			// filter fails closed (a pattern validation refuses hides
			// every tool); corrupt extra keys leave the built-ins.
			*f.dst = nil
			if f.col != "redact_keys" {
				*f.dst = []string{CorruptToolPattern}
			}
		}
	}
	sv.CreatedAt, sv.UpdatedAt = fromUnix(created), fromUnix(updated)
	if sv.StaticBearer, err = s.openString(bearer); err != nil {
		return nil, fmt.Errorf("server %d static_bearer: %w", sv.ID, err)
	}
	if headers != nil {
		raw, err := s.box.Open(headers)
		if err != nil {
			return nil, fmt.Errorf("server %d static_headers: %w", sv.ID, err)
		}
		if err := json.Unmarshal(raw, &sv.StaticHeaders); err != nil {
			return nil, fmt.Errorf("server %d static_headers: decode: %w", sv.ID, err)
		}
	}
	if sv.OAuthClientSecret, err = s.openString(clientSecret); err != nil {
		return nil, fmt.Errorf("server %d oauth_client_secret: %w", sv.ID, err)
	}
	return &sv, nil
}

func (s *Store) scanServers(ctx context.Context, rows *sql.Rows) ([]*Server, error) {
	out, err := func() ([]*Server, error) {
		defer rows.Close()
		var out []*Server
		for rows.Next() {
			sv, err := s.scanServer(rows)
			if err != nil {
				return nil, err
			}
			out = append(out, sv)
		}
		return out, rows.Err()
	}()
	if err != nil {
		return nil, err
	}
	// After the rows are closed: the store may have a single connection.
	if err := s.attachRules(ctx, out); err != nil {
		return nil, err
	}
	return out, nil
}
