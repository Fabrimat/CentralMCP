package control

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/Fabrimat/CentralMCP/internal/oauth"
	"github.com/Fabrimat/CentralMCP/internal/store"
	"github.com/Fabrimat/CentralMCP/internal/upstream"
)

// ServerInput describes a change to a server. Plain fields that are nil keep
// the stored value. Secrets are write-only: a non-empty value sets the
// secret, the Clear flag removes it (and wins over a value), and leaving both
// out keeps what is stored.
type ServerInput struct {
	Name             *string
	URL              *string
	Transport        *store.Transport
	AuthMode         *store.AuthMode
	Enabled          *bool
	OAuthClientID    *string
	OAuthScopes      *string
	OAuthRedirectURI *string
	// OAuthAllowPrivate switches the server's opt-in to private and tailnet
	// addresses for its OAuth flows, when non-nil.
	OAuthAllowPrivate *bool
	// ToolTimeout is the per-call timeout in seconds; 0 means none.
	ToolTimeout *int
	// OAuthAuthorizeParams replaces the stored parameters when non-nil; an
	// empty map removes them.
	OAuthAuthorizeParams map[string]string
	// ToolsAllow and ToolsDeny replace the tool filter lists when non-nil;
	// an empty list removes the list.
	ToolsAllow []string
	ToolsDeny  []string
	// RedactResults switches the redaction of sensitive keys in tool
	// results; RedactKeys replaces the extra key names when non-nil.
	RedactResults *bool
	RedactKeys    []string
	// BlockKind sets the kind switch when non-nil; KindExcept replaces its
	// exceptions when non-nil.
	BlockKind  *store.BlockKind
	KindExcept []string

	StaticBearer      string
	ClearBearer       bool
	StaticHeaders     map[string]string
	ClearHeaders      bool
	OAuthClientSecret string
	ClearClientSecret bool
}

var paramNameRE = regexp.MustCompile(`^[A-Za-z0-9_.:-]+$`)

func hasControl(s string) bool { return store.HasControl(s) }

// ValidateHeaders checks static headers with store.CheckHeader: no control
// characters, valid names, none of the headers the gateway sets itself.
func ValidateHeaders(h map[string]string) error {
	for name, value := range h {
		if err := store.CheckHeader(name, value); err != nil {
			return invalidf(err.Error())
		}
	}
	return nil
}

// ValidateParams checks extra authorize parameters.
func ValidateParams(p map[string]string) error {
	for name, value := range p {
		if hasControl(name) || hasControl(value) {
			return invalidf("Authorize parameters cannot contain line breaks or control characters.")
		}
		if !paramNameRE.MatchString(name) {
			return invalidf(fmt.Sprintf("The authorize parameter name %q is not valid.", name))
		}
		if store.ReservedAuthorizeParams[name] {
			return invalidf(fmt.Sprintf("The %s parameter is set by the gateway and cannot be overridden.", name))
		}
	}
	return nil
}

// ParseParamLines reads extra authorize parameters, one Name=value per line.
func ParseParamLines(text string) (map[string]string, error) {
	out := map[string]string{}
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		name, value, ok := strings.Cut(line, "=")
		name, value = strings.TrimSpace(name), strings.TrimSpace(value)
		if !ok || !paramNameRE.MatchString(name) {
			return nil, invalidf("Each authorize parameter must be on its own line as Name=value.")
		}
		if store.ReservedAuthorizeParams[name] {
			return nil, invalidf(fmt.Sprintf("The %s parameter is set by the gateway and cannot be overridden.", name))
		}
		if _, dup := out[name]; dup {
			return nil, invalidf(fmt.Sprintf("The %s parameter is listed twice.", name))
		}
		out[name] = value
	}
	return out, nil
}

// FormatParams renders parameters as sorted Name=value lines.
func FormatParams(p map[string]string) string {
	names := make([]string, 0, len(p))
	for n := range p {
		names = append(names, n)
	}
	sort.Strings(names)
	lines := make([]string, 0, len(names))
	for _, n := range names {
		lines = append(lines, n+"="+p[n])
	}
	return strings.Join(lines, "\n")
}

// ParseListLines reads a list, one entry per line. Blank lines are skipped
// and each entry is trimmed; the result is never nil.
func ParseListLines(text string) []string {
	out := []string{}
	for _, line := range strings.Split(text, "\n") {
		if line = strings.TrimSpace(line); line != "" {
			out = append(out, line)
		}
	}
	return out
}

// ParseHeaderLines reads static headers, one Name: value per line.
func ParseHeaderLines(text string) (map[string]string, error) {
	out := map[string]string{}
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		name, value, ok := strings.Cut(line, ":")
		name, value = strings.TrimSpace(name), strings.TrimSpace(value)
		if !ok || !store.HeaderNameRE.MatchString(name) {
			return nil, invalidf("Each header must be on its own line as Name: value.")
		}
		if err := ValidateHeaders(map[string]string{name: value}); err != nil {
			return nil, err
		}
		out[name] = value
	}
	return out, nil
}

// ApplyServer returns a copy of base changed by in. It never touches base.
// Secrets of an auth mode the server no longer uses are dropped, so none are
// kept around unused. The copy is returned even with an error, so a form can
// show what was typed.
func ApplyServer(base *store.Server, in ServerInput) (*store.Server, error) {
	sv := *base
	if in.Name != nil {
		sv.Name = strings.TrimSpace(*in.Name)
	}
	if in.URL != nil {
		sv.URL = strings.TrimSpace(*in.URL)
	}
	if in.Transport != nil {
		sv.Transport = *in.Transport
	}
	if in.AuthMode != nil {
		sv.AuthMode = *in.AuthMode
	}
	if in.Enabled != nil {
		sv.Enabled = *in.Enabled
	}
	if in.OAuthClientID != nil {
		sv.OAuthClientID = strings.TrimSpace(*in.OAuthClientID)
	}
	if in.OAuthScopes != nil {
		sv.OAuthScopes = strings.TrimSpace(*in.OAuthScopes)
	}
	if in.OAuthAllowPrivate != nil {
		sv.OAuthAllowPrivate = *in.OAuthAllowPrivate
	}
	if in.OAuthRedirectURI != nil {
		sv.OAuthRedirectURI = strings.TrimSpace(*in.OAuthRedirectURI)
	}
	if in.ToolTimeout != nil {
		sv.ToolTimeout = *in.ToolTimeout
	}
	if in.ToolsAllow != nil {
		sv.ToolsAllow = cleanList(in.ToolsAllow)
	}
	if in.ToolsDeny != nil {
		sv.ToolsDeny = cleanList(in.ToolsDeny)
	}
	if in.BlockKind != nil {
		sv.BlockKind = *in.BlockKind
	}
	if in.KindExcept != nil {
		sv.KindExcept = cleanList(in.KindExcept)
	}
	if in.RedactResults != nil {
		sv.RedactResults = *in.RedactResults
	}
	if in.RedactKeys != nil {
		sv.RedactKeys = cleanList(in.RedactKeys)
	}
	if in.OAuthAuthorizeParams != nil {
		if err := ValidateParams(in.OAuthAuthorizeParams); err != nil {
			return &sv, err
		}
		sv.OAuthAuthorizeParams = nil
		if len(in.OAuthAuthorizeParams) > 0 {
			sv.OAuthAuthorizeParams = copyMap(in.OAuthAuthorizeParams)
		}
	}

	switch {
	case in.ClearBearer:
		sv.StaticBearer = ""
	case strings.TrimSpace(in.StaticBearer) != "":
		sv.StaticBearer = strings.TrimSpace(in.StaticBearer)
	}
	switch {
	case in.ClearHeaders:
		sv.StaticHeaders = nil
	case len(in.StaticHeaders) > 0:
		if err := ValidateHeaders(in.StaticHeaders); err != nil {
			return &sv, err
		}
		sv.StaticHeaders = copyMap(in.StaticHeaders)
	}
	switch {
	case in.ClearClientSecret:
		sv.OAuthClientSecret = ""
	case strings.TrimSpace(in.OAuthClientSecret) != "":
		sv.OAuthClientSecret = strings.TrimSpace(in.OAuthClientSecret)
	}

	if sv.AuthMode != store.AuthStatic {
		sv.StaticBearer, sv.StaticHeaders = "", nil
	}
	if sv.AuthMode != store.AuthOAuth {
		sv.OAuthClientSecret = ""
	}
	if base.ID != 0 && originOf(base.URL) != originOf(sv.URL) {
		// Secrets are sent to the server's own origin only. A moved server
		// would send the stored ones to a new host.
		kept := (sv.StaticBearer != "" && in.ClearBearer == false && strings.TrimSpace(in.StaticBearer) == "") ||
			(len(sv.StaticHeaders) > 0 && !in.ClearHeaders && len(in.StaticHeaders) == 0) ||
			(sv.OAuthClientSecret != "" && !in.ClearClientSecret && strings.TrimSpace(in.OAuthClientSecret) == "")
		if kept {
			return &sv, invalidf("Moving a server to another host requires re-entering or clearing its secrets (bearer token, static headers, client secret).")
		}
	}
	if sv.AuthMode == store.AuthStatic && sv.StaticBearer == "" && len(sv.StaticHeaders) == 0 {
		return &sv, invalidf("Static auth needs a bearer token or at least one header.")
	}
	return &sv, nil
}

// originOf is the scheme and host (with port) of a URL, lowercased.
func originOf(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	return strings.ToLower(u.Scheme + "://" + u.Host)
}

// cleanList returns a copy of l with each entry trimmed, nil when empty.
// Validation of the entries is the store's.
func cleanList(l []string) []string {
	if len(l) == 0 {
		return nil
	}
	out := make([]string, len(l))
	for i, e := range l {
		out[i] = strings.TrimSpace(e)
	}
	return out
}

func copyMap(m map[string]string) map[string]string {
	out := make(map[string]string, len(m))
	for k, v := range m {
		out[k] = strings.TrimSpace(v)
	}
	return out
}

// CreateServer stores a new server and reloads the gateway. The attempted
// server is returned with an error too, once the input was understood.
func (s *Service) CreateServer(ctx context.Context, in ServerInput) (*store.Server, error) {
	sv, err := ApplyServer(&store.Server{RedactResults: true}, in)
	if err != nil {
		return sv, err
	}
	if err := s.guardServerCreate(ctx, sv); err != nil {
		return sv, err
	}
	if err := s.Store.CreateServer(ctx, sv); err != nil {
		return sv, fromStore(err)
	}
	return sv, s.reload(ctx)
}

// UpdateServer merges in into the stored server id and reloads the gateway.
// It returns the stored row as it was before as well, for the caller's
// error views. OAuth tokens belong to one URL and one client: they are
// dropped when either changes, or when the server stops using OAuth.
func (s *Service) UpdateServer(ctx context.Context, id int64, in ServerInput) (updated, existing *store.Server, err error) {
	existing, err = s.Store.GetServer(ctx, id)
	if err != nil {
		return nil, nil, fromStore(err)
	}
	updated, err = ApplyServer(existing, in)
	if err != nil {
		return updated, existing, err
	}
	if err := s.guardServerUpdate(ctx, existing, updated); err != nil {
		return updated, existing, err
	}
	if err := s.Store.UpdateServer(ctx, updated); err != nil {
		return updated, existing, fromStore(err)
	}
	if s.OAuth != nil && existing.AuthMode == store.AuthOAuth &&
		(updated.AuthMode != store.AuthOAuth || updated.URL != existing.URL ||
			updated.OAuthClientID != existing.OAuthClientID || updated.OAuthClientSecret != existing.OAuthClientSecret) {
		if err := s.OAuth.Disconnect(ctx, updated.ID); err != nil {
			s.log().Error("removing oauth credentials after an edit", "server", updated.Name, "err", upstream.RedactURLs(err.Error()))
		}
	}
	return updated, existing, s.reload(ctx)
}

// SetServerEnabled switches a server on or off.
func (s *Service) SetServerEnabled(ctx context.Context, id int64, enabled bool) (*store.Server, error) {
	sv, _, err := s.UpdateServer(ctx, id, ServerInput{Enabled: &enabled})
	return sv, err
}

// DeleteServer removes a server and, first, its OAuth tokens.
func (s *Service) DeleteServer(ctx context.Context, id int64) error {
	sv, err := s.Store.GetServer(ctx, id)
	if err != nil {
		return fromStore(err)
	}
	if hasLocks(sv) {
		// Deleting would drop the locked rules with the server, and a new
		// server under the same name would start without them.
		if err := s.needHuman("deleting server "+sv.Name, "It has locked rules."); err != nil {
			return err
		}
	}
	if err := s.guardPermission(ctx, "deleting server "+sv.Name); err != nil {
		return err
	}
	if s.OAuth != nil && sv.AuthMode == store.AuthOAuth {
		// Also clears the in-memory copy of its tokens.
		_ = s.OAuth.Disconnect(ctx, sv.ID)
	}
	if err := s.Store.DeleteServer(ctx, sv.ID); err != nil {
		return fromStore(err)
	}
	return s.reload(ctx)
}

// CheckTimeout bounds CheckServer.
const CheckTimeout = 20 * time.Second

// CheckServer connects a server now and returns its tools, so a new
// configuration can be tried without waiting for a client to use it. The
// error text is redacted.
func (s *Service) CheckServer(ctx context.Context, id int64) ([]*mcp.Tool, error) {
	ctx, cancel := context.WithTimeout(ctx, CheckTimeout)
	defer cancel()
	tools, err := s.Upstreams.Tools(ctx, id)
	if err != nil {
		return nil, &Error{Kind: KindInternal, Msg: upstream.RedactURLs(err.Error()), Err: err}
	}
	return tools, nil
}

// ReconnectServer closes a server's session and connects again.
func (s *Service) ReconnectServer(ctx context.Context, id int64) error {
	if _, err := s.Store.GetServer(ctx, id); err != nil {
		return fromStore(err)
	}
	s.Upstreams.Restart(id)
	return nil
}

// CallTimeout bounds CallTool.
const CallTimeout = 30 * time.Second

// CallTool calls a tool of a server through the pool. A tool that answers
// with an error is a result, not a failure of the call.
func (s *Service) CallTool(ctx context.Context, id int64, tool string, args map[string]any) (*mcp.CallToolResult, error) {
	ctx, cancel := context.WithTimeout(ctx, CallTimeout)
	defer cancel()
	res, err := s.Upstreams.CallTool(ctx, id, &mcp.CallToolParams{Name: tool, Arguments: args})
	if err != nil {
		return nil, &Error{Kind: KindInternal, Msg: upstream.RedactURLs(err.Error()), Err: err}
	}
	return res, nil
}

// ServerByName returns a stored server.
func (s *Service) ServerByName(ctx context.Context, name string) (*store.Server, error) {
	sv, err := s.Store.GetServerByName(ctx, name)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, &Error{Kind: KindNotFound, Msg: fmt.Sprintf("No server named %q.", name), Err: err}
		}
		return nil, fromStore(err)
	}
	return sv, nil
}

// ServerIDs resolves server names to IDs, in order.
func (s *Service) ServerIDs(ctx context.Context, names []string) ([]int64, error) {
	ids := make([]int64, 0, len(names))
	for _, n := range names {
		sv, err := s.ServerByName(ctx, n)
		if err != nil {
			return nil, err
		}
		ids = append(ids, sv.ID)
	}
	return ids, nil
}

// OAuthStatus reports the connection of an oauth server; the second result
// is false when OAuth is not available.
func (s *Service) OAuthStatus(ctx context.Context, sv *store.Server) (oauth.Status, bool) {
	if s.OAuth == nil || sv.AuthMode != store.AuthOAuth {
		return oauth.Status{}, false
	}
	return s.OAuth.Status(ctx, sv), true
}

// OAuthTimeout bounds the OAuth calls that talk to a provider.
const OAuthTimeout = 30 * time.Second

func (s *Service) oauthServer(ctx context.Context, id int64) (*store.Server, error) {
	if s.OAuth == nil {
		return nil, &Error{Kind: KindUnsupported, Msg: "OAuth is not available."}
	}
	sv, err := s.Store.GetServer(ctx, id)
	if err != nil {
		return nil, fromStore(err)
	}
	return sv, nil
}

// OAuthStart begins an authorization. The error text is redacted.
func (s *Service) OAuthStart(ctx context.Context, id int64) (*oauth.StartResult, error) {
	sv, err := s.oauthServer(ctx, id)
	if err != nil {
		return nil, err
	}
	if sv.AuthMode != store.AuthOAuth {
		return nil, invalidf(oauth.ErrNotOAuth.Error())
	}
	ctx, cancel := context.WithTimeout(ctx, OAuthTimeout)
	defer cancel()
	res, err := s.OAuth.Start(ctx, id)
	if err != nil {
		return nil, &Error{Kind: KindInvalid, Msg: upstream.RedactURLs(err.Error()), Err: err}
	}
	return res, nil
}

// OAuthCompleteManual finishes a loopback authorization from the address the
// admin pasted. The address carries the authorization code: it is never
// logged or returned, not even in an error. Only errors that are about the
// attempt (not the provider's or the system's) are KindInvalid with a
// message; the rest are KindInternal with no detail.
func (s *Service) OAuthCompleteManual(ctx context.Context, id int64, pasted string) error {
	sv, err := s.oauthServer(ctx, id)
	if err != nil {
		return err
	}
	if sv.AuthMode != store.AuthOAuth {
		return invalidf(oauth.ErrNotOAuth.Error())
	}
	ctx, cancel := context.WithTimeout(ctx, OAuthTimeout)
	defer cancel()
	err = s.OAuth.CompleteManual(ctx, id, pasted)
	if err == nil {
		return nil
	}
	var ce *oauth.CallbackError
	if errors.As(err, &ce) || errors.Is(err, oauth.ErrInvalidState) || errors.Is(err, oauth.ErrNotOAuth) {
		return &Error{Kind: KindInvalid, Msg: upstream.RedactURLs(err.Error())}
	}
	s.log().Error("completing an oauth authorization", "server", sv.Name, "err", upstream.RedactURLs(err.Error()))
	return &Error{Kind: KindInternal, Msg: "Could not complete the authorization."}
}

// OAuthDisconnect removes a server's tokens and pending attempts.
func (s *Service) OAuthDisconnect(ctx context.Context, id int64) error {
	sv, err := s.oauthServer(ctx, id)
	if err != nil {
		return err
	}
	if err := s.OAuth.Disconnect(ctx, sv.ID); err != nil {
		return &Error{Kind: KindInternal, Msg: "Could not disconnect.", Err: err}
	}
	return nil
}
