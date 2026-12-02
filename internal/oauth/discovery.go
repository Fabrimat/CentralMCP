package oauth

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/oauthex"
)

// discovery is what Start learns about a server's authorization.
type discovery struct {
	Issuer                  string   `json:"issuer"`
	AuthorizationEndpoint   string   `json:"authorization_endpoint"`
	TokenEndpoint           string   `json:"token_endpoint"`
	RegistrationEndpoint    string   `json:"registration_endpoint,omitempty"`
	IssParameterSupported   bool     `json:"iss_parameter_supported,omitempty"`
	ScopesSupported         []string `json:"scopes_supported,omitempty"`
	ResourceScopesSupported []string `json:"resource_scopes_supported,omitempty"`
	TokenAuthMethods        []string `json:"token_auth_methods,omitempty"`
	// ResourceIndicator is the resource of the protected resource metadata,
	// empty when none was found. It is never derived from the server URL.
	ResourceIndicator string `json:"resource_indicator,omitempty"`
	// ClientIDMetadataSupported: the provider accepts a client ID that is
	// the URL of a client metadata document.
	ClientIDMetadataSupported bool `json:"client_id_metadata_document_supported,omitempty"`
}

// discover finds the authorization server of an MCP server: from the
// protected resource metadata (RFC 9728) advertised in a 401 challenge or at
// the well-known locations, falling back to the server's own origin as the
// issuer, then reads the authorization server metadata (RFC 8414 or OIDC).
func (m *Manager) discover(ctx context.Context, serverURL string) (*discovery, error) {
	su, err := url.Parse(serverURL)
	if err != nil {
		return nil, err
	}
	origin := su.Scheme + "://" + su.Host

	var prm *oauthex.ProtectedResourceMetadata
	for _, metaURL := range m.prmCandidates(ctx, su) {
		p, err := oauthex.GetProtectedResourceMetadata(ctx, metaURL, serverURL, m.client(ctx))
		if err == nil && p != nil && len(p.AuthorizationServers) > 0 {
			prm = p
			break
		}
		m.log.Debug("no protected resource metadata", "url", metaURL, "err", err)
	}

	issuer := origin
	d := &discovery{}
	if prm != nil {
		issuer = prm.AuthorizationServers[0]
		d.ResourceScopesSupported = prm.ScopesSupported
		d.ResourceIndicator = prm.Resource
	}
	asm, err := auth.GetAuthServerMetadata(ctx, issuer, m.client(ctx))
	if err != nil {
		return nil, fmt.Errorf("authorization server metadata of %s: %w", issuer, err)
	}
	if asm == nil {
		return nil, fmt.Errorf("no authorization server metadata found for %s", issuer)
	}
	d.Issuer = asm.Issuer
	d.AuthorizationEndpoint = asm.AuthorizationEndpoint
	d.TokenEndpoint = asm.TokenEndpoint
	d.RegistrationEndpoint = asm.RegistrationEndpoint
	d.IssParameterSupported = asm.AuthorizationResponseIssParameterSupported
	d.ScopesSupported = asm.ScopesSupported
	d.TokenAuthMethods = asm.TokenEndpointAuthMethodsSupported
	d.ClientIDMetadataSupported = asm.ClientIDMetadataDocumentSupported

	if len(asm.CodeChallengeMethodsSupported) > 0 && !contains(asm.CodeChallengeMethodsSupported, "S256") {
		return nil, errors.New("the authorization server does not support PKCE with S256")
	}
	// An https server must not have its tokens sent over plain http.
	if su.Scheme == "https" {
		for _, e := range []string{d.AuthorizationEndpoint, d.TokenEndpoint, d.RegistrationEndpoint} {
			if e != "" && !strings.HasPrefix(e, "https://") {
				return nil, fmt.Errorf("the authorization server advertises a non-https endpoint (%s)", e)
			}
		}
	}
	if d.AuthorizationEndpoint == "" || d.TokenEndpoint == "" {
		return nil, errors.New("the authorization server metadata lacks the authorization or token endpoint")
	}
	return d, nil
}

// prmCandidates lists where the protected resource metadata may be: the
// resource_metadata of an unauthenticated request's 401 challenge first,
// then the RFC 9728 well-known paths.
func (m *Manager) prmCandidates(ctx context.Context, su *url.URL) []string {
	var out []string
	if u := m.challengeMetadataURL(ctx, su.String()); u != "" {
		// Only follow a metadata URL on the server's own origin.
		if mu, err := url.Parse(u); err == nil && mu.Scheme == su.Scheme && strings.EqualFold(mu.Host, su.Host) {
			out = append(out, u)
		}
	}
	base := su.Scheme + "://" + su.Host + "/.well-known/oauth-protected-resource"
	if p := strings.TrimRight(su.Path, "/"); p != "" {
		out = append(out, base+p)
	}
	return append(out, base)
}

func (m *Manager) challengeMetadataURL(ctx context.Context, serverURL string) string {
	body := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"centralmcp","version":"discovery"}}}`
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, serverURL, bytes.NewReader([]byte(body)))
	if err != nil {
		return ""
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	resp, err := m.client(req.Context()).Do(req)
	if err != nil {
		return ""
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		return ""
	}
	challenges, err := oauthex.ParseWWWAuthenticate(resp.Header.Values("WWW-Authenticate"))
	if err != nil {
		return ""
	}
	for _, c := range challenges {
		if strings.EqualFold(c.Scheme, "bearer") {
			if u := c.Params["resource_metadata"]; u != "" {
				return u
			}
		}
	}
	return ""
}

func contains(list []string, v string) bool {
	for _, s := range list {
		if s == v {
			return true
		}
	}
	return false
}
