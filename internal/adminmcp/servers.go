package adminmcp

import (
	"context"
	"fmt"

	"github.com/Fabrimat/CentralMCP/internal/control"
	"github.com/Fabrimat/CentralMCP/internal/store"
)

type createServerIn struct {
	Name                 string            `json:"name" jsonschema:"server name: letters, digits, single '-' or '_', at most 64 characters. Tools are exposed as <name>__<tool>"`
	URL                  string            `json:"url" jsonschema:"absolute http(s) URL of the upstream MCP endpoint, without user:password"`
	AuthMode             string            `json:"auth_mode" jsonschema:"none, static (bearer token and/or headers) or oauth"`
	Transport            string            `json:"transport,omitempty" jsonschema:"streamable_http (default) or sse"`
	Enabled              *bool             `json:"enabled,omitempty" jsonschema:"default true"`
	StaticBearer         string            `json:"static_bearer,omitempty" jsonschema:"static auth: bearer token (write-only)"`
	StaticHeaders        map[string]string `json:"static_headers,omitempty" jsonschema:"static auth: extra request headers, name to value (write-only; reserved transport headers are refused)"`
	OAuthClientID        string            `json:"oauth_client_id,omitempty" jsonschema:"oauth: client ID, for providers without dynamic registration"`
	OAuthClientSecret    string            `json:"oauth_client_secret,omitempty" jsonschema:"oauth: client secret (write-only)"`
	OAuthScopes          string            `json:"oauth_scopes,omitempty" jsonschema:"oauth: space separated scopes"`
	OAuthRedirectURI     string            `json:"oauth_redirect_uri,omitempty" jsonschema:"oauth: loopback redirect URI (http on 127.0.0.1, localhost or [::1]) for providers that accept only those"`
	OAuthAllowPrivate    bool              `json:"oauth_allow_private,omitempty" jsonschema:"oauth: let discovery, registration and token requests reach private and tailnet addresses (a self-hosted authorization server). Default false"`
	OAuthAuthorizeParams map[string]string `json:"oauth_authorize_params,omitempty" jsonschema:"oauth: extra authorization request parameters, for example prompt=consent"`
	ToolTimeout          *int              `json:"tool_timeout_seconds,omitempty" jsonschema:"seconds a tool call may go without an answer or a progress notification before it fails (default 0, no timeout)"`
	ToolsAllow           []string          `json:"tools_allow,omitempty" jsonschema:"glob patterns (* matches any run of characters including slashes, ? any one character, all else literal) over upstream tool names; only matching tools are exposed. Empty or omitted allows every tool. Example: [\"list_*\", \"get_*\", \"track_task\"]"`
	ToolsDeny            []string          `json:"tools_deny,omitempty" jsonschema:"glob patterns over upstream tool names, applied after tools_allow: a matching tool is hidden from tool lists and search, and calls to it fail. Example: [\"get_me\"]"`
	BlockKind            string            `json:"block_kind,omitempty" jsonschema:"hide tools by their annotations: \"\" none, \"destructive\" or \"write\" (every tool not marked read-only). Annotations are upstream claims; tools without them count as writing"`
	KindExcept           []string          `json:"kind_except,omitempty" jsonschema:"globs the kind switch leaves alone"`
	RedactResults        *bool             `json:"redact_results,omitempty" jsonschema:"replace the values of sensitive keys (access_token, refresh_token, id_token, token, account_token, api_key, apikey, secret, client_secret, password, authorization, icalendar_feed, auth_token, oauth_token, session_token, bearer_token, private_key, x_api_key, access_key, secret_key, secret_access_key) in tool results, resource contents and prompt messages with [redacted] (default true)"`
	RedactKeys           []string          `json:"redact_keys,omitempty" jsonschema:"extra key names to redact besides the built-in ones; case and '-' versus '_' do not matter"`
}

type updateServerIn struct {
	Name                 string            `json:"name" jsonschema:"the server to change"`
	NewName              *string           `json:"new_name,omitempty" jsonschema:"rename the server"`
	URL                  *string           `json:"url,omitempty"`
	AuthMode             *string           `json:"auth_mode,omitempty" jsonschema:"none, static or oauth. Changing it drops the secrets of the mode left; leaving oauth, or changing the URL or client, drops the OAuth tokens"`
	Transport            *string           `json:"transport,omitempty" jsonschema:"streamable_http or sse"`
	Enabled              *bool             `json:"enabled,omitempty"`
	StaticBearer         string            `json:"static_bearer,omitempty" jsonschema:"set the bearer token (write-only). Omit to keep the stored one"`
	ClearStaticBearer    bool              `json:"clear_static_bearer,omitempty" jsonschema:"remove the stored bearer token"`
	StaticHeaders        map[string]string `json:"static_headers,omitempty" jsonschema:"replace the static headers (write-only). Omit to keep the stored ones"`
	ClearStaticHeaders   bool              `json:"clear_static_headers,omitempty" jsonschema:"remove the stored static headers"`
	OAuthClientID        *string           `json:"oauth_client_id,omitempty"`
	OAuthClientSecret    string            `json:"oauth_client_secret,omitempty" jsonschema:"set the client secret (write-only). Omit to keep the stored one"`
	ClearOAuthSecret     bool              `json:"clear_oauth_client_secret,omitempty" jsonschema:"remove the stored client secret"`
	OAuthScopes          *string           `json:"oauth_scopes,omitempty"`
	OAuthRedirectURI     *string           `json:"oauth_redirect_uri,omitempty" jsonschema:"loopback redirect URI; an empty string removes it"`
	OAuthAllowPrivate    *bool             `json:"oauth_allow_private,omitempty" jsonschema:"let the OAuth flows reach private and tailnet addresses. Omit to keep"`
	OAuthAuthorizeParams map[string]string `json:"oauth_authorize_params,omitempty" jsonschema:"replace the extra authorization parameters; an empty object removes them. Omit to keep them"`
	ToolTimeout          *int              `json:"tool_timeout_seconds,omitempty" jsonschema:"seconds a tool call may go without an answer or a progress notification before it fails; 0 removes the timeout. Omit to keep it"`
	ToolsAllow           []string          `json:"tools_allow,omitempty" jsonschema:"replace the allowed tool patterns (globs over upstream tool names (* any run, ? one character); empty allows every tool); an empty array removes them. Omit to keep them"`
	ToolsDeny            []string          `json:"tools_deny,omitempty" jsonschema:"replace the denied tool patterns, applied after tools_allow; an empty array removes them. Omit to keep them"`
	BlockKind            *string           `json:"block_kind,omitempty" jsonschema:"hide tools by their annotations: \"\" none, \"destructive\" or \"write\" (every tool not marked read-only). Annotations are upstream claims; tools without them count as writing. Omit to keep"`
	KindExcept           []string          `json:"kind_except,omitempty" jsonschema:"replace the globs the kind switch leaves alone; an empty array removes them. Omit to keep them"`
	RedactResults        *bool             `json:"redact_results,omitempty" jsonschema:"switch the redaction of sensitive keys in tool results, resource contents and prompt messages. Omit to keep it"`
	RedactKeys           []string          `json:"redact_keys,omitempty" jsonschema:"replace the extra key names to redact; an empty array removes them. Omit to keep them"`
}

type serverOut struct {
	Server serverInfo   `json:"server"`
	Config serverConfig `json:"config"`
}

type setEnabledIn struct {
	Name    string `json:"name" jsonschema:"the server name"`
	Enabled bool   `json:"enabled"`
}

type deleteIn struct {
	Name    string `json:"name" jsonschema:"the server name"`
	Confirm bool   `json:"confirm" jsonschema:"must be true: the server, its OAuth tokens and its namespace memberships are removed"`
}

func (h *Handler) serverResult(ctx context.Context, sv *store.Server) serverOut {
	return serverOut{
		Server: h.serverInfo(ctx, sv, h.svc.Upstreams.HealthAll()[sv.ID]),
		Config: h.serverConfig(ctx, sv),
	}
}

func (h *Handler) registerServerTools() {
	tool(h, "create_server",
		"Add an upstream MCP server and connect to it. auth_mode is required. Secrets are write-only and never returned.",
		false, func(ctx context.Context, in createServerIn) (serverOut, string, error) {
			if in.AuthMode == "" {
				return serverOut{}, "", invalid("auth_mode is required: none, static or oauth.")
			}
			transport := store.Transport(in.Transport)
			if in.Transport == "" {
				transport = store.TransportStreamableHTTP
			}
			enabled := true
			if in.Enabled != nil {
				enabled = *in.Enabled
			}
			mode := store.AuthMode(in.AuthMode)
			if !mode.Valid() {
				return serverOut{}, "", invalid("auth_mode must be none, static or oauth.")
			}
			kind := store.BlockKind(in.BlockKind)
			sv, err := h.svc.CreateServer(ctx, control.ServerInput{
				BlockKind: &kind, KindExcept: in.KindExcept,
				Name: &in.Name, URL: &in.URL, Transport: &transport, AuthMode: &mode, Enabled: &enabled,
				OAuthClientID: &in.OAuthClientID, OAuthScopes: &in.OAuthScopes, OAuthRedirectURI: &in.OAuthRedirectURI, OAuthAllowPrivate: &in.OAuthAllowPrivate,
				OAuthAuthorizeParams: in.OAuthAuthorizeParams, ToolTimeout: in.ToolTimeout,
				ToolsAllow: in.ToolsAllow, ToolsDeny: in.ToolsDeny, RedactResults: in.RedactResults, RedactKeys: in.RedactKeys,
				StaticBearer: in.StaticBearer, StaticHeaders: in.StaticHeaders, OAuthClientSecret: in.OAuthClientSecret,
			})
			if err != nil {
				return serverOut{}, "", err
			}
			return h.serverResult(ctx, sv), fmt.Sprintf("Created %s.", sv.Name), nil
		})

	tool(h, "update_server",
		"Change a server. Only the fields you send change; secrets are write-only (send a value to set, the clear_ flag to remove, nothing to keep). The gateway applies the change at once.",
		false, func(ctx context.Context, in updateServerIn) (serverOut, string, error) {
			sv, err := h.svc.ServerByName(ctx, in.Name)
			if err != nil {
				return serverOut{}, "", err
			}
			ci := control.ServerInput{
				Name: in.NewName, URL: in.URL, Enabled: in.Enabled,
				OAuthClientID: in.OAuthClientID, OAuthScopes: in.OAuthScopes, OAuthRedirectURI: in.OAuthRedirectURI, OAuthAllowPrivate: in.OAuthAllowPrivate,
				OAuthAuthorizeParams: in.OAuthAuthorizeParams, ToolTimeout: in.ToolTimeout,
				ToolsAllow: in.ToolsAllow, ToolsDeny: in.ToolsDeny, RedactResults: in.RedactResults, RedactKeys: in.RedactKeys,
				StaticBearer: in.StaticBearer, ClearBearer: in.ClearStaticBearer,
				StaticHeaders: in.StaticHeaders, ClearHeaders: in.ClearStaticHeaders,
				OAuthClientSecret: in.OAuthClientSecret, ClearClientSecret: in.ClearOAuthSecret,
			}
			if in.BlockKind != nil {
				k := store.BlockKind(*in.BlockKind)
				ci.BlockKind = &k
				ci.KindExcept = in.KindExcept
			} else if in.KindExcept != nil {
				ci.KindExcept = in.KindExcept
			}
			if in.Transport != nil {
				t := store.Transport(*in.Transport)
				ci.Transport = &t
			}
			if in.AuthMode != nil {
				m := store.AuthMode(*in.AuthMode)
				ci.AuthMode = &m
			}
			updated, _, err := h.svc.UpdateServer(ctx, sv.ID, ci)
			if err != nil {
				return serverOut{}, "", err
			}
			return h.serverResult(ctx, updated), fmt.Sprintf("Updated %s.", updated.Name), nil
		})

	tool(h, "set_server_enabled",
		"Enable or disable a server. A disabled server is not connected and its tools disappear from namespaces.",
		false, func(ctx context.Context, in setEnabledIn) (serverOut, string, error) {
			sv, err := h.svc.ServerByName(ctx, in.Name)
			if err != nil {
				return serverOut{}, "", err
			}
			updated, err := h.svc.SetServerEnabled(ctx, sv.ID, in.Enabled)
			if err != nil {
				return serverOut{}, "", err
			}
			state := "disabled"
			if in.Enabled {
				state = "enabled"
			}
			return h.serverResult(ctx, updated), fmt.Sprintf("%s is %s.", updated.Name, state), nil
		})

	tool(h, "delete_server",
		"Delete a server, its OAuth tokens and its namespace memberships. Irreversible: confirm must be true.",
		false, func(ctx context.Context, in deleteIn) (ack, string, error) {
			sv, err := h.svc.ServerByName(ctx, in.Name)
			if err != nil {
				return ack{}, "", err
			}
			if !in.Confirm {
				return ack{}, "", invalid("Nothing was deleted: confirm must be true.")
			}
			if err := h.svc.DeleteServer(ctx, sv.ID); err != nil {
				return ack{}, "", err
			}
			return ack{OK: true, Message: "Deleted."}, fmt.Sprintf("Deleted %s.", sv.Name), nil
		})
}
