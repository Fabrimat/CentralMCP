// Package declare exports the gateway's configuration (servers, namespaces
// and their members, tool filters, tailnet identities) to a JSON file and
// applies such a file back, so the configuration can be reviewed, kept in a
// repository and rebuilt.
//
// Secrets are never in the file: bearer tokens, header values and OAuth
// client secrets are given by the name of an environment variable. Server
// URLs are too by default, since a URL can carry a key in its path. API keys,
// OAuth grants and admin keys are never exported and never touched by an
// apply, except that pruning a server or a namespace removes its own.
package declare

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"github.com/Fabrimat/CentralMCP/internal/store"
)

// Version is the format version this package reads and writes.
const Version = 1

// File is the configuration file.
type File struct {
	Version    int         `json:"version"`
	Servers    []Server    `json:"servers"`
	Namespaces []Namespace `json:"namespaces"`
	// PermissionsHumanOnly is the admin UI's "permissions are human-only"
	// setting. Export writes it; apply never changes it (only the admin UI
	// can) and reports a difference as skipped.
	PermissionsHumanOnly *bool `json:"permissions_human_only,omitempty"`
}

// Server is one upstream server. Fields that are absent keep what is stored
// (for a new server: the defaults); a list or map that is present replaces
// the stored one, an empty one clears it, and a secret reference that is
// present but empty ("") removes the secret. Export writes every field, so
// applying an export makes a store match it exactly.
type Server struct {
	Name string `json:"name"`
	// URL in the clear, or URLEnv: the name of an environment variable
	// that holds it. URLOrigin, when set, must match the scheme and host of
	// the URL; export writes it so a file stays readable.
	URL       string `json:"url,omitempty"`
	URLEnv    string `json:"url_env,omitempty"`
	URLOrigin string `json:"url_origin,omitempty"`

	Transport   *store.Transport `json:"transport,omitempty"`
	Auth        *store.AuthMode  `json:"auth,omitempty"`
	Enabled     *bool            `json:"enabled,omitempty"`
	ToolTimeout *int             `json:"tool_timeout,omitempty"`

	// BearerEnv and HeadersEnv name the environment variables of the
	// static secrets: header name to variable name. A variable that is not
	// set keeps the stored value.
	BearerEnv  *string            `json:"bearer_env,omitempty"`
	HeadersEnv *map[string]string `json:"headers_env,omitempty"`

	OAuth *OAuth `json:"oauth,omitempty"`

	ToolsAllow    *[]string `json:"tools_allow,omitempty"`
	ToolsDeny     *[]string `json:"tools_deny,omitempty"`
	RedactResults *bool     `json:"redact_results,omitempty"`
	RedactKeys    *[]string `json:"redact_keys,omitempty"`

	// BlockKind and KindExcept are the kind switch. KindLocked is its lock:
	// export writes it, apply never changes it and reports a difference.
	BlockKind  *store.BlockKind `json:"block_kind,omitempty"`
	KindExcept *[]string        `json:"kind_except,omitempty"`
	KindLocked *bool            `json:"kind_locked,omitempty"`

	// Rules, when present, replace the server's access rules: rules not in
	// the list are removed and new ones added. A rule is identified by its
	// target, pattern, conditions and namespace. Locked rules are never
	// removed, added or changed by an apply: those changes are reported as
	// skipped.
	Rules *[]Rule `json:"rules,omitempty"`
}

// Rule is one access rule of a server.
type Rule struct {
	Target     store.RuleTarget  `json:"target"`
	Pattern    string            `json:"pattern"`
	Conditions []store.Condition `json:"conditions,omitempty"`
	// Namespace is the slug of the namespace the rule applies in; empty
	// for every namespace.
	Namespace string `json:"namespace,omitempty"`
	Note      string `json:"note,omitempty"`
	// Locked is written by export; apply never changes it and reports a
	// difference as skipped. Absent: no opinion.
	Locked *bool `json:"locked,omitempty"`
}

// OAuth is the OAuth client of a server. Its grant is never in the file.
type OAuth struct {
	ClientID        *string            `json:"client_id,omitempty"`
	ClientSecretEnv *string            `json:"client_secret_env,omitempty"`
	Scopes          *string            `json:"scopes,omitempty"`
	RedirectURI     *string            `json:"redirect_uri,omitempty"`
	AuthorizeParams *map[string]string `json:"authorize_params,omitempty"`
	// AllowPrivate lets the OAuth flows reach private and tailnet
	// addresses.
	AllowPrivate *bool `json:"allow_private,omitempty"`
}

// Namespace is one namespace. Absent fields keep what is stored; Servers
// and TailnetIdentities, when present, replace the stored lists.
type Namespace struct {
	Slug                 string    `json:"slug"`
	Name                 *string   `json:"name,omitempty"`
	Description          *string   `json:"description,omitempty"`
	LazyTools            *bool     `json:"lazy_tools,omitempty"`
	KeepUnavailableTools *bool     `json:"keep_unavailable_tools,omitempty"`
	Servers              *[]string `json:"servers,omitempty"`
	TailnetIdentities    *[]string `json:"tailnet_identities,omitempty"`
}

// Parse reads a file strictly: unknown fields, trailing data and other
// versions are refused.
func Parse(r io.Reader) (*File, error) {
	dec := json.NewDecoder(r)
	dec.DisallowUnknownFields()
	var f File
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("reading the configuration file: %w", err)
	}
	if dec.More() {
		return nil, errors.New("reading the configuration file: unexpected data after the JSON object")
	}
	if f.Version != Version {
		return nil, fmt.Errorf("configuration file version %d is not supported (expected %d)", f.Version, Version)
	}
	return &f, nil
}

// Write writes f as indented JSON.
func Write(w io.Writer, f *File) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(f)
}
