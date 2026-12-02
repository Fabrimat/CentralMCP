// Package control is the write layer behind both administration front ends,
// the web admin and the admin MCP endpoint. It owns the rules for changing
// servers, namespaces and API keys (secret handling, OAuth disconnects,
// validation, gateway reloads) so the two cannot drift apart.
package control

import (
	"context"
	"errors"
	"log/slog"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/Fabrimat/CentralMCP/internal/oauth"
	"github.com/Fabrimat/CentralMCP/internal/store"
	"github.com/Fabrimat/CentralMCP/internal/upstream"
)

// Store is the part of the store the control layer uses.
type Store interface {
	CreateServer(ctx context.Context, sv *store.Server) error
	UpdateServer(ctx context.Context, sv *store.Server) error
	DeleteServer(ctx context.Context, id int64) error
	GetServer(ctx context.Context, id int64) (*store.Server, error)
	GetServerByName(ctx context.Context, name string) (*store.Server, error)
	ListServers(ctx context.Context) ([]*store.Server, error)

	CreateRule(ctx context.Context, r *store.Rule) error
	GetRule(ctx context.Context, id int64) (*store.Rule, error)
	DeleteRule(ctx context.Context, id int64) error
	ListRules(ctx context.Context, serverID int64) ([]store.Rule, error)
	SetRuleLocked(ctx context.Context, id int64, locked bool) error
	SetKindLocked(ctx context.Context, serverID int64, locked bool) error
	HumanOnly(ctx context.Context) (bool, error)
	SetHumanOnly(ctx context.Context, on bool) error

	CreateNamespace(ctx context.Context, ns *store.Namespace) error
	UpdateNamespace(ctx context.Context, ns *store.Namespace) error
	DeleteNamespace(ctx context.Context, id int64) error
	GetNamespace(ctx context.Context, id int64) (*store.Namespace, error)
	GetNamespaceBySlug(ctx context.Context, slug string) (*store.Namespace, error)
	ListNamespaces(ctx context.Context) ([]*store.Namespace, error)
	SetNamespaceServers(ctx context.Context, namespaceID int64, serverIDs []int64) error
	ListNamespaceServers(ctx context.Context, namespaceID int64) ([]*store.Server, error)

	CreateAPIKey(ctx context.Context, namespaceID int64, name string) (*store.APIKey, string, error)
	GetAPIKey(ctx context.Context, id int64) (*store.APIKey, error)
	ListAPIKeys(ctx context.Context, namespaceID int64) ([]*store.APIKey, error)
	DeleteAPIKey(ctx context.Context, id int64) error

	AddNamespaceIdentity(ctx context.Context, namespaceID int64, identity string) error
	RemoveNamespaceIdentity(ctx context.Context, namespaceID int64, identity string) error
	ListNamespaceIdentities(ctx context.Context, namespaceID int64) ([]string, error)
}

// Upstreams is the part of the upstream pool the control layer uses.
type Upstreams interface {
	HealthAll() map[int64]upstream.Health
	Events(limit int) []upstream.Event
	Tools(ctx context.Context, serverID int64) ([]*mcp.Tool, error)
	CallTool(ctx context.Context, serverID int64, params *mcp.CallToolParams) (*mcp.CallToolResult, error)
	Restart(serverID int64)
}

// OAuth connects oauth servers.
type OAuth interface {
	Start(ctx context.Context, serverID int64) (*oauth.StartResult, error)
	CompleteManual(ctx context.Context, serverID int64, pastedURL string) error
	Disconnect(ctx context.Context, serverID int64) error
	Status(ctx context.Context, sv *store.Server) oauth.Status
}

// Reloader applies the stored configuration to the running gateway.
type Reloader interface {
	Reload(ctx context.Context) error
}

// Service performs the writes. It is cheap to build: the web admin builds
// one per request so it always sees its current collaborators.
type Service struct {
	Store     Store
	Upstreams Upstreams
	// OAuth may be nil: OAuth operations then fail with KindUnsupported and
	// no tokens are dropped on edits.
	OAuth    OAuth
	Reloader Reloader
	Log      *slog.Logger
	// Human marks a Service built for a request of a person signed in to
	// the admin UI: only then are locked permissions changeable. See
	// locks.go. Actor names any other caller in the logs.
	Human bool
	Actor string
}

func (s *Service) log() *slog.Logger {
	if s.Log != nil {
		return s.Log
	}
	return slog.Default()
}

// Kind classifies an Error so each front end can render it.
type Kind int

// Error kinds.
const (
	// KindInvalid: the input was refused. Msg says why and is safe to show.
	KindInvalid Kind = iota + 1
	// KindNotFound: the named object does not exist.
	KindNotFound
	// KindConflict: the name or slug is taken.
	KindConflict
	// KindUnsupported: the feature is not available (OAuth is off).
	KindUnsupported
	// KindReload: the change is stored, but applying it to the running
	// gateway failed.
	KindReload
	// KindInternal: anything else. Msg is safe to show, Err is for logs.
	KindInternal
	// KindForbidden: a locked or human-only permission change made by a
	// caller that is not a person in the admin UI. Msg says what and why.
	KindForbidden
)

// Error is the typed failure of every Service method.
type Error struct {
	Kind Kind
	// Msg is a human-readable reason without secrets.
	Msg string
	Err error
}

func (e *Error) Error() string { return e.Msg }
func (e *Error) Unwrap() error { return e.Err }

func invalidf(msg string) *Error { return &Error{Kind: KindInvalid, Msg: msg} }

// KindOf returns the kind of err, or 0 when it is not an *Error.
func KindOf(err error) Kind {
	var ce *Error
	if errors.As(err, &ce) {
		return ce.Kind
	}
	return 0
}

// Is reports whether err is an *Error of kind k.
func Is(err error, k Kind) bool { return KindOf(err) == k }

// fromStore maps a store error to a typed one.
func fromStore(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, store.ErrConflict):
		return &Error{Kind: KindConflict, Msg: "That name is already taken.", Err: err}
	case errors.Is(err, store.ErrNotFound):
		return &Error{Kind: KindNotFound, Msg: "Not found.", Err: err}
	case errors.Is(err, store.ErrInvalid):
		return &Error{Kind: KindInvalid, Msg: strings.TrimPrefix(err.Error(), store.ErrInvalid.Error()+": "), Err: err}
	default:
		return &Error{Kind: KindInternal, Msg: "Could not save: " + err.Error(), Err: err}
	}
}

// reload applies the configuration after a write. A failure is logged and
// reported as KindReload: the write itself has succeeded.
func (s *Service) reload(ctx context.Context) error {
	if s.Reloader == nil {
		return nil
	}
	if err := s.Reloader.Reload(ctx); err != nil {
		s.log().Error("reload after a configuration change failed", "err", err)
		return &Error{Kind: KindReload, Msg: "Saved, but applying the change failed: " + err.Error(), Err: err}
	}
	return nil
}
