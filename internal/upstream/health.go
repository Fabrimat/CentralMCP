package upstream

import (
	"errors"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/Fabrimat/CentralMCP/internal/store"
)

// State is the health of one upstream server.
type State string

// Health states. See docs/design.md, "Runtime behaviour".
const (
	// StateIdle: enabled, but no connection was attempted yet. It is the
	// state before the first attempt, and with lazy connecting (Options.
	// LazyConnect) an unused server stays idle.
	StateIdle State = "idle"
	// StateOK: a session is open and the last call or refresh succeeded.
	StateOK State = "ok"
	// StateDegraded: the session was lost or a call failed; reconnecting.
	StateDegraded State = "degraded"
	// StateDown: repeated failures, or the server never answered. Reconnect
	// attempts continue with capped backoff.
	StateDown State = "down"
	// StateNeedsAuth: an oauth server without usable credentials.
	StateNeedsAuth State = "needs_auth"
	// StateDisabled: the server is disabled in its configuration.
	StateDisabled State = "disabled"
)

// AllStates lists every state, in display order.
var AllStates = []State{StateOK, StateDegraded, StateDown, StateNeedsAuth, StateIdle, StateDisabled}

// Health is a snapshot of one upstream's state.
type Health struct {
	ServerID int64
	Name     string
	State    State
	// LastError is the most recent failure, without secrets. It is kept
	// after recovery so the admin UI can show what went wrong last.
	LastError string
	// LastErrorAt is when LastError happened.
	LastErrorAt time.Time
	// LastSuccess is the last successful connect, call or refresh.
	LastSuccess time.Time
	// Since is when State last changed.
	Since time.Time
	// DownSince is when the current outage began: set when a server leaves
	// ok or idle for degraded, down or needs_auth, kept through further bad
	// states and cleared when it is ok again. Zero while there is no outage.
	DownSince time.Time
	// Tools is the number of cached tools.
	Tools int
}

// OutageSince is when the server's current outage began, or zero when it is
// not in one. A server that started in a bad state has no DownSince and
// falls back to when its state last changed.
func (h Health) OutageSince() time.Time {
	switch h.State {
	case StateDegraded, StateDown, StateNeedsAuth:
		if !h.DownSince.IsZero() {
			return h.DownSince
		}
		return h.Since
	}
	return time.Time{}
}

var (
	// ErrUnknownServer is returned for a server ID the pool does not know.
	ErrUnknownServer = errors.New("upstream: unknown server")
	// ErrDisabled is returned for a disabled server.
	ErrDisabled = errors.New("upstream: server is disabled")
	// ErrToolDisabled is returned for a call to a tool the server's tool
	// filter hides. The call is never forwarded.
	ErrToolDisabled = errors.New("upstream: tool is disabled by the gateway's configuration")
	// ErrPromptBlocked and ErrResourceBlocked are returned for a prompt or
	// a resource an access rule blocks. The request is never forwarded.
	ErrPromptBlocked   = errors.New("upstream: prompt is blocked by the gateway's configuration")
	ErrResourceBlocked = errors.New("upstream: resource is blocked by the gateway's configuration")
	// ErrActionBlocked is wrapped by BlockedError.
	ErrActionBlocked = errors.New("upstream: call refused by an access rule")
	// ErrNeedsAuth is returned for an oauth server that is not connected.
	ErrNeedsAuth = errors.New("upstream: server needs authorization")
	// ErrUnavailable wraps the last error of a server that is waiting to
	// reconnect.
	ErrUnavailable = errors.New("upstream: server unavailable")
	// ErrClosed is returned after the pool or the upstream was closed.
	ErrClosed = errors.New("upstream: closed")
	// ErrCallFailed wraps a call that failed in transport: the server did
	// not answer it. The call may still have run upstream.
	ErrCallFailed = errors.New("upstream: call failed")
	// ErrCallTimeout is the cancellation cause of a call the gateway gave
	// up on because the server stayed silent for its tool timeout. Such a
	// call is neither a success nor a transport failure.
	ErrCallTimeout = errors.New("upstream: call timed out")
)

// BlockedError is returned for a call that an access rule with conditions
// refuses. The call is never forwarded. It matches ErrActionBlocked.
type BlockedError struct {
	Rule store.Rule
}

func (e *BlockedError) Error() string {
	return "upstream: call refused by the gateway's " + e.Rule.Describe()
}

func (e *BlockedError) Unwrap() error { return ErrActionBlocked }

// Hints are the annotations of a tool, for the kind switch of the access
// policy. A nil tool, or one without annotations, has none.
func Hints(t *mcp.Tool) store.ToolHints {
	if t == nil || t.Annotations == nil {
		return store.ToolHints{}
	}
	return store.ToolHints{Known: true, ReadOnly: t.Annotations.ReadOnlyHint, Destructive: t.Annotations.DestructiveHint}
}
