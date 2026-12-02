package gateway

import (
	"context"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// Outcome classes a tool call. It is a fixed word, never upstream text.
type Outcome string

const (
	// OutcomeOK: the upstream answered with a result.
	OutcomeOK Outcome = "ok"
	// OutcomeToolError: the upstream answered with a result marked isError.
	OutcomeToolError Outcome = "tool_error"
	// OutcomeError: the upstream answered with a JSON-RPC error.
	OutcomeError Outcome = "error"
	// OutcomeUnavailable: the server could not be reached or is in an
	// outage; the call did not reach a working upstream.
	OutcomeUnavailable Outcome = "unavailable"
	// OutcomeTimeout: the server's tool call timeout ran out.
	OutcomeTimeout Outcome = "timeout"
	// OutcomeDisabled: the server's tool filter hides the tool; the call
	// was not forwarded.
	OutcomeDisabled Outcome = "disabled"
	// OutcomeBlocked: an access rule refuses the call because of its
	// arguments; the call never reached the upstream.
	OutcomeBlocked Outcome = "blocked"
	// OutcomeCanceled: the client went away or canceled the call.
	OutcomeCanceled Outcome = "canceled"
)

// Call describes one tool call made through a namespace. It carries no
// arguments and no result.
type Call struct {
	Namespace string // slug
	ServerID  int64  // 0 when the server is known by name only
	Server    string
	// Tool is the upstream tool name, as the caller asked for it: text
	// that comes from the caller or the upstream, so treat it as data.
	Tool     string
	Start    time.Time
	Duration time.Duration
	Outcome  Outcome
	// Caller is who made the call, when the request carried it.
	Caller Caller
}

// Caller identifies who made a call: an API key (by ID and display prefix)
// or a tailnet identity. Both empty for a call whose request did not carry
// one.
type Caller struct {
	KeyID     int64
	KeyPrefix string
	Identity  string
}

type callerKey struct{}

func withCaller(ctx context.Context, c Caller) context.Context {
	return context.WithValue(ctx, callerKey{}, c)
}

func callerOf(ctx context.Context) Caller {
	c, _ := ctx.Value(callerKey{}).(Caller)
	return c
}

// observe reports a finished call to Options.OnCall, if set.
func (ns *namespace) observe(ctx context.Context, serverID int64, server, tool string, start time.Time, outcome Outcome) {
	f := ns.g.opts.OnCall
	if f == nil {
		return
	}
	slug, _, _, _ := ns.config()
	f(Call{Namespace: slug, ServerID: serverID, Server: server, Tool: tool, Start: start,
		Duration: time.Since(start), Outcome: outcome, Caller: callerOf(ctx)})
}

// resultOutcome classes a result that the gateway or the upstream produced.
func resultOutcome(res *mcp.CallToolResult) Outcome {
	if res != nil && res.IsError {
		return OutcomeToolError
	}
	return OutcomeOK
}
