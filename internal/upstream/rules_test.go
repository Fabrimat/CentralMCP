package upstream

import (
	"context"
	"errors"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/Fabrimat/CentralMCP/internal/store"
)

// An access rule is enforced by the pool itself, so every caller (the
// gateway, lazy call_tool, the admin test) gets it, and changing rules
// keeps the session.
func TestPoolRefusesCallsByArguments(t *testing.T) {
	f := newFake(t, fakeOptions{})
	p := newTestPool(t, Options{})
	sv := server(1, f)
	p.Sync([]*store.Server{sv})
	ctx := context.Background()
	if _, err := p.CallTool(ctx, 1, &mcp.CallToolParams{Name: "echo", Arguments: map[string]any{"text": "rm"}}); err != nil {
		t.Fatal(err)
	}
	before, _ := p.Health(1)

	ruled := *sv
	ruled.Rules = []store.Rule{{ID: 9, Target: store.RuleTool, Pattern: "echo",
		Conditions: []store.Condition{{Path: "text", Values: []string{"rm*"}}}}}
	p.Sync([]*store.Server{&ruled})
	if after, _ := p.Health(1); !after.Since.Equal(before.Since) {
		t.Fatal("a rule change restarted the session")
	}
	_, err := p.CallTool(ctx, 1, &mcp.CallToolParams{Name: "echo", Arguments: map[string]any{"text": "RM -rf"}})
	var be *BlockedError
	if !errors.As(err, &be) || !errors.Is(err, ErrActionBlocked) || be.Rule.ID != 9 {
		t.Fatalf("err = %v", err)
	}
	if _, err := p.CallTool(ctx, 1, &mcp.CallToolParams{Name: "echo", Arguments: map[string]any{"text": "ls"}}); err != nil {
		t.Fatalf("allowed call: %v", err)
	}
	// A rule without conditions disables the tool.
	ruled.Rules = []store.Rule{{ID: 10, Target: store.RuleTool, Pattern: "ech?"}}
	p.Sync([]*store.Server{&ruled})
	if _, err := p.CallTool(ctx, 1, &mcp.CallToolParams{Name: "echo"}); !errors.Is(err, ErrToolDisabled) {
		t.Fatalf("whole rule: err = %v", err)
	}
}
