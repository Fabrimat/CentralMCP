package gateway

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/Fabrimat/CentralMCP/internal/store"
	"github.com/Fabrimat/CentralMCP/internal/upstream"
)

// A rule scoped to one namespace blocks the clients of that namespace (its
// keys) and not those of another namespace on the same server.
func TestRuleScopedToANamespace(t *testing.T) {
	modes(t, func(t *testing.T, lazy bool) {
		f := newOperatorUpstream(t)
		f.addMe()
		e := newEnv(t)
		e.addServer("cu", f)
		e.addNamespace("default", "cu")
		e.addNamespace("bots", "cu")
		e.setLazy("default", lazy)
		e.setLazy("bots", lazy)
		e.addRule("cu", store.Rule{Pattern: "get_me", NamespaceID: e.nsIDs["bots"]})
		e.addRule("cu", store.Rule{Pattern: "execute_operator", NamespaceID: e.nsIDs["bots"],
			Conditions: []store.Condition{{Path: "operator", Values: []string{"delete"}}}})

		human, err := e.connect("default", e.keys["default"], "")
		if err != nil {
			t.Fatal(err)
		}
		bot, err := e.connect("bots", e.keys["bots"], "")
		if err != nil {
			t.Fatal(err)
		}
		if got := human.listed(t, lazy); !slices.Contains(got, "cu__get_me") {
			t.Fatalf("default tools = %v", got)
		}
		if got := bot.listed(t, lazy); slices.Contains(got, "cu__get_me") || !slices.Contains(got, "cu__execute_operator") {
			t.Fatalf("bots tools = %v", got)
		}
		if res := bot.tryCall(t, lazy, "cu__get_me"); !res.IsError {
			t.Fatal("bots called get_me")
		}
		del := map[string]any{"model": "task", "operator": "delete"}
		if res := bot.callArgs(t, lazy, "cu__execute_operator", del); !res.IsError {
			t.Fatal("bots ran a delete")
		}
		if res := human.callArgs(t, lazy, "cu__execute_operator", del); res.IsError {
			t.Fatalf("default delete refused: %s", text(res))
		}
		if res := human.tryCall(t, lazy, "cu__get_me"); res.IsError {
			t.Fatalf("default get_me refused: %s", text(res))
		}
	})
}

// A call that names no namespace (the admin test) gets every rule of the
// server, whatever namespace they are scoped to.
func TestCallsWithoutANamespaceGetEveryRule(t *testing.T) {
	f := newOperatorUpstream(t)
	e := newEnv(t)
	e.addServer("cu", f)
	e.addNamespace("default", "cu")
	e.addNamespace("bots", "cu")
	e.addRule("cu", store.Rule{Pattern: "execute_operator", NamespaceID: e.nsIDs["bots"],
		Conditions: []store.Condition{{Path: "operator", Values: []string{"delete"}}}})
	ctx := context.Background()
	params := &mcp.CallToolParams{Name: "execute_operator", Arguments: map[string]any{"operator": "delete"}}
	if _, err := e.pool.CallTool(ctx, e.svIDs["cu"], params); !errors.Is(err, upstream.ErrActionBlocked) {
		t.Fatalf("no namespace: %v", err)
	}
	if _, err := e.pool.CallTool(upstream.WithNamespace(ctx, e.nsIDs["default"]), e.svIDs["cu"], params); err != nil {
		t.Fatalf("default: %v", err)
	}
	if _, err := e.pool.CallTool(upstream.WithNamespace(ctx, e.nsIDs["bots"]), e.svIDs["cu"], params); !errors.Is(err, upstream.ErrActionBlocked) {
		t.Fatalf("bots: %v", err)
	}
}
