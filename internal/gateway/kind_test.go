package gateway

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/Fabrimat/CentralMCP/internal/store"
)

func boolPtr(b bool) *bool { return &b }

// newKindUpstream offers tools with every kind of annotations: read-only,
// non-destructive, destructive, and none (echo).
func newKindUpstream(t *testing.T) *fakeUpstream {
	var f *fakeUpstream
	f = newFakeUpstreamWith(t, "a:", func(s *mcp.Server) {
		for name, ann := range map[string]*mcp.ToolAnnotations{
			"read_doc":   {ReadOnlyHint: true},
			"add_note":   {DestructiveHint: boolPtr(false)},
			"drop_table": {DestructiveHint: boolPtr(true)},
		} {
			mcp.AddTool(s, &mcp.Tool{Name: name, Annotations: ann},
				func(context.Context, *mcp.CallToolRequest, struct{}) (*mcp.CallToolResult, any, error) {
					f.calls.Add(1)
					return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "done"}}}, nil, nil
				})
		}
	})
	return f
}

func (e *env) setKind(server string, kind store.BlockKind, except ...string) {
	e.t.Helper()
	ctx := context.Background()
	sv, err := e.st.GetServer(ctx, e.svIDs[server])
	if err != nil {
		e.t.Fatal(err)
	}
	sv.BlockKind, sv.KindExcept = kind, except
	if err := e.st.UpdateServer(ctx, sv); err != nil {
		e.t.Fatal(err)
	}
	e.reload()
}

func TestBlockByKind(t *testing.T) {
	modes(t, func(t *testing.T, lazy bool) {
		f := newKindUpstream(t)
		e := newEnv(t)
		e.addServer("k", f)
		e.addNamespace("dev", "k")
		e.setLazy("dev", lazy)
		c, err := e.connect("dev", e.keys["dev"], "")
		if err != nil {
			t.Fatal(err)
		}
		all := []string{"k__add_note", "k__drop_table", "k__echo", "k__read_doc"}
		if got := c.listed(t, lazy); !slices.Equal(got, all) {
			t.Fatalf("tools = %v", got)
		}

		e.setKind("k", store.BlockDestructive)
		if got := c.listed(t, lazy); !slices.Equal(got, []string{"k__add_note", "k__read_doc"}) {
			t.Fatalf("destructive blocked: %v", got)
		}
		e.setKind("k", store.BlockWrite)
		if got := c.listed(t, lazy); !slices.Equal(got, []string{"k__read_doc"}) {
			t.Fatalf("write blocked: %v", got)
		}
		for _, name := range []string{"k__drop_table", "k__echo"} {
			if res := c.tryCall(t, lazy, name); !res.IsError {
				t.Fatalf("%s answered", name)
			}
		}
		if f.calls.Load() != 0 {
			t.Fatal("a blocked call reached the upstream")
		}
		// An exception lets a tool through the switch, but not past a deny.
		e.setKind("k", store.BlockWrite, "echo", "drop_*")
		e.addRule("k", store.Rule{Pattern: "drop_table"})
		if got := c.listed(t, lazy); !slices.Equal(got, []string{"k__echo", "k__read_doc"}) {
			t.Fatalf("with exceptions: %v", got)
		}
		if res := c.tryCall(t, lazy, "k__read_doc"); res.IsError || text(res) != "done" {
			t.Fatalf("read_doc = %q", text(res))
		}
	})
}

// A tool registered before the switch went on is refused by the pool, which
// reads the annotations of the live session.
func TestBlockByKindInThePool(t *testing.T) {
	f := newKindUpstream(t)
	e := newEnv(t)
	e.addServer("k", f)
	e.addNamespace("dev", "k")
	e.reload()
	c, err := e.connect("dev", e.keys["dev"], "")
	if err != nil {
		t.Fatal(err)
	}
	c.toolNames(t)
	sv, _ := e.st.GetServer(context.Background(), e.svIDs["k"])
	sv.BlockKind = store.BlockWrite
	// The pool alone gets the change: the namespace still has the tool.
	e.pool.Sync([]*store.Server{sv})
	res, err := e.pool.CallTool(context.Background(), sv.ID, &mcp.CallToolParams{Name: "drop_table"})
	if err == nil || !strings.Contains(err.Error(), "disabled") {
		t.Fatalf("pool call = %+v, %v", res, err)
	}
	if _, err := e.pool.CallTool(context.Background(), sv.ID, &mcp.CallToolParams{Name: "read_doc"}); err != nil {
		t.Fatalf("read_doc: %v", err)
	}
}
