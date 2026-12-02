package gateway

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/Fabrimat/CentralMCP/internal/store"
)

type operatorIn struct {
	Model    string `json:"model"`
	Operator string `json:"operator"`
}

// newOperatorUpstream is a fake upstream with a tool that runs many
// operations, picked by its arguments, like ClickUp's execute operator.
func newOperatorUpstream(t *testing.T) *fakeUpstream {
	var f *fakeUpstream
	f = newFakeUpstreamWith(t, "a:", func(s *mcp.Server) {
		mcp.AddTool(s, &mcp.Tool{Name: "execute_operator", Description: "run an operator"},
			func(_ context.Context, _ *mcp.CallToolRequest, in operatorIn) (*mcp.CallToolResult, any, error) {
				f.calls.Add(1)
				return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "ran " + in.Model + "." + in.Operator}}}, nil, nil
			})
	})
	return f
}

func (e *env) addRule(server string, r store.Rule) {
	e.t.Helper()
	r.ServerID = e.svIDs[server]
	if r.Target == "" {
		r.Target = store.RuleTool
	}
	if err := e.st.CreateRule(context.Background(), &r); err != nil {
		e.t.Fatal(err)
	}
	e.reload()
}

func (c *client) callArgs(t *testing.T, lazy bool, name string, args map[string]any) *mcp.CallToolResult {
	t.Helper()
	if lazy {
		return c.callTool(t, name, args)
	}
	res, err := c.cs.CallTool(context.Background(), &mcp.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		t.Fatal(err)
	}
	return res
}

// One action of a multi-operation tool is refused, the others run, the
// tool stays listed, and the refusal is reported as "blocked".
func TestArgumentRuleBlocksOneAction(t *testing.T) {
	modes(t, func(t *testing.T, lazy bool) {
		log := &callLog{}
		f := newOperatorUpstream(t)
		e := newEnvWith(t, func(o *Options) { o.OnCall = log.add })
		e.addServer("cu", f)
		e.addNamespace("dev", "cu")
		e.setLazy("dev", lazy)
		c, err := e.connect("dev", e.keys["dev"], "")
		if err != nil {
			t.Fatal(err)
		}
		c.listed(t, lazy)
		e.addRule("cu", store.Rule{Pattern: "execute_operator", Conditions: []store.Condition{
			{Path: "model", Values: []string{"automation"}}, {Path: "operator", Values: []string{"delete*"}}}})
		log.take()

		if got := c.listed(t, lazy); !slices.Contains(got, "cu__execute_operator") {
			t.Fatalf("the tool is no longer listed: %v", got)
		}
		res := c.callArgs(t, lazy, "cu__execute_operator", map[string]any{"model": "Automation", "operator": "delete_many"})
		if !res.IsError || !strings.Contains(text(res), "blocked by the gateway's rule") || !strings.Contains(text(res), "operator in delete*") {
			t.Fatalf("blocked call = %q", text(res))
		}
		if f.calls.Load() != 0 {
			t.Fatal("the blocked call reached the upstream")
		}
		if got := log.take(); len(got) != 1 || got[0].Outcome != OutcomeBlocked || got[0].Tool != "execute_operator" {
			t.Fatalf("observed %+v", got)
		}
		for _, args := range []map[string]any{{"model": "task", "operator": "delete"}, {"model": "automation", "operator": "get"}} {
			res := c.callArgs(t, lazy, "cu__execute_operator", args)
			if res.IsError || !strings.HasPrefix(text(res), "ran ") {
				t.Fatalf("allowed call %v = %q", args, text(res))
			}
		}
	})
}

// A rule without conditions hides the tool, like a deny pattern, and an
// "only these values" rule refuses a call that leaves the argument out.
func TestWholeAndOnlyTheseRules(t *testing.T) {
	modes(t, func(t *testing.T, lazy bool) {
		f := newOperatorUpstream(t)
		f.addMe()
		e := newEnv(t)
		e.addServer("cu", f)
		e.addNamespace("dev", "cu")
		e.setLazy("dev", lazy)
		e.addRule("cu", store.Rule{Pattern: "get_me"})
		e.addRule("cu", store.Rule{Pattern: "execute_operator", Conditions: []store.Condition{
			{Path: "operator", NotIn: true, Values: []string{"get", "list"}}}})
		c, err := e.connect("dev", e.keys["dev"], "")
		if err != nil {
			t.Fatal(err)
		}
		if got := c.listed(t, lazy); slices.Contains(got, "cu__get_me") || !slices.Contains(got, "cu__execute_operator") {
			t.Fatalf("tools = %v", got)
		}
		if res := c.tryCall(t, lazy, "cu__get_me"); !res.IsError || !strings.Contains(text(res), "disabled by the gateway's configuration") {
			t.Fatalf("get_me = %q", text(res))
		}
		if res := c.callArgs(t, lazy, "cu__execute_operator", map[string]any{"model": "task"}); !res.IsError {
			t.Fatal("a call without the argument was let through an only-these-values rule")
		}
		if res := c.callArgs(t, lazy, "cu__execute_operator", map[string]any{"model": "task", "operator": "list"}); res.IsError {
			t.Fatalf("listed value refused: %q", text(res))
		}
		if f.calls.Load() != 1 {
			t.Fatalf("upstream calls = %d", f.calls.Load())
		}
	})
}
