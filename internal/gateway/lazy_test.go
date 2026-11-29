package gateway

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/Fabrimat/CentralMCP/internal/upstream"
)

func (e *env) setLazy(slug string, lazy bool) {
	e.t.Helper()
	ctx := context.Background()
	ns, err := e.st.GetNamespace(ctx, e.nsIDs[slug])
	if err != nil {
		e.t.Fatal(err)
	}
	ns.LazyTools = lazy
	if err := e.st.UpdateNamespace(ctx, ns); err != nil {
		e.t.Fatal(err)
	}
	e.reload()
}

// addNote gives a fake upstream a second tool with a description.
func (f *fakeUpstream) addNote(name, desc string) {
	mcp.AddTool(f.server, &mcp.Tool{Name: name, Description: desc},
		func(_ context.Context, _ *mcp.CallToolRequest, in textIn) (*mcp.CallToolResult, any, error) {
			f.calls.Add(1)
			return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: name + ":" + in.Text}}}, nil, nil
		})
}

type foundTool struct {
	Name        string          `json:"name"`
	Description string          `json:"description"`
	InputSchema json.RawMessage `json:"inputSchema"`
}

func (c *client) search(t *testing.T, args map[string]any) []foundTool {
	t.Helper()
	res, err := c.cs.CallTool(context.Background(), &mcp.CallToolParams{Name: "search_tools", Arguments: args})
	if err != nil || res.IsError {
		t.Fatalf("search_tools: %v %+v", err, res)
	}
	raw, _ := json.Marshal(res.StructuredContent)
	var out struct {
		Tools []foundTool `json:"tools"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	if text(res) == "" {
		t.Fatal("search_tools has no text content")
	}
	return out.Tools
}

func (c *client) callTool(t *testing.T, name string, args map[string]any) *mcp.CallToolResult {
	t.Helper()
	res, err := c.cs.CallTool(context.Background(), &mcp.CallToolParams{
		Name: "call_tool", Arguments: map[string]any{"name": name, "arguments": args}})
	if err != nil {
		t.Fatalf("call_tool %s: %v", name, err)
	}
	return res
}

func foundNames(ts []foundTool) []string {
	var out []string
	for _, t := range ts {
		out = append(out, t.Name)
	}
	slices.Sort(out)
	return out
}

func lazyEnv(t *testing.T) (*env, *fakeUpstream, *fakeUpstream) {
	alpha := newFakeUpstream(t, "alpha:")
	alpha.addNote("weather_report", "Forecast for a city")
	beta := newFakeUpstream(t, "beta:")
	beta.addNote("secret_tool", "Only namespace b has this")
	e := newEnv(t)
	e.addServer("alpha", alpha)
	e.addServer("beta", beta)
	e.addNamespace("a", "alpha")
	e.addNamespace("b", "beta")
	e.setLazy("a", true)
	return e, alpha, beta
}

func TestLazyToolsExposeOnlyTheMetaTools(t *testing.T) {
	e, _, _ := lazyEnv(t)
	c, err := e.connectKey(e.keys["a"], "")
	if err != nil {
		t.Fatal(err)
	}
	if got := c.toolNames(t); !slices.Equal(got, []string{"call_tool", "search_tools"}) {
		t.Fatalf("tools = %v", got)
	}
	// Other namespaces are unaffected.
	cb, err := e.connectKey(e.keys["b"], "")
	if err != nil {
		t.Fatal(err)
	}
	if got := cb.toolNames(t); !slices.Equal(got, []string{"beta__echo", "beta__secret_tool"}) {
		t.Fatalf("namespace b tools = %v", got)
	}
}

func TestLazySearch(t *testing.T) {
	e, _, _ := lazyEnv(t)
	c, err := e.connectKey(e.keys["a"], "")
	if err != nil {
		t.Fatal(err)
	}
	c.toolNames(t) // warms the upstreams

	if got := foundNames(c.search(t, map[string]any{"query": "WEATHER"})); !slices.Equal(got, []string{"alpha__weather_report"}) {
		t.Fatalf("by name = %v", got)
	}
	if got := foundNames(c.search(t, map[string]any{"query": "forecast for"})); !slices.Equal(got, []string{"alpha__weather_report"}) {
		t.Fatalf("by description = %v", got)
	}
	if got := foundNames(c.search(t, map[string]any{"query": "alpha"})); !slices.Equal(got, []string{"alpha__echo", "alpha__weather_report"}) {
		t.Fatalf("by server name = %v", got)
	}
	if got := c.search(t, map[string]any{"query": "secret"}); len(got) != 0 {
		t.Fatalf("found a tool of another namespace: %v", got)
	}
	got := c.search(t, map[string]any{"query": "echo"})
	if len(got) != 1 || got[0].Description != "echo" || !strings.Contains(string(got[0].InputSchema), `"text"`) {
		t.Fatalf("result = %+v", got)
	}
	if got := c.search(t, map[string]any{"query": "", "limit": 1}); len(got) != 1 {
		t.Fatalf("limit 1 gave %d", len(got))
	}
	if got := c.search(t, map[string]any{"query": "_", "limit": 1000}); len(got) != 2 {
		t.Fatalf("oversized limit gave %d", len(got))
	}
}

func TestLazyCallToolRoutesWithinTheNamespace(t *testing.T) {
	e, alpha, beta := lazyEnv(t)
	c, err := e.connectKey(e.keys["a"], "")
	if err != nil {
		t.Fatal(err)
	}
	c.toolNames(t)

	res := c.callTool(t, "alpha__weather_report", map[string]any{"text": "rain"})
	if res.IsError || text(res) != "weather_report:rain" {
		t.Fatalf("call = %v %q", res.IsError, text(res))
	}
	res = c.callTool(t, "alpha__echo", map[string]any{"text": "hi"})
	if text(res) != "alpha:hi" {
		t.Fatalf("call = %q", text(res))
	}

	// A tool that exists only in namespace b is not reachable from a.
	for _, name := range []string{"beta__secret_tool", "beta__echo", "secret_tool", "", "call_tool", "search_tools"} {
		res = c.callTool(t, name, map[string]any{"text": "x"})
		if !res.IsError || !strings.Contains(text(res), "not in this namespace") {
			t.Fatalf("call_tool %q = %v %q", name, res.IsError, text(res))
		}
	}
	if n := beta.calls.Load(); n != 0 {
		t.Fatalf("upstream of namespace b was called %d times", n)
	}
	if n := alpha.calls.Load(); n != 2 {
		t.Fatalf("alpha calls = %d", n)
	}
}

func TestLazyCallToolReportsAKeptUnavailableTool(t *testing.T) {
	e, _, beta := lazyEnv(t)
	e.setServers("a", "alpha", "beta")
	e.setKeep("a", true)
	c, err := e.connectKey(e.keys["a"], "")
	if err != nil {
		t.Fatal(err)
	}
	c.toolNames(t)
	if got := text(c.callTool(t, "beta__echo", map[string]any{"text": "x"})); got != "beta:x" {
		t.Fatalf("healthy call = %q", got)
	}
	beta.down.Store(true)
	beta.http.CloseClientConnections()
	eventually(t, "beta down", func() bool {
		return e.state("beta") == upstream.StateDown
	})
	before := beta.calls.Load()
	res := c.callTool(t, "beta__echo", map[string]any{"text": "x"})
	if msg := text(res); !res.IsError || !strings.Contains(msg, "upstream server beta is down since") {
		t.Fatalf("kept tool = %v %q", res.IsError, msg)
	}
	if got := foundNames(c.search(t, map[string]any{"query": "beta"})); !slices.Equal(got, []string{"beta__echo", "beta__secret_tool"}) {
		t.Fatalf("kept tools are not searchable: %v", got)
	}
	if beta.calls.Load() != before {
		t.Fatal("the unavailable upstream was called")
	}

	// With keeping off the tool is gone, and the error still says why.
	e.setKeep("a", false)
	res = c.callTool(t, "beta__echo", map[string]any{"text": "x"})
	if msg := text(res); !res.IsError || !strings.Contains(msg, "upstream server \"beta\" is") {
		t.Fatalf("after keep off = %v %q", res.IsError, msg)
	}
}

func TestLazyToggleSendsOneListChangedEach(t *testing.T) {
	e, _, _ := lazyEnv(t)
	e.setLazy("a", false)
	c, err := e.connectKey(e.keys["a"], "")
	if err != nil {
		t.Fatal(err)
	}
	full := []string{"alpha__echo", "alpha__weather_report"}
	if got := c.toolNames(t); !slices.Equal(got, full) {
		t.Fatalf("tools = %v", got)
	}
	time.Sleep(200 * time.Millisecond)
	base := c.changes.Load()

	e.setLazy("a", true)
	eventually(t, "lazy tools", func() bool { return len(c.toolNames(t)) == 2 })
	time.Sleep(300 * time.Millisecond)
	if got := c.toolNames(t); !slices.Equal(got, []string{"call_tool", "search_tools"}) {
		t.Fatalf("lazy tools = %v", got)
	}
	if n := c.changes.Load() - base; n != 1 {
		t.Fatalf("%d list-changed notifications turning lazy on, want 1", n)
	}

	// Steady state: reloads and listing send nothing.
	e.reload()
	c.toolNames(t)
	time.Sleep(300 * time.Millisecond)
	if n := c.changes.Load() - base; n != 1 {
		t.Fatalf("%d notifications after a no-op reload", n)
	}

	e.setLazy("a", false)
	eventually(t, "full tools", func() bool { return slices.Equal(c.toolNames(t), full) })
	time.Sleep(300 * time.Millisecond)
	if n := c.changes.Load() - base; n != 2 {
		t.Fatalf("%d notifications after turning lazy off, want 2 in total", n)
	}
}

// A search right after connecting, with no prior tools/list, still finds the
// tools of members that never connected.
func TestLazyColdSearchAndCall(t *testing.T) {
	e, _, _ := lazyEnv(t)
	e.setKeep("a", false)
	c, err := e.connectKey(e.keys["a"], "")
	if err != nil {
		t.Fatal(err)
	}
	if got := foundNames(c.search(t, map[string]any{"query": ""})); !slices.Equal(got, []string{"alpha__echo", "alpha__weather_report"}) {
		t.Fatalf("cold search = %v", got)
	}

	c2, err := e.connectKey(e.keys["a"], "")
	if err != nil {
		t.Fatal(err)
	}
	e.setLazy("a", true)
	if got := text(c2.callTool(t, "alpha__echo", map[string]any{"text": "hi"})); got != "alpha:hi" {
		t.Fatalf("cold call = %q", got)
	}
}

// A member removed from the namespace or disabled is not reachable through
// the meta tools, and its upstream is never called.
func TestLazyRemovedAndDisabledMembers(t *testing.T) {
	e, alpha, beta := lazyEnv(t)
	e.setServers("a", "alpha", "beta")
	e.setKeep("a", true)
	c, err := e.connectKey(e.keys["a"], "")
	if err != nil {
		t.Fatal(err)
	}
	c.toolNames(t)
	if got := text(c.callTool(t, "beta__echo", map[string]any{"text": "x"})); got != "beta:x" {
		t.Fatalf("healthy call = %q", got)
	}

	e.setServers("a", "alpha")
	e.reload()
	before := beta.calls.Load()
	if res := c.callTool(t, "beta__echo", map[string]any{"text": "x"}); !res.IsError {
		t.Fatal("removed member still reachable")
	}
	if got := c.search(t, map[string]any{"query": "beta"}); len(got) != 0 {
		t.Fatalf("removed member searchable: %v", got)
	}
	if beta.calls.Load() != before {
		t.Fatal("removed member's upstream was called")
	}

	ctx := context.Background()
	sv, _ := e.st.GetServer(ctx, e.svIDs["alpha"])
	sv.Enabled = false
	if err := e.st.UpdateServer(ctx, sv); err != nil {
		t.Fatal(err)
	}
	e.reload()
	ab := alpha.calls.Load()
	if res := c.callTool(t, "alpha__echo", map[string]any{"text": "x"}); !res.IsError {
		t.Fatal("disabled member still reachable")
	}
	if got := c.search(t, map[string]any{"query": ""}); len(got) != 0 {
		t.Fatalf("disabled member searchable: %v", got)
	}
	if alpha.calls.Load() != ab {
		t.Fatal("disabled member's upstream was called")
	}
}

// Meta tool calls racing with reconciles and flag flips (run with -race).
func TestLazyCallsRaceWithReconcile(t *testing.T) {
	e, _, beta := lazyEnv(t)
	e.setServers("a", "alpha", "beta")
	e.setKeep("a", true)
	c, err := e.connectKey(e.keys["a"], "")
	if err != nil {
		t.Fatal(err)
	}
	c.toolNames(t)
	var stop atomic.Bool
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			ctx := context.Background()
			for !stop.Load() {
				_, _ = c.cs.CallTool(ctx, &mcp.CallToolParams{Name: "call_tool", Arguments: map[string]any{"name": "beta__echo", "arguments": map[string]any{"text": "x"}}})
				_, _ = c.cs.CallTool(ctx, &mcp.CallToolParams{Name: "search_tools", Arguments: map[string]any{"query": ""}})
				_, _ = c.cs.CallTool(ctx, &mcp.CallToolParams{Name: "beta__echo", Arguments: map[string]any{"text": "x"}})
			}
		})
	}
	for i := range 15 {
		e.setServers("a", "alpha", "beta")
		e.setLazy("a", i%3 != 0)
		e.setKeep("a", i%2 == 0)
		e.setServers("a", "alpha")
		e.setLazy("a", true)
	}
	stop.Store(true)
	wg.Wait()

	before := beta.calls.Load()
	for range 10 {
		if res := c.callTool(t, "beta__echo", map[string]any{"text": "x"}); !res.IsError {
			t.Fatal("removed member reachable")
		}
	}
	if beta.calls.Load() != before {
		t.Fatal("beta called after removal")
	}
}
