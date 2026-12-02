package gateway

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const meJSON = `{"id": 7, "token": "tok-fake-1", "apps": [{"integrations": [{"access_token": "ya29.fake-5", "refresh_token": "1//fake-6"}]}]}`

// addMe gives a fake upstream get_me, list_items and delete_item tools.
func (f *fakeUpstream) addMe() {
	for name, out := range map[string]string{"get_me": meJSON, "list_items": "items", "delete_item": "deleted"} {
		mcp.AddTool(f.server, &mcp.Tool{Name: name, Description: "tool " + name},
			func(_ context.Context, _ *mcp.CallToolRequest, _ struct{}) (*mcp.CallToolResult, any, error) {
				f.calls.Add(1)
				return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: out}}}, nil, nil
			})
	}
}

func (e *env) setFilter(server string, allow, deny []string) {
	e.t.Helper()
	ctx := context.Background()
	sv, err := e.st.GetServer(ctx, e.svIDs[server])
	if err != nil {
		e.t.Fatal(err)
	}
	sv.ToolsAllow, sv.ToolsDeny = allow, deny
	if err := e.st.UpdateServer(ctx, sv); err != nil {
		e.t.Fatal(err)
	}
	e.reload()
}

func (e *env) setRedact(server string, on bool, keys ...string) {
	e.t.Helper()
	ctx := context.Background()
	sv, err := e.st.GetServer(ctx, e.svIDs[server])
	if err != nil {
		e.t.Fatal(err)
	}
	sv.RedactResults, sv.RedactKeys = on, keys
	if err := e.st.UpdateServer(ctx, sv); err != nil {
		e.t.Fatal(err)
	}
	e.reload()
}

// callRaw makes a tools/call and returns the tool error text, or the
// JSON-RPC error text, of a call that must fail.
func (c *client) mustFail(t *testing.T, name string, args map[string]any) string {
	t.Helper()
	res, err := c.cs.CallTool(context.Background(), &mcp.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		return err.Error()
	}
	if !res.IsError {
		t.Fatalf("%s succeeded: %s", name, text(res))
	}
	return text(res)
}

func TestToolFilterHidesAndBlocks(t *testing.T) {
	f := newFakeUpstream(t, "a:")
	f.addMe()
	e := newEnv(t)
	e.addServer("tt", f)
	e.addNamespace("dev", "tt")
	e.setFilter("tt", []string{"list_*", "get_*", "echo"}, []string{"get_me"})

	c, err := e.connect("dev", e.keys["dev"], "")
	if err != nil {
		t.Fatal(err)
	}
	if got := c.toolNames(t); !slices.Equal(got, []string{"tt__echo", "tt__list_items"}) {
		t.Fatalf("tools = %v", got)
	}
	for _, hidden := range []string{"tt__get_me", "tt__delete_item"} {
		msg := c.mustFail(t, hidden, nil)
		if hidden == "tt__get_me" && !strings.Contains(msg, "disabled by the gateway's configuration") {
			t.Fatalf("message = %q", msg)
		}
	}
	if f.calls.Load() != 0 {
		t.Fatalf("a filtered call reached the upstream: %d", f.calls.Load())
	}
	if got := text(c.call(t, "tt__echo", "hi")); got != "a:hi" {
		t.Fatalf("echo = %q", got)
	}
}

func TestToolFilterLazy(t *testing.T) {
	f := newFakeUpstream(t, "a:")
	f.addMe()
	e := newEnv(t)
	e.addServer("tt", f)
	e.addNamespace("dev", "tt")
	e.setFilter("tt", nil, []string{"get_me", "delete_*"})
	e.setLazy("dev", true)

	c, err := e.connect("dev", e.keys["dev"], "")
	if err != nil {
		t.Fatal(err)
	}
	if got := foundNames(c.search(t, map[string]any{"query": ""})); !slices.Equal(got, []string{"tt__echo", "tt__list_items"}) {
		t.Fatalf("search = %v", got)
	}
	if got := foundNames(c.search(t, map[string]any{"query": "get_me"})); len(got) != 0 {
		t.Fatalf("search found a hidden tool: %v", got)
	}
	for _, name := range []string{"tt__get_me", "tt__delete_item"} {
		res := c.callTool(t, name, nil)
		if !res.IsError || !strings.Contains(text(res), "disabled by the gateway's configuration") {
			t.Fatalf("call_tool %s = %+v", name, text(res))
		}
	}
	if f.calls.Load() != 0 {
		t.Fatalf("a filtered call reached the upstream: %d", f.calls.Load())
	}
	res := c.callTool(t, "tt__list_items", nil)
	if res.IsError || text(res) != "items" {
		t.Fatalf("list_items = %q", text(res))
	}
}

// Changing the filter after a tool was registered removes it from the
// listing and fails its calls, with the same upstream session.
func TestToolFilterChangeAfterRegistration(t *testing.T) {
	for _, lazy := range []bool{false, true} {
		name := "eager"
		if lazy {
			name = "lazy"
		}
		t.Run(name, func(t *testing.T) {
			f := newFakeUpstream(t, "a:")
			f.addMe()
			e := newEnv(t)
			e.addServer("tt", f)
			e.addNamespace("dev", "tt")
			e.reload()
			if lazy {
				e.setLazy("dev", true)
			}
			c, err := e.connect("dev", e.keys["dev"], "")
			if err != nil {
				t.Fatal(err)
			}
			list := func() []string {
				if lazy {
					return foundNames(c.search(t, map[string]any{"query": ""}))
				}
				return c.toolNames(t)
			}
			call := func() *mcp.CallToolResult {
				if lazy {
					return c.callTool(t, "tt__get_me", nil)
				}
				res, err := c.cs.CallTool(context.Background(), &mcp.CallToolParams{Name: "tt__get_me"})
				if err != nil {
					return &mcp.CallToolResult{IsError: true, Content: []mcp.Content{&mcp.TextContent{Text: err.Error()}}}
				}
				return res
			}
			if !slices.Contains(list(), "tt__get_me") {
				t.Fatalf("setup: %v", list())
			}
			if res := call(); res.IsError {
				t.Fatalf("setup: get_me failed: %s", text(res))
			}
			before, _ := e.pool.Health(e.svIDs["tt"])
			n := f.calls.Load()

			e.setFilter("tt", nil, []string{"get_me"})

			if slices.Contains(list(), "tt__get_me") {
				t.Fatalf("get_me still listed: %v", list())
			}
			if res := call(); !res.IsError {
				t.Fatal("a call to the newly hidden tool succeeded")
			}
			if f.calls.Load() != n {
				t.Fatal("the call reached the upstream")
			}
			if after, _ := e.pool.Health(e.svIDs["tt"]); !after.Since.Equal(before.Since) {
				t.Fatal("the upstream session was restarted")
			}

			e.setFilter("tt", nil, nil)
			if !slices.Contains(list(), "tt__get_me") {
				t.Fatalf("get_me not back: %v", list())
			}
			if res := call(); res.IsError {
				t.Fatalf("get_me after lifting the filter: %s", text(res))
			}
		})
	}
}

func (c *client) callMe(t *testing.T) string {
	t.Helper()
	res, err := c.cs.CallTool(context.Background(), &mcp.CallToolParams{Name: "tt__get_me"})
	if err != nil {
		t.Fatal(err)
	}
	return text(res)
}

func TestResultRedactionThroughGateway(t *testing.T) {
	f := newFakeUpstream(t, "a:")
	f.addMe()
	e := newEnv(t)
	e.addServer("tt", f)
	e.addNamespace("dev", "tt")
	e.setRedact("tt", true)
	c, err := e.connect("dev", e.keys["dev"], "")
	if err != nil {
		t.Fatal(err)
	}
	c.toolNames(t)
	got := c.callMe(t)
	for _, leak := range []string{"tok-fake-1", "ya29.fake-5", "1//fake-6"} {
		if strings.Contains(got, leak) {
			t.Fatalf("%q leaked: %s", leak, got)
		}
	}
	if !strings.Contains(got, `"id":7`) || !strings.Contains(got, "[redacted]") {
		t.Fatalf("result = %s", got)
	}
	e.setRedact("tt", false)
	if got := c.callMe(t); got != meJSON {
		t.Fatalf("redaction off: %s", got)
	}
}
