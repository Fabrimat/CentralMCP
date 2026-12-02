package gateway

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"

	"github.com/Fabrimat/CentralMCP/internal/upstream"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type callLog struct {
	mu    sync.Mutex
	calls []Call
}

func (l *callLog) add(c Call) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.calls = append(l.calls, c)
}

// take returns the calls seen since the last take.
func (l *callLog) take() []Call {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := l.calls
	l.calls = nil
	return out
}

// Every tool call is reported exactly once, whatever path it takes, with
// the namespace, server, tool, outcome and caller, and nothing else.
func TestEveryCallIsObservedOnce(t *testing.T) {
	log := &callLog{}
	f := newFakeUpstreamWith(t, "a:", func(s *mcp.Server) {
		mcp.AddTool(s, &mcp.Tool{Name: "boom"}, func(context.Context, *mcp.CallToolRequest, struct{}) (*mcp.CallToolResult, any, error) {
			return nil, nil, errors.New("exploded")
		})
	})
	f.addMe()
	e := newEnvWith(t, func(o *Options) { o.OnCall = log.add })
	e.addServer("tt", f)
	e.addNamespace("dev", "tt")
	e.setFilter("tt", nil, []string{"get_me"})
	c, err := e.connect("dev", e.keys["dev"], "")
	if err != nil {
		t.Fatal(err)
	}
	c.toolNames(t)

	check := func(what string, want Outcome, tool string) {
		t.Helper()
		got := log.take()
		if len(got) != 1 {
			t.Fatalf("%s: %d calls observed, want 1: %+v", what, len(got), got)
		}
		g := got[0]
		if g.Outcome != want || g.Namespace != "dev" || g.Server != "tt" || g.Tool != tool || g.Caller.KeyID == 0 || g.Caller.KeyPrefix == "" {
			t.Fatalf("%s: observed %+v", what, g)
		}
	}
	c.call(t, "tt__echo", "hi")
	check("direct", OutcomeOK, "echo")
	c.mustFail(t, "tt__boom", nil)
	check("tool error", OutcomeToolError, "boom")
	c.mustFail(t, "tt__get_me", nil)
	check("filtered", OutcomeDisabled, "get_me")

	// Lazy: call_tool goes through the same handler.
	e.setLazy("dev", true)
	lc, err := e.connect("dev", e.keys["dev"], "")
	if err != nil {
		t.Fatal(err)
	}
	lc.callTool(t, "tt__echo", map[string]any{"text": "x"})
	check("lazy", OutcomeOK, "echo")
	lc.callTool(t, "tt__get_me", nil)
	check("lazy filtered", OutcomeDisabled, "get_me")
	// search_tools is not a tool call of an upstream.
	lc.search(t, map[string]any{"query": "echo"})
	if got := log.take(); len(got) != 0 {
		t.Fatalf("search_tools observed: %+v", got)
	}

	// Kept tool of a server in an outage.
	e.setLazy("dev", false)
	e.setKeep("dev", true)
	c2, err := e.connect("dev", e.keys["dev"], "")
	if err != nil {
		t.Fatal(err)
	}
	c2.toolNames(t)
	log.take()
	f.down.Store(true)
	f.http.CloseClientConnections()
	eventually(t, "outage", func() bool {
		c2.poke("tt__echo")
		return e.state("tt") != upstream.StateOK && e.state("tt") != upstream.StateIdle
	})
	log.take()
	c2.call(t, "tt__echo", "x")
	got := log.take()
	if len(got) != 1 || got[0].Outcome != OutcomeUnavailable || got[0].Tool != "echo" {
		t.Fatalf("kept tool in an outage: %+v", got)
	}
	outcomes := []Outcome{OutcomeOK, OutcomeToolError, OutcomeError, OutcomeUnavailable, OutcomeTimeout, OutcomeDisabled, OutcomeCanceled}
	if !slices.Contains(outcomes, got[0].Outcome) {
		t.Fatal("unknown outcome")
	}
}

// A call made with a tailnet identity reports the identity, not a key.
func TestObservedCallerIsTheTailnetIdentity(t *testing.T) {
	log := &callLog{}
	f := newFakeUpstream(t, "a:")
	e := newEnvWith(t, func(o *Options) { o.OnCall = log.add })
	e.addServer("tt", f)
	e.addNamespace("dev", "tt")
	e.mapIdentity("dev", "tag:bot")
	e.reload()
	srv := e.tailnetServer(&fakeWhoIs{tags: []string{"tag:bot"}})
	c, err := e.connectURL(srv.URL+"/mcp", "", "")
	if err != nil {
		t.Fatal(err)
	}
	c.call(t, "tt__echo", "x")
	got := log.take()
	if len(got) != 1 || got[0].Caller.Identity != "tag:bot" || got[0].Caller.KeyID != 0 {
		t.Fatalf("observed %+v", got)
	}
}
