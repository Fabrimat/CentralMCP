package gateway

import (
	"context"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/Fabrimat/CentralMCP/internal/upstream"
)

// The tests below deny one tool by its exact name and check every path a
// client could still reach it by: the last-known-good list of a server that
// is down, a gateway restarted from the store, and a reconnected upstream
// session, each in the eager and the lazy mode.

// restart closes the gateway and the pool and starts new ones on the same
// store, as a process restart does.
func (e *env) restart() *env {
	e.t.Helper()
	e.gw.Close()
	e.pool.Close()
	pool := upstream.New(upstream.Options{Logger: quiet(), LazyConnect: true,
		MinBackoff: 20 * time.Millisecond, MaxBackoff: 50 * time.Millisecond})
	gw := New(e.st, pool, Options{Logger: quiet(), ListTimeout: 2 * time.Second})
	mux := http.NewServeMux()
	mux.Handle("/n/{slug}/mcp", gw)
	srv := httptest.NewServer(mux)
	e.t.Cleanup(func() {
		srv.CloseClientConnections()
		srv.Close()
		gw.Close()
		pool.Close()
	})
	e2 := &env{t: e.t, st: e.st, pool: pool, gw: gw, srv: srv, nsIDs: e.nsIDs, keys: e.keys, svIDs: e.svIDs}
	e2.reload()
	return e2
}

// listed returns the tool names a client sees, through tools/list or, in
// lazy mode, through an empty search.
func (c *client) listed(t *testing.T, lazy bool) []string {
	t.Helper()
	if lazy {
		return foundNames(c.search(t, map[string]any{"query": ""}))
	}
	return c.toolNames(t)
}

// tryCall calls a tool directly or, in lazy mode, through call_tool, and
// returns the result; a JSON-RPC error becomes an error result.
func (c *client) tryCall(t *testing.T, lazy bool, name string) *mcp.CallToolResult {
	t.Helper()
	if lazy {
		return c.callTool(t, name, nil)
	}
	res, err := c.cs.CallTool(context.Background(), &mcp.CallToolParams{Name: name})
	if err != nil {
		return &mcp.CallToolResult{IsError: true, Content: []mcp.Content{&mcp.TextContent{Text: err.Error()}}}
	}
	return res
}

func modes(t *testing.T, f func(t *testing.T, lazy bool)) {
	for _, lazy := range []bool{false, true} {
		name := "eager"
		if lazy {
			name = "lazy"
		}
		t.Run(name, func(t *testing.T) { f(t, lazy) })
	}
}

// A denied tool stays out of the last-known-good list of a server that is
// down, and a call to it says it is disabled, not that the server is down.
func TestDeniedToolNotKeptFromTheLastKnownGoodList(t *testing.T) {
	modes(t, func(t *testing.T, lazy bool) {
		f := newFakeUpstream(t, "a:")
		f.addMe()
		e := newEnv(t)
		e.addServer("tt", f)
		e.addNamespace("dev", "tt")
		e.setKeep("dev", true)
		e.setLazy("dev", lazy)
		c, err := e.connect("dev", e.keys["dev"], "")
		if err != nil {
			t.Fatal(err)
		}
		if got := c.listed(t, lazy); !slices.Contains(got, "tt__get_me") {
			t.Fatalf("setup: %v", got)
		}
		e.setFilter("tt", nil, []string{"get_me"})

		f.down.Store(true)
		f.http.CloseClientConnections()
		eventually(t, "tt down", func() bool {
			c.poke("tt__echo")
			return e.state("tt") == upstream.StateDown
		})
		got := c.listed(t, lazy)
		if slices.Contains(got, "tt__get_me") || !slices.Contains(got, "tt__echo") {
			t.Fatalf("tools while down = %v", got)
		}
		res := c.tryCall(t, lazy, "tt__get_me")
		if !res.IsError || !strings.Contains(text(res), "disabled by the gateway's configuration") {
			t.Fatalf("call while down = %q", text(res))
		}
	})
}

// After a restart, with the server still down, the stored list holds the
// denied tool but the gateway does not offer it.
func TestDeniedToolHiddenAfterARestart(t *testing.T) {
	modes(t, func(t *testing.T, lazy bool) {
		f := newFakeUpstream(t, "a:")
		f.addMe()
		e := newEnv(t)
		e.addServer("tt", f)
		e.addNamespace("dev", "tt")
		e.setKeep("dev", true)
		e.setLazy("dev", lazy)
		c, err := e.connect("dev", e.keys["dev"], "")
		if err != nil {
			t.Fatal(err)
		}
		if got := c.listed(t, lazy); !slices.Contains(got, "tt__get_me") {
			t.Fatalf("setup: %v", got)
		}
		// The catalog is stored with get_me in it, then the tool is denied.
		e.setFilter("tt", nil, []string{"get_me"})
		f.down.Store(true)
		f.http.CloseClientConnections()
		e2 := e.restart()
		cat, err := e.st.GetServerCatalog(context.Background(), e.svIDs["tt"])
		if err != nil || !strings.Contains(cat.ToolsJSON, `"get_me"`) {
			t.Fatalf("stored catalog = %+v, %v", cat, err)
		}
		c2, err := e2.connect("dev", e2.keys["dev"], "")
		if err != nil {
			t.Fatal(err)
		}
		got := c2.listed(t, lazy)
		if slices.Contains(got, "tt__get_me") || !slices.Contains(got, "tt__echo") {
			t.Fatalf("tools after the restart = %v", got)
		}
		res := c2.tryCall(t, lazy, "tt__get_me")
		if !res.IsError || !strings.Contains(text(res), "disabled by the gateway's configuration") {
			t.Fatalf("call after the restart = %q", text(res))
		}

		// The server comes back: still hidden, and calls never reach it.
		f.down.Store(false)
		eventually(t, "tt back", func() bool {
			return text(c2.tryCall(t, lazy, "tt__echo")) != "" && e2.state("tt") == upstream.StateOK
		})
		if got := c2.listed(t, lazy); slices.Contains(got, "tt__get_me") {
			t.Fatalf("tools after the server came back = %v", got)
		}
		n := f.calls.Load()
		if res := c2.tryCall(t, lazy, "tt__get_me"); !res.IsError {
			t.Fatal("the denied tool answered after the server came back")
		}
		if f.calls.Load() != n {
			t.Fatal("the denied call reached the upstream")
		}
	})
}

// A reconnected upstream session lists the tool again upstream; the gateway
// keeps it hidden and refused.
func TestDeniedToolHiddenAfterAReconnect(t *testing.T) {
	modes(t, func(t *testing.T, lazy bool) {
		f := newFakeUpstream(t, "a:")
		f.addMe()
		e := newEnv(t)
		e.addServer("tt", f)
		e.addNamespace("dev", "tt")
		e.setLazy("dev", lazy)
		e.setFilter("tt", nil, []string{"get_me"})
		c, err := e.connect("dev", e.keys["dev"], "")
		if err != nil {
			t.Fatal(err)
		}
		if got := c.listed(t, lazy); slices.Contains(got, "tt__get_me") || !slices.Contains(got, "tt__echo") {
			t.Fatalf("tools = %v", got)
		}
		before, _ := e.pool.Health(e.svIDs["tt"])
		e.pool.Restart(e.svIDs["tt"])
		eventually(t, "a new session", func() bool {
			c.listed(t, lazy) // a list warms the members up
			h, _ := e.pool.Health(e.svIDs["tt"])
			return h.State == upstream.StateOK && h.Since.After(before.Since)
		})
		if got := c.listed(t, lazy); slices.Contains(got, "tt__get_me") || !slices.Contains(got, "tt__echo") {
			t.Fatalf("tools after the reconnect = %v", got)
		}
		n := f.calls.Load()
		res := c.tryCall(t, lazy, "tt__get_me")
		if !res.IsError || !strings.Contains(text(res), "disabled by the gateway's configuration") {
			t.Fatalf("call after the reconnect = %q", text(res))
		}
		if f.calls.Load() != n {
			t.Fatal("the denied call reached the upstream")
		}
	})
}
