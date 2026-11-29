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

// setKeep sets a namespace's "keep unavailable tools" flag and reloads.
func (e *env) setKeep(slug string, keep bool) {
	e.t.Helper()
	ctx := context.Background()
	ns, err := e.st.GetNamespace(ctx, e.nsIDs[slug])
	if err != nil {
		e.t.Fatal(err)
	}
	ns.KeepUnavailableTools = keep
	if err := e.st.UpdateNamespace(ctx, ns); err != nil {
		e.t.Fatal(err)
	}
	e.reload()
}

func (e *env) state(name string) upstream.State {
	h, _ := e.pool.Health(e.svIDs[name])
	return h.State
}

// poke makes a call, so a lost upstream session is noticed even when it had
// no open event stream.
func (c *client) poke(tool string) {
	_, _ = c.cs.CallTool(context.Background(), &mcp.CallToolParams{Name: tool, Arguments: map[string]any{"text": "x"}})
}

func TestKeepUnavailableToolsListsAndExplains(t *testing.T) {
	alpha := newFakeUpstream(t, "alpha:")
	beta := newFakeUpstream(t, "beta:")
	e := newEnv(t)
	e.addServer("alpha", alpha)
	e.addServer("beta", beta)
	e.addNamespace("dev", "alpha", "beta")
	e.setKeep("dev", true)

	c, err := e.connect("dev", e.keys["dev"], "")
	if err != nil {
		t.Fatal(err)
	}
	if got := c.toolNames(t); !slices.Equal(got, []string{"alpha__echo", "beta__echo"}) {
		t.Fatalf("tools = %v", got)
	}
	time.Sleep(100 * time.Millisecond)
	before := c.changes.Load()

	beta.down.Store(true)
	beta.http.CloseClientConnections()
	eventually(t, "beta outage", func() bool {
		res := c.call(t, "beta__echo", "x")
		return res.IsError && e.state("beta") != upstream.StateOK
	})
	// Still listed, and calls explain themselves.
	if got := c.toolNames(t); !slices.Equal(got, []string{"alpha__echo", "beta__echo"}) {
		t.Fatalf("tools during the outage = %v", got)
	}
	eventually(t, "beta down", func() bool { return e.state("beta") == upstream.StateDown })
	res := c.call(t, "beta__echo", "x")
	msg := text(res)
	if !res.IsError || !strings.Contains(msg, "upstream server beta is ") || !strings.Contains(msg, " since ") {
		t.Fatalf("call during the outage = %q", msg)
	}
	if !strings.Contains(msg, "is down since") {
		t.Fatalf("message %q does not carry the state", msg)
	}
	if strings.Contains(msg, beta.http.URL) {
		t.Fatalf("message leaks the URL: %q", msg)
	}
	// The healthy member is unaffected.
	if got := text(c.call(t, "alpha__echo", "hi")); got != "alpha:hi" {
		t.Fatalf("alpha = %q", got)
	}

	// Recovery: live again, still no list-changed at any point.
	beta.down.Store(false)
	eventually(t, "beta back", func() bool { return e.state("beta") == upstream.StateOK })
	eventually(t, "beta answers", func() bool {
		return text(c.call(t, "beta__echo", "yo")) == "beta:yo"
	})
	time.Sleep(200 * time.Millisecond)
	if n := c.changes.Load() - before; n != 0 {
		t.Fatalf("%d list-changed notifications across the outage", n)
	}
}

func TestKeepOffHidesUnavailableTools(t *testing.T) {
	beta := newFakeUpstream(t, "beta:")
	e := newEnv(t)
	e.addServer("beta", beta)
	e.addNamespace("dev", "beta")
	e.setKeep("dev", false)
	c, err := e.connect("dev", e.keys["dev"], "")
	if err != nil {
		t.Fatal(err)
	}
	if got := c.toolNames(t); !slices.Equal(got, []string{"beta__echo"}) {
		t.Fatalf("tools = %v", got)
	}
	beta.down.Store(true)
	beta.http.CloseClientConnections()
	eventually(t, "beta tools to vanish", func() bool {
		c.poke("beta__echo")
		return len(c.toolNames(t)) == 0
	})
}

func TestChangingTheURLDropsTheOldCatalog(t *testing.T) {
	old := newFakeUpstream(t, "old:")
	moved := newFakeUpstream(t, "new:")
	moved.down.Store(true)
	e := newEnv(t)
	e.addServer("beta", old)
	e.addNamespace("dev", "beta")
	e.setKeep("dev", true)
	c, err := e.connect("dev", e.keys["dev"], "")
	if err != nil {
		t.Fatal(err)
	}
	if got := c.toolNames(t); !slices.Equal(got, []string{"beta__echo"}) {
		t.Fatalf("tools = %v", got)
	}

	ctx := context.Background()
	sv, _ := e.st.GetServer(ctx, e.svIDs["beta"])
	sv.URL = moved.http.URL
	if err := e.st.UpdateServer(ctx, sv); err != nil {
		t.Fatal(err)
	}
	e.reload()
	eventually(t, "the old tools to go", func() bool { return len(c.toolNames(t)) == 0 })
}

func TestDisabledAndRemovedMembersVanish(t *testing.T) {
	beta := newFakeUpstream(t, "beta:")
	e := newEnv(t)
	e.addServer("beta", beta)
	e.addNamespace("dev", "beta")
	e.setKeep("dev", true)
	c, err := e.connect("dev", e.keys["dev"], "")
	if err != nil {
		t.Fatal(err)
	}
	if got := c.toolNames(t); len(got) != 1 {
		t.Fatalf("tools = %v", got)
	}
	ctx := context.Background()
	sv, _ := e.st.GetServer(ctx, e.svIDs["beta"])
	sv.Enabled = false
	if err := e.st.UpdateServer(ctx, sv); err != nil {
		t.Fatal(err)
	}
	e.reload()
	if got := c.toolNames(t); len(got) != 0 {
		t.Fatalf("disabled server still listed: %v", got)
	}
	sv.Enabled = true
	_ = e.st.UpdateServer(ctx, sv)
	e.reload()
	eventually(t, "beta back", func() bool { return len(c.toolNames(t)) == 1 })
	e.setServers("dev")
	e.reload()
	if got := c.toolNames(t); len(got) != 0 {
		t.Fatalf("non-member still listed: %v", got)
	}
}

// After a restart the gateway has no live lists, but the store has them.
func TestCatalogSurvivesARestart(t *testing.T) {
	alpha := newFakeUpstream(t, "alpha:")
	e := newEnv(t)
	e.addServer("alpha", alpha)
	e.addNamespace("dev", "alpha")
	e.setKeep("dev", true)
	c, err := e.connect("dev", e.keys["dev"], "")
	if err != nil {
		t.Fatal(err)
	}
	if got := c.toolNames(t); len(got) != 1 {
		t.Fatalf("tools = %v", got)
	}
	// Closing the gateway flushes the stored list.
	e.gw.Close()
	e.pool.Close()
	cat, err := e.st.GetServerCatalog(context.Background(), e.svIDs["alpha"])
	if err != nil || cat.URL != alpha.http.URL || !strings.Contains(cat.ToolsJSON, `"echo"`) {
		t.Fatalf("stored catalog = %+v, %v", cat, err)
	}

	alpha.down.Store(true)
	alpha.http.CloseClientConnections()
	pool := upstream.New(upstream.Options{Logger: quiet(), LazyConnect: true,
		MinBackoff: 20 * time.Millisecond, MaxBackoff: 50 * time.Millisecond})
	gw := New(e.st, pool, Options{Logger: quiet(), ListTimeout: 2 * time.Second})
	mux := http.NewServeMux()
	mux.Handle("/n/{slug}/mcp", gw)
	srv := httptest.NewServer(mux)
	t.Cleanup(func() {
		srv.CloseClientConnections()
		srv.Close()
		gw.Close()
		pool.Close()
	})
	e2 := &env{t: t, st: e.st, pool: pool, gw: gw, srv: srv, nsIDs: e.nsIDs, keys: e.keys, svIDs: e.svIDs}
	e2.reload()

	c2, err := e2.connect("dev", e2.keys["dev"], "")
	if err != nil {
		t.Fatal(err)
	}
	if got := c2.toolNames(t); !slices.Equal(got, []string{"alpha__echo"}) {
		t.Fatalf("tools after the restart = %v", got)
	}
	res := c2.call(t, "alpha__echo", "x")
	if !res.IsError || !strings.Contains(text(res), "upstream server alpha is down since") {
		t.Fatalf("call = %q", text(res))
	}
}
