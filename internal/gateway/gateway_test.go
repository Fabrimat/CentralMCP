package gateway

import (
	"context"
	"crypto/rand"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/Fabrimat/CentralMCP/internal/store"
	"github.com/Fabrimat/CentralMCP/internal/upstream"
)

func quiet() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

// fakeUpstream is an upstream MCP server on httptest.
type fakeUpstream struct {
	server *mcp.Server
	http   *httptest.Server
	down   atomic.Bool
	calls  atomic.Int32 // tools/call requests that reached a tool
}

type textIn struct {
	Text string `json:"text"`
}

func newFakeUpstream(t *testing.T, prefix string) *fakeUpstream {
	t.Helper()
	return newFakeUpstreamWith(t, prefix, nil)
}

// newFakeUpstreamWith is newFakeUpstream with extra setup of the server.
func newFakeUpstreamWith(t *testing.T, prefix string, setup func(*mcp.Server)) *fakeUpstream {
	t.Helper()
	f := &fakeUpstream{server: mcp.NewServer(&mcp.Implementation{Name: "fake", Version: "1"}, nil)}
	if setup != nil {
		setup(f.server)
	}
	mcp.AddTool(f.server, &mcp.Tool{Name: "echo", Description: "echo"},
		func(_ context.Context, _ *mcp.CallToolRequest, in textIn) (*mcp.CallToolResult, any, error) {
			f.calls.Add(1)
			return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: prefix + in.Text}}}, nil, nil
		})
	h := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return f.server }, nil)
	f.http = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if f.down.Load() {
			http.Error(w, "down", http.StatusServiceUnavailable)
			return
		}
		h.ServeHTTP(w, r)
	}))
	t.Cleanup(func() {
		f.http.CloseClientConnections()
		f.http.Close()
	})
	return f
}

// env is a store, a pool, a gateway and an HTTP server in front of it.
type env struct {
	t     *testing.T
	st    *store.Store
	pool  *upstream.Pool
	gw    *Gateway
	srv   *httptest.Server
	nsIDs map[string]int64
	keys  map[string]string
	svIDs map[string]int64
}

func newEnv(t *testing.T) *env { t.Helper(); return newEnvWith(t, nil) }

// newEnvWith is newEnv with changes to the gateway options.
func newEnvWith(t *testing.T, opts func(*Options)) *env {
	t.Helper()
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	st, err := store.Open(context.Background(), t.TempDir(), key)
	if err != nil {
		t.Fatal(err)
	}
	pool := upstream.New(upstream.Options{
		Logger:      quiet(),
		LazyConnect: true,
		MinBackoff:  20 * time.Millisecond,
		MaxBackoff:  50 * time.Millisecond,
	})
	o := Options{Logger: quiet(), ListTimeout: 2 * time.Second, TouchInterval: 50 * time.Millisecond}
	if opts != nil {
		opts(&o)
	}
	gw := New(st, pool, o)
	mux := http.NewServeMux()
	mux.Handle("/n/{slug}/mcp", gw)
	mux.Handle("/mcp", gw)
	srv := httptest.NewServer(mux)
	e := &env{t: t, st: st, pool: pool, gw: gw, srv: srv,
		nsIDs: map[string]int64{}, keys: map[string]string{}, svIDs: map[string]int64{}}
	t.Cleanup(func() {
		srv.CloseClientConnections()
		srv.Close()
		gw.Close()
		pool.Close()
		st.Close()
	})
	return e
}

func (e *env) addServer(name string, f *fakeUpstream) {
	e.t.Helper()
	sv := &store.Server{Name: name, URL: f.http.URL, Transport: store.TransportStreamableHTTP,
		AuthMode: store.AuthNone, Enabled: true}
	if err := e.st.CreateServer(context.Background(), sv); err != nil {
		e.t.Fatal(err)
	}
	e.svIDs[name] = sv.ID
}

func (e *env) addNamespace(slug string, servers ...string) {
	e.t.Helper()
	ctx := context.Background()
	ns := &store.Namespace{Slug: slug, Name: slug}
	if err := e.st.CreateNamespace(ctx, ns); err != nil {
		e.t.Fatal(err)
	}
	e.nsIDs[slug] = ns.ID
	e.setServers(slug, servers...)
	_, plain, err := e.st.CreateAPIKey(ctx, ns.ID, "test")
	if err != nil {
		e.t.Fatal(err)
	}
	e.keys[slug] = plain
}

func (e *env) setServers(slug string, servers ...string) {
	e.t.Helper()
	var ids []int64
	for _, s := range servers {
		ids = append(ids, e.svIDs[s])
	}
	if err := e.st.SetNamespaceServers(context.Background(), e.nsIDs[slug], ids); err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) reload() {
	e.t.Helper()
	if err := e.gw.Reload(context.Background()); err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) url(slug string) string { return e.srv.URL + "/n/" + slug + "/mcp" }

type headerTransport struct {
	key  string
	base http.RoundTripper
}

func (h headerTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	if h.key != "" {
		r.Header.Set("Authorization", "Bearer "+h.key)
	}
	return h.base.RoundTrip(r)
}

// client connects an SDK client to a namespace and counts list-changed
// notifications.
type client struct {
	cs      *mcp.ClientSession
	changes atomic.Int32
}

func (e *env) connect(slug, key, protocol string) (*client, error) {
	return e.connectURL(e.url(slug), key, protocol)
}

// connectKey connects to the single endpoint, /mcp.
func (e *env) connectKey(key, protocol string) (*client, error) {
	return e.connectURL(e.srv.URL+"/mcp", key, protocol)
}

func (e *env) connectURL(endpoint, key, protocol string) (*client, error) {
	c := &client{}
	mc := mcp.NewClient(&mcp.Implementation{Name: "test-client", Version: "1"}, &mcp.ClientOptions{
		ToolListChangedHandler: func(context.Context, *mcp.ToolListChangedRequest) { c.changes.Add(1) },
	})
	tr := &mcp.StreamableClientTransport{
		Endpoint:   endpoint,
		HTTPClient: &http.Client{Transport: headerTransport{key: key, base: http.DefaultTransport}},
		MaxRetries: -1,
	}
	cs, err := mc.Connect(context.Background(), tr, &mcp.ClientSessionOptions{ProtocolVersion: protocol})
	if err != nil {
		return nil, err
	}
	e.t.Cleanup(func() { _ = cs.Close() })
	c.cs = cs
	return c, nil
}

func (c *client) toolNames(t *testing.T) []string {
	t.Helper()
	res, err := c.cs.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, tl := range res.Tools {
		out = append(out, tl.Name)
	}
	slices.Sort(out)
	return out
}

func (c *client) call(t *testing.T, name, text string) *mcp.CallToolResult {
	t.Helper()
	res, err := c.cs.CallTool(context.Background(), &mcp.CallToolParams{Name: name, Arguments: map[string]any{"text": text}})
	if err != nil {
		t.Fatalf("call %s: %v", name, err)
	}
	return res
}

func text(res *mcp.CallToolResult) string {
	var b strings.Builder
	for _, c := range res.Content {
		if tc, ok := c.(*mcp.TextContent); ok {
			b.WriteString(tc.Text)
		}
	}
	return b.String()
}

func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// End to end: client SDK -> gateway -> two fake upstreams, one down.
func TestEndToEnd(t *testing.T) {
	for _, protocol := range []string{"", "2025-11-25"} {
		name := protocol
		if name == "" {
			name = "latest"
		}
		t.Run(name, func(t *testing.T) {
			alpha := newFakeUpstream(t, "alpha:")
			beta := newFakeUpstream(t, "beta:")
			beta.down.Store(true)

			e := newEnv(t)
			e.addServer("alpha", alpha)
			e.addServer("beta", beta)
			e.addNamespace("dev", "alpha", "beta")
			e.reload()

			c, err := e.connect("dev", e.keys["dev"], protocol)
			if err != nil {
				t.Fatal(err)
			}

			// The down server is skipped, not fatal.
			if got := c.toolNames(t); !slices.Equal(got, []string{"alpha__echo"}) {
				t.Fatalf("tools = %v", got)
			}
			if got := text(c.call(t, "alpha__echo", "hi")); got != "alpha:hi" {
				t.Fatalf("alpha__echo = %q", got)
			}
			// A down member's tool gets a tool error naming the server.
			res := c.call(t, "beta__echo", "x")
			if !res.IsError || !strings.Contains(text(res), `"beta" is down`) {
				t.Fatalf("beta__echo while down = %+v", text(res))
			}
			// A healthy member's missing tool is still unknown.
			if _, err := c.cs.CallTool(context.Background(), &mcp.CallToolParams{Name: "alpha__nope"}); err == nil {
				t.Fatal("alpha__nope should be an unknown tool")
			}

			// The down server recovers: its tools appear and the client is told.
			before := c.changes.Load()
			beta.down.Store(false)
			eventually(t, "beta tools", func() bool {
				return slices.Equal(c.toolNames(t), []string{"alpha__echo", "beta__echo"})
			})
			eventually(t, "list-changed for beta", func() bool { return c.changes.Load() > before })
			if got := text(c.call(t, "beta__echo", "yo")); got != "beta:yo" {
				t.Fatalf("beta__echo = %q", got)
			}

			// An upstream adds a tool: it reaches the client. Let the
			// notifications of the recovery above arrive first, or they
			// would be taken for this one.
			time.Sleep(200 * time.Millisecond)
			before = c.changes.Load()
			alpha.server.AddTool(&mcp.Tool{Name: "added", InputSchema: map[string]any{"type": "object"}},
				func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
					return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "added!"}}}, nil
				})
			eventually(t, "list-changed for added", func() bool { return c.changes.Load() > before })
			if got := c.toolNames(t); !slices.Equal(got, []string{"alpha__added", "alpha__echo", "beta__echo"}) {
				t.Fatalf("tools = %v", got)
			}

			// Steady state: listing again sends no notifications.
			time.Sleep(100 * time.Millisecond)
			before = c.changes.Load()
			for range 5 {
				c.toolNames(t)
			}
			time.Sleep(200 * time.Millisecond)
			if n := c.changes.Load() - before; n != 0 {
				t.Fatalf("%d list-changed notifications in steady state", n)
			}

			// A server leaving the namespace takes its tools at once.
			e.setServers("dev", "alpha")
			e.reload()
			if got := c.toolNames(t); slices.Contains(got, "beta__echo") {
				t.Fatalf("beta still listed after removal: %v", got)
			}
			if _, err := c.cs.CallTool(context.Background(), &mcp.CallToolParams{Name: "beta__echo"}); err == nil {
				t.Fatal("beta__echo still callable after removal")
			}
		})
	}
}

func TestUpstreamLostMidSession(t *testing.T) {
	alpha := newFakeUpstream(t, "alpha:")
	e := newEnv(t)
	e.addServer("alpha", alpha)
	e.addNamespace("dev", "alpha")
	e.reload()
	c, err := e.connect("dev", e.keys["dev"], "")
	if err != nil {
		t.Fatal(err)
	}
	c.toolNames(t)

	alpha.down.Store(true)
	alpha.http.CloseClientConnections()
	res, err := c.cs.CallTool(context.Background(), &mcp.CallToolParams{Name: "alpha__echo", Arguments: map[string]any{"text": "x"}})
	if err != nil {
		t.Fatalf("an unreachable upstream should be a tool error, got %v", err)
	}
	if !res.IsError || !strings.Contains(text(res), "unavailable") {
		t.Fatalf("result = %+v", res)
	}
	if strings.Contains(text(res), alpha.http.URL[len("http://"):]+"/") {
		t.Fatal("tool error leaks the upstream URL path")
	}
	// Its tools go away until it is back.
	eventually(t, "alpha tools removed", func() bool { return len(c.toolNames(t)) == 0 })
}

func TestAuthentication(t *testing.T) {
	alpha := newFakeUpstream(t, "")
	e := newEnv(t)
	e.addServer("alpha", alpha)
	e.addNamespace("dev", "alpha")
	e.addNamespace("other", "alpha")
	e.reload()

	post := func(url, auth string) int {
		req, _ := http.NewRequest(http.MethodPost, url, strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode == http.StatusUnauthorized && resp.Header.Get("WWW-Authenticate") == "" {
			t.Error("401 without WWW-Authenticate")
		}
		return resp.StatusCode
	}
	for name, tc := range map[string]struct{ url, auth string }{
		"no key":              {e.url("dev"), ""},
		"wrong scheme":        {e.url("dev"), "Basic " + e.keys["dev"]},
		"unknown key":         {e.url("dev"), "Bearer cmcp_nope"},
		"other namespace key": {e.url("dev"), "Bearer " + e.keys["other"]},
		"unknown slug":        {e.url("missing"), "Bearer " + e.keys["dev"]},
		"unknown slug no key": {e.url("missing"), ""},
	} {
		if code := post(tc.url, tc.auth); code != http.StatusUnauthorized {
			t.Errorf("%s: status %d, want 401", name, code)
		}
	}
	if _, err := e.connect("dev", e.keys["other"], ""); err == nil {
		t.Fatal("connected with another namespace's key")
	}
	if _, err := e.connect("dev", e.keys["dev"], ""); err != nil {
		t.Fatalf("valid key rejected: %v", err)
	}

	// last_used_at is written in the background.
	eventually(t, "last_used_at", func() bool {
		keys, err := e.st.ListAPIKeys(context.Background(), e.nsIDs["dev"])
		return err == nil && len(keys) == 1 && !keys[0].LastUsedAt.IsZero()
	})
}

// A session opened in one namespace cannot be used through another, even
// with a valid key for the other one.
func TestSessionsDoNotCrossNamespaces(t *testing.T) {
	alpha := newFakeUpstream(t, "")
	e := newEnv(t)
	e.addServer("alpha", alpha)
	e.addNamespace("dev", "alpha")
	e.addNamespace("other")
	e.reload()

	c, err := e.connect("dev", e.keys["dev"], "2025-11-25")
	if err != nil {
		t.Fatal(err)
	}
	sid := c.cs.ID()
	if sid == "" {
		t.Fatal("no session ID on the legacy protocol")
	}
	req, _ := http.NewRequest(http.MethodPost, e.url("other"),
		strings.NewReader(`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"alpha__echo","arguments":{"text":"x"}}}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("Authorization", "Bearer "+e.keys["other"])
	req.Header.Set("Mcp-Session-Id", sid)
	req.Header.Set("Mcp-Protocol-Version", "2025-11-25")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("session replayed across namespaces: %d %s", resp.StatusCode, body)
	}
	// The same request on the session's own namespace works, so the 404
	// above is about the namespace, not a malformed request.
	req2, _ := http.NewRequest(http.MethodPost, e.url("dev"),
		strings.NewReader(`{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"alpha__echo","arguments":{"text":"x"}}}`))
	req2.Header = req.Header.Clone()
	req2.Header.Set("Authorization", "Bearer "+e.keys["dev"])
	resp2, err := http.DefaultClient.Do(req2)
	if err != nil {
		t.Fatal(err)
	}
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("same request on its own namespace: %d", resp2.StatusCode)
	}
}

func TestInvalidUpstreamToolIsSkipped(t *testing.T) {
	s := mcp.NewServer(&mcp.Implementation{Name: "x", Version: "1"}, &mcp.ServerOptions{Logger: quiet()})
	h := func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) { return nil, nil }
	for name, tool := range map[string]*mcp.Tool{
		"no schema":         {Name: "a"},
		"non-object schema": {Name: "b", InputSchema: map[string]any{"type": "string"}},
		"unmarshalable":     {Name: "c", InputSchema: map[string]any{"type": "object"}, OutputSchema: func() {}},
	} {
		if err := addTool(s, tool, h); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
	if err := addTool(s, &mcp.Tool{Name: "ok", InputSchema: map[string]any{"type": "object"}}, h); err != nil {
		t.Fatal(err)
	}
}

// gw.Close must end every event stream, so that http.Server.Shutdown can
// return instead of waiting for its timeout.
func TestCloseLetsShutdownFinish(t *testing.T) {
	alpha := newFakeUpstream(t, "")
	e := newEnv(t)
	e.addServer("alpha", alpha)
	e.addNamespace("dev", "alpha")
	e.reload()
	for _, protocol := range []string{"", "2025-11-25", ""} {
		c, err := e.connect("dev", e.keys["dev"], protocol)
		if err != nil {
			t.Fatal(err)
		}
		c.toolNames(t)
	}
	time.Sleep(100 * time.Millisecond) // let the event streams open

	e.gw.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := e.srv.Config.Shutdown(ctx); err != nil {
		t.Fatalf("Shutdown after gw.Close: %v", err)
	}
}

func TestCloseIsPrompt(t *testing.T) {
	alpha := newFakeUpstream(t, "")
	e := newEnv(t)
	e.addServer("alpha", alpha)
	e.addNamespace("dev", "alpha")
	e.reload()
	var clients []*client
	for range 3 {
		c, err := e.connect("dev", e.keys["dev"], "2025-11-25")
		if err != nil {
			t.Fatal(err)
		}
		c.toolNames(t)
		clients = append(clients, c)
	}
	done := make(chan struct{})
	go func() { e.gw.Close(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Close hangs")
	}
	var wg sync.WaitGroup
	for _, c := range clients {
		wg.Go(func() {
			if _, err := c.cs.ListTools(context.Background(), nil); err == nil {
				t.Error("session still usable after Close")
			}
		})
	}
	wg.Wait()
	if err := e.gw.Reload(context.Background()); err == nil || errors.Is(err, context.Canceled) {
		t.Fatalf("Reload after Close: %v", err)
	}
	// While shutting down, requests get 503, not a misleading 401.
	req, _ := http.NewRequest(http.MethodPost, e.url("dev"), strings.NewReader(`{}`))
	req.Header.Set("Authorization", "Bearer "+e.keys["dev"])
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("after Close: status %d, want 503", resp.StatusCode)
	}
}

func addCatalog(f *fakeUpstream, label string) {
	f.server.AddPrompt(&mcp.Prompt{Name: "greet", Arguments: []*mcp.PromptArgument{{Name: "who"}}},
		func(_ context.Context, req *mcp.GetPromptRequest) (*mcp.GetPromptResult, error) {
			return &mcp.GetPromptResult{Messages: []*mcp.PromptMessage{{Role: "user",
				Content: &mcp.TextContent{Text: label + " greets " + req.Params.Arguments["who"]}}}}, nil
		})
	read := func(_ context.Context, req *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
		return &mcp.ReadResourceResult{Contents: []*mcp.ResourceContents{{URI: req.Params.URI, Text: label + ":" + req.Params.URI}}}, nil
	}
	f.server.AddResource(&mcp.Resource{Name: "shared", URI: "file:///shared.txt"}, read)
	f.server.AddResource(&mcp.Resource{Name: "own", URI: "file:///" + label + ".txt"}, read)
	f.server.AddResourceTemplate(&mcp.ResourceTemplate{Name: "items", URITemplate: label + "://items/{id}"}, read)
}

func TestPromptsAndResources(t *testing.T) {
	alpha := newFakeUpstream(t, "")
	beta := newFakeUpstream(t, "")
	addCatalog(alpha, "alpha")
	addCatalog(beta, "beta")
	e := newEnv(t)
	e.addServer("alpha", alpha)
	e.addServer("beta", beta)
	e.addNamespace("dev", "alpha", "beta")
	e.reload()

	var promptChanges atomic.Int32
	mc := mcp.NewClient(&mcp.Implementation{Name: "c", Version: "1"}, &mcp.ClientOptions{
		PromptListChangedHandler: func(context.Context, *mcp.PromptListChangedRequest) { promptChanges.Add(1) },
	})
	cs, err := mc.Connect(context.Background(), &mcp.StreamableClientTransport{Endpoint: e.url("dev"),
		HTTPClient: &http.Client{Transport: headerTransport{key: e.keys["dev"], base: http.DefaultTransport}}, MaxRetries: -1}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer cs.Close()
	ctx := context.Background()

	prompts, err := cs.ListPrompts(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, p := range prompts.Prompts {
		names = append(names, p.Name)
	}
	slices.Sort(names)
	if !slices.Equal(names, []string{"alpha__greet", "beta__greet"}) {
		t.Fatalf("prompts = %v", names)
	}
	got, err := cs.GetPrompt(ctx, &mcp.GetPromptParams{Name: "beta__greet", Arguments: map[string]string{"who": "you"}})
	if err != nil {
		t.Fatal(err)
	}
	if txt := got.Messages[0].Content.(*mcp.TextContent).Text; txt != "beta greets you" {
		t.Fatalf("prompt = %q", txt)
	}

	res, err := cs.ListResources(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	var uris []string
	for _, r := range res.Resources {
		uris = append(uris, r.URI)
	}
	slices.Sort(uris)
	if !slices.Equal(uris, []string{"file:///alpha.txt", "file:///beta.txt", "file:///shared.txt"}) {
		t.Fatalf("resources = %v", uris)
	}
	read := func(uri string) string {
		t.Helper()
		r, err := cs.ReadResource(ctx, &mcp.ReadResourceParams{URI: uri})
		if err != nil {
			t.Fatalf("read %s: %v", uri, err)
		}
		return r.Contents[0].Text
	}
	if got := read("file:///beta.txt"); got != "beta:file:///beta.txt" {
		t.Fatalf("beta resource = %q", got)
	}
	// On a URI clash the member that sorts first wins.
	if got := read("file:///shared.txt"); got != "alpha:file:///shared.txt" {
		t.Fatalf("shared resource = %q", got)
	}
	if got := read("beta://items/42"); got != "beta:beta://items/42" {
		t.Fatalf("template read = %q", got)
	}

	// A prompt added upstream reaches the client.
	before := promptChanges.Load()
	alpha.server.AddPrompt(&mcp.Prompt{Name: "new"}, func(context.Context, *mcp.GetPromptRequest) (*mcp.GetPromptResult, error) {
		return &mcp.GetPromptResult{}, nil
	})
	eventually(t, "prompt list-changed", func() bool { return promptChanges.Load() > before })
	prompts, _ = cs.ListPrompts(ctx, nil)
	if len(prompts.Prompts) != 3 {
		t.Fatalf("prompts after add = %d", len(prompts.Prompts))
	}

	// A member that goes away takes its resources with it.
	e.setServers("dev", "alpha")
	e.reload()
	res, _ = cs.ListResources(ctx, nil)
	if len(res.Resources) != 2 {
		t.Fatalf("resources after removing beta = %d", len(res.Resources))
	}
	if _, err := cs.ReadResource(ctx, &mcp.ReadResourceParams{URI: "beta://items/1"}); err == nil {
		t.Fatal("beta template still readable")
	}
}

// A member's catch-all template must not capture reads of a resource that
// another member listed.
func TestTemplatesDoNotShadowListedResources(t *testing.T) {
	alpha := newFakeUpstream(t, "")
	beta := newFakeUpstream(t, "")
	addCatalog(alpha, "alpha")
	beta.server.AddResourceTemplate(&mcp.ResourceTemplate{Name: "all", URITemplate: "file:///{+path}"},
		func(_ context.Context, req *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
			return &mcp.ReadResourceResult{Contents: []*mcp.ResourceContents{{URI: req.Params.URI, Text: "beta captured it"}}}, nil
		})
	e := newEnv(t)
	e.addServer("alpha", alpha)
	e.addServer("beta", beta)
	e.addNamespace("dev", "alpha", "beta")
	e.reload()
	c, err := e.connect("dev", e.keys["dev"], "")
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err := c.cs.ListResources(ctx, nil); err != nil {
		t.Fatal(err)
	}
	r, err := c.cs.ReadResource(ctx, &mcp.ReadResourceParams{URI: "file:///alpha.txt"})
	if err != nil {
		t.Fatal(err)
	}
	if got := r.Contents[0].Text; got != "alpha:file:///alpha.txt" {
		t.Fatalf("listed resource read by %q", got)
	}
}
