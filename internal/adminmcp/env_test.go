package adminmcp

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/Fabrimat/CentralMCP/internal/admin"
	"github.com/Fabrimat/CentralMCP/internal/control"
	"github.com/Fabrimat/CentralMCP/internal/gateway"
	"github.com/Fabrimat/CentralMCP/internal/httpserver"
	"github.com/Fabrimat/CentralMCP/internal/oauth"
	"github.com/Fabrimat/CentralMCP/internal/store"
	"github.com/Fabrimat/CentralMCP/internal/upstream"
)

func quiet() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

type countingReloader struct {
	gw *gateway.Gateway
	n  atomic.Int32
}

func (c *countingReloader) Reload(ctx context.Context) error {
	c.n.Add(1)
	return c.gw.Reload(ctx)
}

// fakeOAuth stands in for the OAuth manager.
type fakeOAuth struct {
	started, disconnected, completed atomic.Int32
	manual                           bool
	completeErr                      error
	status                           oauth.Status
}

func (f *fakeOAuth) Start(context.Context, int64) (*oauth.StartResult, error) {
	f.started.Add(1)
	return &oauth.StartResult{AuthURL: "https://provider.example/authorize?state=abc", ManualCompletion: f.manual}, nil
}

func (f *fakeOAuth) CompleteManual(context.Context, int64, string) error {
	f.completed.Add(1)
	return f.completeErr
}

func (f *fakeOAuth) Disconnect(context.Context, int64) error { f.disconnected.Add(1); return nil }

func (f *fakeOAuth) Status(context.Context, *store.Server) oauth.Status { return f.status }

type env struct {
	t       *testing.T
	st      *store.Store
	pool    *upstream.Pool
	gw      *gateway.Gateway
	reloads *countingReloader
	oauth   *fakeOAuth
	handler *Handler
	srv     *httptest.Server
	key     string // an admin key
}

func newEnv(t *testing.T) *env { t.Helper(); return newEnvWith(t, nil) }

// newEnvWith is newEnv with changes to the handler options; the store is
// passed so options can use it.
func newEnvWith(t *testing.T, opts func(*Options, *store.Store)) *env {
	t.Helper()
	k := make([]byte, 32)
	_, _ = rand.Read(k)
	st, err := store.Open(context.Background(), t.TempDir(), k)
	if err != nil {
		t.Fatal(err)
	}
	pool := upstream.New(upstream.Options{Logger: quiet(), LazyConnect: true, MinBackoff: 20 * time.Millisecond, MaxBackoff: 50 * time.Millisecond})
	gw := gateway.New(st, pool, gateway.Options{Logger: quiet()})
	if err := gw.Reload(context.Background()); err != nil {
		t.Fatal(err)
	}
	rl := &countingReloader{gw: gw}
	fo := &fakeOAuth{}
	svc := &control.Service{Store: st, Upstreams: pool, OAuth: fo, Reloader: rl, Log: quiet()}
	adm, err := admin.New(st, pool, rl, admin.Options{Password: "correct horse", PublicURL: "https://mcp.example.test", Logger: quiet(), OAuth: fo})
	if err != nil {
		t.Fatal(err)
	}
	o := Options{Logger: quiet(), PublicURL: "https://mcp.example.test", TouchInterval: 20 * time.Millisecond}
	if opts != nil {
		opts(&o, st)
	}
	h := New(svc, st, o)
	srv := httptest.NewServer(httpserver.New(httpserver.Deps{DB: st, Upstreams: pool, Gateway: gw, Admin: adm, AdminMCP: h}))
	_, key, err := st.CreateAdminKey(context.Background(), "test")
	if err != nil {
		t.Fatal(err)
	}
	e := &env{t: t, st: st, pool: pool, gw: gw, reloads: rl, oauth: fo, handler: h, srv: srv, key: key}
	t.Cleanup(func() {
		srv.CloseClientConnections()
		srv.Close()
		h.Close()
		gw.Close()
		pool.Close()
		st.Close()
	})
	return e
}

type bearerTransport struct {
	key  string
	base http.RoundTripper
}

func (b bearerTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer "+b.key)
	return b.base.RoundTrip(r)
}

// connect opens an MCP client session with the given key.
func (e *env) connect(key string) *mcp.ClientSession {
	e.t.Helper()
	cs, err := e.tryConnect(e.srv.URL+"/admin/mcp", key)
	if err != nil {
		e.t.Fatal(err)
	}
	e.t.Cleanup(func() { _ = cs.Close() })
	return cs
}

func (e *env) tryConnect(endpoint, key string) (*mcp.ClientSession, error) {
	c := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "1"}, nil)
	return c.Connect(context.Background(), &mcp.StreamableClientTransport{
		Endpoint:   endpoint,
		HTTPClient: &http.Client{Transport: bearerTransport{key: key, base: http.DefaultTransport}},
	}, nil)
}

// call runs a tool and returns its result.
func call(t *testing.T, cs *mcp.ClientSession, name string, args map[string]any) *mcp.CallToolResult {
	t.Helper()
	res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return res
}

// ok runs a tool that must succeed and decodes its structured output.
func ok(t *testing.T, cs *mcp.ClientSession, name string, args map[string]any, out any) *mcp.CallToolResult {
	t.Helper()
	res := call(t, cs, name, args)
	if res.IsError {
		t.Fatalf("%s failed: %s", name, text(res))
	}
	if out != nil {
		b, err := json.Marshal(res.StructuredContent)
		if err != nil || json.Unmarshal(b, out) != nil {
			t.Fatalf("%s: structured content %v: %v", name, res.StructuredContent, err)
		}
	}
	return res
}

// fails runs a tool that must fail and returns the error text.
func fails(t *testing.T, cs *mcp.ClientSession, name string, args map[string]any) string {
	t.Helper()
	res := call(t, cs, name, args)
	if !res.IsError {
		t.Fatalf("%s succeeded, want an error: %s", name, text(res))
	}
	return text(res)
}

func text(res *mcp.CallToolResult) string {
	var s string
	for _, c := range res.Content {
		if tc, ok := c.(*mcp.TextContent); ok {
			s += tc.Text + "\n"
		}
	}
	return s
}

func jsonMarshal(v any) ([]byte, error) { return json.Marshal(v) }
