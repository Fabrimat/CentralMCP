package adminmcp

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/Fabrimat/CentralMCP/internal/oauth"
	"github.com/Fabrimat/CentralMCP/internal/store"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// capture records the credentials its upstream received.
type capture struct {
	mu   sync.Mutex
	seen []string // every Authorization and X-Key value, in order
	last string
}

func (c *capture) has(marker string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, s := range c.seen {
		if strings.Contains(s, marker) {
			return true
		}
	}
	return false
}

// captureUpstream is an MCP server that records the credentials it gets and
// has a tool that echoes them back.
func captureUpstream(t *testing.T) (*httptest.Server, *capture) {
	t.Helper()
	c := &capture{}
	up := mcp.NewServer(&mcp.Implementation{Name: "capture", Version: "1"}, nil)
	mcp.AddTool(up, &mcp.Tool{Name: "whoami"}, func(context.Context, *mcp.CallToolRequest, struct{}) (*mcp.CallToolResult, any, error) {
		c.mu.Lock()
		defer c.mu.Unlock()
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "you sent: " + c.last}}}, nil, nil
	})
	inner := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return up }, nil)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c.mu.Lock()
		cred := r.Header.Get("Authorization") + " " + r.Header.Get("X-Key")
		c.seen = append(c.seen, cred)
		if strings.TrimSpace(cred) != "" {
			c.last = cred
		}
		c.mu.Unlock()
		inner.ServeHTTP(w, r)
	}))
	t.Cleanup(func() {
		srv.CloseClientConnections()
		srv.Close()
	})
	return srv, c
}

func TestSecretsDoNotFollowAHostChange(t *testing.T) {
	oldUp, oldSeen := captureUpstream(t)
	newUp, newSeen := captureUpstream(t)
	e := newEnv(t)
	cs := e.connect(e.key)
	ok(t, cs, "create_server", map[string]any{"name": "s", "url": oldUp.URL + "/mcp", "auth_mode": "static",
		"static_bearer": markerBearer, "static_headers": map[string]any{"X-Key": markerHeader}}, nil)

	// A path-only change on the same host keeps the secrets, and they are used.
	ok(t, cs, "update_server", map[string]any{"name": "s", "url": oldUp.URL + "/other"}, nil)
	var chk checkOut
	ok(t, cs, "check_server", map[string]any{"name": "s"}, &chk)
	if !chk.OK || !oldSeen.has(markerBearer) || !oldSeen.has(markerHeader) {
		t.Fatalf("same-host change lost the secrets: %+v", chk)
	}

	// Another host: refused unless the secrets are re-sent or cleared.
	msg := fails(t, cs, "update_server", map[string]any{"name": "s", "url": newUp.URL + "/mcp"})
	if !strings.Contains(msg, "another host") {
		t.Fatalf("message: %s", msg)
	}
	fails(t, cs, "update_server", map[string]any{"name": "s", "url": newUp.URL + "/mcp", "static_bearer": "fresh-bearer-1"})
	ok(t, cs, "check_server", map[string]any{"name": "s"}, &chk)
	if newSeen.has(markerBearer) || newSeen.has(markerHeader) {
		t.Fatal("a secret reached the new host")
	}
	if sv, _ := e.st.GetServerByName(context.Background(), "s"); sv.URL != oldUp.URL+"/other" {
		t.Fatalf("refused move changed the URL: %s", sv.URL)
	}

	// Re-sent bearer and cleared headers: allowed, and only the new values arrive.
	ok(t, cs, "update_server", map[string]any{"name": "s", "url": newUp.URL + "/mcp", "static_bearer": "fresh-bearer-1", "clear_static_headers": true}, nil)
	ok(t, cs, "check_server", map[string]any{"name": "s"}, &chk)
	if !chk.OK || !newSeen.has("fresh-bearer-1") || newSeen.has(markerBearer) || newSeen.has(markerHeader) {
		t.Fatalf("after the move: ok=%v", chk.OK)
	}
}

func TestToolOutputIsScrubbedOfTheServersOwnSecrets(t *testing.T) {
	up, _ := captureUpstream(t)
	e := newEnv(t)
	cs := e.connect(e.key)
	ok(t, cs, "create_server", map[string]any{"name": "s", "url": up.URL, "auth_mode": "static",
		"static_bearer": markerBearer, "static_headers": map[string]any{"X-Key": markerHeader}}, nil)
	ok(t, cs, "check_server", map[string]any{"name": "s"}, nil)
	var tt testToolOut
	res := ok(t, cs, "test_tool", map[string]any{"server": "s", "tool": "whoami"}, &tt)
	if !tt.Called || !strings.Contains(tt.Text, "[redacted]") || strings.Contains(tt.Text, markerBearer) || strings.Contains(tt.Text, markerHeader) {
		t.Fatalf("text = %q", tt.Text)
	}
	if strings.Contains(text(res), markerBearer) || strings.Contains(text(res), markerHeader) {
		t.Fatal("secret in the result text")
	}
}

func TestDestructiveToolsNeedConfirm(t *testing.T) {
	e := newEnv(t)
	cs := e.connect(e.key)
	ctx := context.Background()
	ok(t, cs, "create_server", map[string]any{"name": "one", "url": "https://one.test/mcp", "auth_mode": "oauth"}, nil)
	ok(t, cs, "create_namespace", map[string]any{"slug": "dev", "name": "Dev"}, nil)
	ok(t, cs, "set_namespace_servers", map[string]any{"slug": "dev", "servers": []string{"one"}}, nil)
	var key createKeyOut
	ok(t, cs, "create_api_key", map[string]any{"slug": "dev", "name": "k"}, &key)

	for name, args := range map[string]map[string]any{
		"revoke_api_key":        {"slug": "dev", "key_id": key.ID},
		"disconnect_oauth":      {"name": "one"},
		"set_namespace_servers": {"slug": "dev", "servers": []string{}},
	} {
		if msg := fails(t, cs, name, args); !strings.Contains(msg, "confirm") {
			t.Errorf("%s: %s", name, msg)
		}
	}
	if e.oauth.disconnected.Load() != 0 {
		t.Fatal("disconnect ran without confirm")
	}
	ns, _ := e.st.GetNamespaceBySlug(ctx, "dev")
	if m, _ := e.st.ListNamespaceServers(ctx, ns.ID); len(m) != 1 {
		t.Fatal("members removed without confirm")
	}
	if ks, _ := e.st.ListAPIKeys(ctx, ns.ID); len(ks) != 1 {
		t.Fatal("key revoked without confirm")
	}
	ok(t, cs, "set_namespace_servers", map[string]any{"slug": "dev", "servers": []string{}, "confirm": true}, nil)
	if m, _ := e.st.ListNamespaceServers(ctx, ns.ID); len(m) != 0 {
		t.Fatal("confirmed empty list not applied")
	}
}

// structured is the structured content of a tool result as JSON text, which
// is what an MCP client receives besides the text content.
func structured(t *testing.T, res *mcp.CallToolResult) string {
	t.Helper()
	b, err := json.Marshal(res.StructuredContent)
	if err != nil {
		t.Fatal(err)
	}
	return string(b) + text(res)
}

// Health, OAuth and event text written by an upstream or a provider is
// scrubbed of the server's own secrets, like check_server and test_tool.
// The upstream here echoes the credentials in its error body; today's
// transport errors do not carry the body, so for health and events this is
// a guard against that changing. The provider text of the OAuth status does
// reach the output, and is what the test fails on without the scrub.
func TestHealthAndEventTextIsScrubbed(t *testing.T) {
	echo := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "rejected credentials "+r.Header.Get("Authorization")+" "+r.Header.Get("X-Key"), http.StatusBadRequest)
	}))
	t.Cleanup(func() {
		echo.CloseClientConnections()
		echo.Close()
	})
	e := newEnv(t)
	cs := e.connect(e.key)
	ok(t, cs, "create_server", map[string]any{"name": "s", "url": echo.URL, "auth_mode": "static",
		"static_bearer": markerBearer, "static_headers": map[string]any{"X-Key": markerHeader}}, nil)
	ok(t, cs, "check_server", map[string]any{"name": "s"}, nil)

	const clientSecret = "MARKER-CLIENT-SECRET-77aa"
	ok(t, cs, "create_server", map[string]any{"name": "o", "url": "https://o.test/mcp", "auth_mode": "oauth",
		"oauth_client_id": "client", "oauth_client_secret": clientSecret}, nil)
	e.oauth.status = oauth.Status{Connected: true, LastRefreshResult: "invalid_client: " + clientSecret, GrantedScope: "read " + clientSecret}

	var events eventsOut
	res := []*mcp.CallToolResult{
		ok(t, cs, "get_server", map[string]any{"name": "s"}, nil),
		ok(t, cs, "get_server", map[string]any{"name": "o"}, nil),
		ok(t, cs, "list_servers", map[string]any{}, nil),
		ok(t, cs, "recent_events", map[string]any{"limit": 100}, &events),
	}
	all := ""
	for _, r := range res {
		all += structured(t, r)
	}
	for _, secret := range []string{markerBearer, markerHeader, clientSecret} {
		if strings.Contains(all, secret) {
			t.Errorf("%s returned:\n%s", secret, all)
		}
	}
	if !strings.Contains(all, "invalid_client: [redacted]") {
		t.Fatalf("the provider text was not scrubbed:\n%s", all)
	}
}

// listFails is a store whose server list cannot be read.
type listFails struct{ *store.Store }

func (listFails) ListServers(context.Context) ([]*store.Server, error) {
	return nil, errors.New("database is locked")
}

// When the store cannot be read, recent_events still lists the events, with
// the text it could not scrub withheld.
func TestRecentEventsWithoutTheStore(t *testing.T) {
	echo := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "rejected "+r.Header.Get("Authorization"), http.StatusBadRequest)
	}))
	t.Cleanup(func() {
		echo.CloseClientConnections()
		echo.Close()
	})
	e := newEnv(t)
	// Stored directly: adding a server reads the server list (for locked
	// twins), which this store cannot do.
	if err := e.st.CreateServer(context.Background(), &store.Server{Name: "s", URL: echo.URL, Transport: store.TransportStreamableHTTP,
		AuthMode: store.AuthStatic, StaticBearer: markerBearer, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	if err := e.gw.Reload(context.Background()); err != nil {
		t.Fatal(err)
	}
	e.handler.svc.Store = listFails{e.st} // before any session exists
	cs := e.connect(e.key)
	ok(t, cs, "check_server", map[string]any{"name": "s"}, nil)

	var events eventsOut
	res := ok(t, cs, "recent_events", map[string]any{"limit": 100}, &events)
	if len(events.Events) == 0 {
		t.Fatal("no events listed")
	}
	withheld := false
	for _, ev := range events.Events {
		if ev.Text != "" && ev.Text != eventTextWithheld {
			t.Fatalf("event text %q was not withheld", ev.Text)
		}
		withheld = withheld || ev.Text == eventTextWithheld
	}
	if !withheld || strings.Contains(structured(t, res), markerBearer) {
		t.Fatalf("events = %+v", events.Events)
	}
}
