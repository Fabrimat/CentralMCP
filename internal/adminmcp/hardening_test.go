package adminmcp

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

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
