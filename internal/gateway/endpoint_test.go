package gateway

import (
	"context"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
)

func TestSingleEndpointSelectsNamespaceByKey(t *testing.T) {
	alpha := newFakeUpstream(t, "alpha:")
	beta := newFakeUpstream(t, "beta:")
	e := newEnv(t)
	e.addServer("alpha", alpha)
	e.addServer("beta", beta)
	e.addNamespace("a", "alpha")
	e.addNamespace("b", "beta")
	e.reload()

	ca, err := e.connectKey(e.keys["a"], "")
	if err != nil {
		t.Fatal(err)
	}
	cb, err := e.connectKey(e.keys["b"], "")
	if err != nil {
		t.Fatal(err)
	}
	if got := ca.toolNames(t); !slices.Equal(got, []string{"alpha__echo"}) {
		t.Fatalf("key a tools = %v", got)
	}
	if got := cb.toolNames(t); !slices.Equal(got, []string{"beta__echo"}) {
		t.Fatalf("key b tools = %v", got)
	}
	if got := text(ca.call(t, "alpha__echo", "hi")); got != "alpha:hi" {
		t.Fatalf("call = %q", got)
	}

	// The alias still works for the key's own namespace.
	alias, err := e.connect("a", e.keys["a"], "")
	if err != nil {
		t.Fatal(err)
	}
	if got := alias.toolNames(t); !slices.Equal(got, []string{"alpha__echo"}) {
		t.Fatalf("alias tools = %v", got)
	}
}

func TestSingleEndpointAuthentication(t *testing.T) {
	alpha := newFakeUpstream(t, "")
	e := newEnv(t)
	e.addServer("alpha", alpha)
	e.addNamespace("a", "alpha")
	e.addNamespace("b", "alpha")
	e.reload()

	for name, auth := range map[string]string{
		"no key":       "",
		"unknown key":  "Bearer cmcp_nope",
		"wrong scheme": "Basic " + e.keys["a"],
	} {
		req, _ := http.NewRequest(http.MethodPost, e.srv.URL+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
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
		if resp.StatusCode != http.StatusUnauthorized || resp.Header.Get("WWW-Authenticate") == "" {
			t.Errorf("%s: status %d, challenge %q", name, resp.StatusCode, resp.Header.Get("WWW-Authenticate"))
		}
	}
	// The alias still rejects a key of another namespace.
	if _, err := e.connect("a", e.keys["b"], ""); err == nil {
		t.Fatal("alias accepted another namespace's key")
	}
}

func TestSingleEndpointSessionsDoNotCrossNamespaces(t *testing.T) {
	alpha := newFakeUpstream(t, "")
	e := newEnv(t)
	e.addServer("alpha", alpha)
	e.addNamespace("a", "alpha")
	e.addNamespace("b")
	e.reload()

	c, err := e.connectKey(e.keys["a"], "2025-11-25")
	if err != nil {
		t.Fatal(err)
	}
	sid := c.cs.ID()
	if sid == "" {
		t.Fatal("no session ID on the legacy protocol")
	}
	send := func(url, key string) int {
		req, _ := http.NewRequest(http.MethodPost, url,
			strings.NewReader(`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"alpha__echo","arguments":{"text":"x"}}}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		req.Header.Set("Authorization", "Bearer "+key)
		req.Header.Set("Mcp-Session-Id", sid)
		req.Header.Set("Mcp-Protocol-Version", "2025-11-25")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		return resp.StatusCode
	}
	if code := send(e.srv.URL+"/mcp", e.keys["b"]); code != http.StatusNotFound {
		t.Errorf("replayed with key b on /mcp: %d, want 404", code)
	}
	if code := send(e.url("b"), e.keys["b"]); code != http.StatusNotFound {
		t.Errorf("replayed with key b on /n/b/mcp: %d, want 404", code)
	}
	if code := send(e.srv.URL+"/mcp", e.keys["a"]); code != http.StatusOK {
		t.Errorf("own session with key a: %d, want 200", code)
	}
}

func sendList(t *testing.T, url, key, sid string) int {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, url, strings.NewReader(`{"jsonrpc":"2.0","id":7,"method":"tools/list"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	if key != "" {
		req.Header.Set("Authorization", "Bearer "+key)
	}
	if sid != "" {
		req.Header.Set("Mcp-Session-Id", sid)
	}
	req.Header.Set("Mcp-Protocol-Version", "2025-11-25")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	return resp.StatusCode
}

func TestSingleEndpointRenameDeleteRevokeAndClose(t *testing.T) {
	alpha := newFakeUpstream(t, "")
	e := newEnv(t)
	e.addServer("alpha", alpha)
	e.addNamespace("a", "alpha")
	e.addNamespace("b", "alpha")
	e.reload()
	ctx := context.Background()
	mcpURL := e.srv.URL + "/mcp"

	c, err := e.connectKey(e.keys["a"], "2025-11-25")
	if err != nil {
		t.Fatal(err)
	}
	sid := c.cs.ID()

	// Rename: the session and /mcp keep working, the old alias stops
	// matching the key, the new one matches.
	ns, _ := e.st.GetNamespace(ctx, e.nsIDs["a"])
	ns.Slug = "a2"
	if err := e.st.UpdateNamespace(ctx, ns); err != nil {
		t.Fatal(err)
	}
	e.reload()
	if code := sendList(t, mcpURL, e.keys["a"], sid); code != http.StatusOK {
		t.Errorf("/mcp after rename: %d", code)
	}
	if code := sendList(t, e.url("a"), e.keys["a"], sid); code != http.StatusUnauthorized {
		t.Errorf("old alias after rename: %d, want 401", code)
	}
	if code := sendList(t, e.url("a2"), e.keys["a"], sid); code != http.StatusOK {
		t.Errorf("new alias after rename: %d", code)
	}

	// Revoking a key stops it at once, and another key cannot use its session.
	k2, plain2, err := e.st.CreateAPIKey(ctx, e.nsIDs["a"], "k2")
	if err != nil {
		t.Fatal(err)
	}
	c2, err := e.connectKey(plain2, "2025-11-25")
	if err != nil {
		t.Fatal(err)
	}
	sid2 := c2.cs.ID()
	if err := e.st.DeleteAPIKey(ctx, k2.ID); err != nil {
		t.Fatal(err)
	}
	if code := sendList(t, mcpURL, plain2, sid2); code != http.StatusUnauthorized {
		t.Errorf("revoked key: %d, want 401", code)
	}
	if code := sendList(t, mcpURL, e.keys["b"], sid2); code != http.StatusNotFound {
		t.Errorf("other namespace's key on that session: %d, want 404", code)
	}

	// Deleting the namespace takes its keys with it.
	if err := e.st.DeleteNamespace(ctx, e.nsIDs["a"]); err != nil {
		t.Fatal(err)
	}
	e.reload()
	if code := sendList(t, mcpURL, e.keys["a"], sid); code != http.StatusUnauthorized {
		t.Errorf("deleted namespace's key: %d, want 401", code)
	}
	if code := sendList(t, mcpURL, e.keys["b"], sid); code != http.StatusNotFound {
		t.Errorf("deleted namespace's session with another key: %d, want 404", code)
	}

	// After Close: 503 whatever the credentials.
	e.gw.Close()
	for _, key := range []string{e.keys["b"], ""} {
		if code := sendList(t, mcpURL, key, ""); code != http.StatusServiceUnavailable {
			t.Errorf("after close (key %q): %d, want 503", key, code)
		}
	}
}
