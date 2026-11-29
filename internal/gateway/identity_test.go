package gateway

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"testing"
)

// fakeWhoIs answers with a fixed peer and records the addresses it was asked
// about.
type fakeWhoIs struct {
	mu    sync.Mutex
	login string
	tags  []string
	err   error
	calls []string
}

func (f *fakeWhoIs) lookup(_ context.Context, remote string) (string, []string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, remote)
	return f.login, f.tags, f.err
}

func (f *fakeWhoIs) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

// tailnetServer serves the gateway the way the tailnet listener does.
func (e *env) tailnetServer(who *fakeWhoIs) *httptest.Server {
	e.t.Helper()
	mux := http.NewServeMux()
	mux.Handle("/n/{slug}/mcp", e.gw)
	mux.Handle("/mcp", e.gw)
	srv := httptest.NewServer(TailnetOnly(mux, who.lookup))
	e.t.Cleanup(func() { srv.CloseClientConnections(); srv.Close() })
	return srv
}

func (e *env) mapIdentity(slug, identity string) {
	e.t.Helper()
	if err := e.st.AddNamespaceIdentity(context.Background(), e.nsIDs[slug], identity); err != nil {
		e.t.Fatal(err)
	}
}

func TestTailnetIdentityServesTheMappedNamespace(t *testing.T) {
	alpha := newFakeUpstream(t, "alpha:")
	beta := newFakeUpstream(t, "beta:")
	e := newEnv(t)
	e.addServer("alpha", alpha)
	e.addServer("beta", beta)
	e.addNamespace("a", "alpha")
	e.addNamespace("b", "beta")
	e.mapIdentity("a", "alice@example.com")
	e.mapIdentity("b", "tag:example")
	e.reload()

	who := &fakeWhoIs{login: "Alice@Example.com"}
	srv := e.tailnetServer(who)

	// No key: the login selects namespace a.
	c, err := e.connectURL(srv.URL+"/mcp", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if got := c.toolNames(t); !slices.Equal(got, []string{"alpha__echo"}) {
		t.Fatalf("tools = %v", got)
	}
	if who.count() == 0 {
		t.Fatal("the resolver was not asked")
	}

	// A tagged node is identified by its tag alone.
	who.login, who.tags = "", []string{"tag:example"}
	c, err = e.connectURL(srv.URL+"/mcp", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if got := c.toolNames(t); !slices.Equal(got, []string{"beta__echo"}) {
		t.Fatalf("tagged tools = %v", got)
	}
}

func TestTailnetIdentityDenials(t *testing.T) {
	alpha := newFakeUpstream(t, "")
	e := newEnv(t)
	e.addServer("alpha", alpha)
	e.addNamespace("a", "alpha")
	e.addNamespace("b", "alpha")
	e.mapIdentity("a", "alice@example.com")
	e.mapIdentity("a", "tag:shared")
	e.mapIdentity("b", "tag:shared")
	e.reload()

	who := &fakeWhoIs{}
	srv := e.tailnetServer(who)
	url := srv.URL + "/mcp"

	type peer struct {
		login string
		tags  []string
		err   error
	}
	for name, w := range map[string]peer{
		"unmapped login":       {login: "bob@example.com"},
		"unmapped tag":         {tags: []string{"tag:other"}},
		"no identity":          {},
		"ambiguous tag":        {tags: []string{"tag:shared"}},
		"login and tag differ": {login: "alice@example.com", tags: []string{"tag:shared"}},
		"lookup failure":       {login: "alice@example.com", err: errors.New("not a tailnet peer")},
	} {
		who.login, who.tags, who.err = w.login, w.tags, w.err
		if code := sendList(t, url, "", ""); code != http.StatusUnauthorized {
			t.Errorf("%s: %d, want 401", name, code)
		}
	}

	// The alias never uses identity, even for a mapped caller.
	who.login, who.tags, who.err = "alice@example.com", nil, nil
	if code := sendList(t, srv.URL+"/n/a/mcp", "", ""); code != http.StatusUnauthorized {
		t.Errorf("alias without a key: %d, want 401", code)
	}
	if code := sendList(t, url, "", ""); code != http.StatusOK {
		t.Errorf("mapped caller: %d, want 200", code)
	}
}

func TestIdentityIsIgnoredOffTheTailnetListener(t *testing.T) {
	alpha := newFakeUpstream(t, "")
	e := newEnv(t)
	e.addServer("alpha", alpha)
	e.addNamespace("a", "alpha")
	e.mapIdentity("a", "alice@example.com")
	e.reload()

	// e.srv has no TailnetOnly wrapper: it stands for the plain and Funnel
	// listeners. The mapping must not matter there.
	if code := sendList(t, e.srv.URL+"/mcp", "", ""); code != http.StatusUnauthorized {
		t.Errorf("plain listener, no key: %d, want 401", code)
	}
}

func TestBearerKeyOverridesIdentity(t *testing.T) {
	alpha := newFakeUpstream(t, "alpha:")
	beta := newFakeUpstream(t, "beta:")
	e := newEnv(t)
	e.addServer("alpha", alpha)
	e.addServer("beta", beta)
	e.addNamespace("a", "alpha")
	e.addNamespace("b", "beta")
	e.mapIdentity("a", "alice@example.com")
	e.reload()

	who := &fakeWhoIs{login: "alice@example.com"}
	srv := e.tailnetServer(who)

	c, err := e.connectURL(srv.URL+"/mcp", e.keys["b"], "")
	if err != nil {
		t.Fatal(err)
	}
	if got := c.toolNames(t); !slices.Equal(got, []string{"beta__echo"}) {
		t.Fatalf("tools = %v, want the key's namespace", got)
	}
	// An invalid key is a 401, not a fallback to the identity.
	if code := sendList(t, srv.URL+"/mcp", "cmcp_nope", ""); code != http.StatusUnauthorized {
		t.Errorf("bad key: %d, want 401", code)
	}
	before := who.count()
	_ = sendList(t, srv.URL+"/mcp", e.keys["b"], "")
	if who.count() != before {
		t.Error("the resolver was asked although a key was sent")
	}
}

func TestRemovingTheMappingDeniesAtOnce(t *testing.T) {
	alpha := newFakeUpstream(t, "")
	e := newEnv(t)
	e.addServer("alpha", alpha)
	e.addNamespace("a", "alpha")
	e.mapIdentity("a", "alice@example.com")
	e.reload()

	who := &fakeWhoIs{login: "alice@example.com"}
	srv := e.tailnetServer(who)
	c, err := e.connectURL(srv.URL+"/mcp", "", "2025-11-25")
	if err != nil {
		t.Fatal(err)
	}
	sid := c.cs.ID()
	if code := sendList(t, srv.URL+"/mcp", "", sid); code != http.StatusOK {
		t.Fatalf("mapped: %d", code)
	}
	// No reload: the mapping is read from the store on every request.
	if err := e.st.RemoveNamespaceIdentity(context.Background(), e.nsIDs["a"], "alice@example.com"); err != nil {
		t.Fatal(err)
	}
	if code := sendList(t, srv.URL+"/mcp", "", sid); code != http.StatusUnauthorized {
		t.Errorf("after removing the mapping: %d, want 401", code)
	}
}
