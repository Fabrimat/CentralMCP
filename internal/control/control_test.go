package control

import (
	"context"
	"crypto/rand"
	"errors"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/Fabrimat/CentralMCP/internal/oauth"
	"github.com/Fabrimat/CentralMCP/internal/store"
	"github.com/Fabrimat/CentralMCP/internal/upstream"
)

type fakeUpstreams struct{ restarted []int64 }

func (f *fakeUpstreams) HealthAll() map[int64]upstream.Health { return nil }
func (f *fakeUpstreams) Events(int) []upstream.Event          { return nil }
func (f *fakeUpstreams) Tools(context.Context, int64) ([]*mcp.Tool, error) {
	return nil, errors.New("dial https://user.example/secret/path failed")
}
func (f *fakeUpstreams) CallTool(context.Context, int64, *mcp.CallToolParams) (*mcp.CallToolResult, error) {
	return &mcp.CallToolResult{}, nil
}
func (f *fakeUpstreams) Restart(id int64) { f.restarted = append(f.restarted, id) }

type fakeOAuth struct{ disconnected atomic.Int32 }

func (f *fakeOAuth) Start(context.Context, int64) (*oauth.StartResult, error) {
	return &oauth.StartResult{AuthURL: "https://provider.example/authorize"}, nil
}
func (f *fakeOAuth) CompleteManual(context.Context, int64, string) error {
	return errors.New("exchange failed for code=SECRETCODE")
}
func (f *fakeOAuth) Disconnect(context.Context, int64) error { f.disconnected.Add(1); return nil }
func (f *fakeOAuth) Status(context.Context, *store.Server) oauth.Status {
	return oauth.Status{}
}

type countingReloader struct {
	n   atomic.Int32
	err error
}

func (c *countingReloader) Reload(context.Context) error { c.n.Add(1); return c.err }

func newService(t *testing.T) (*Service, *countingReloader, *fakeOAuth) {
	t.Helper()
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	st, err := store.Open(context.Background(), t.TempDir(), key)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	rl, fo := &countingReloader{}, &fakeOAuth{}
	return &Service{Store: st, Upstreams: &fakeUpstreams{}, OAuth: fo, Reloader: rl}, rl, fo
}

func ptr[T any](v T) *T { return &v }

func TestServerMergeAndSecrets(t *testing.T) {
	s, rl, fo := newService(t)
	ctx := context.Background()
	static := store.AuthStatic
	sv, err := s.CreateServer(ctx, ServerInput{
		Name: ptr("a"), URL: ptr("https://a.test/mcp"), Transport: ptr(store.TransportSSE), AuthMode: &static,
		Enabled: ptr(true), StaticBearer: "B1", StaticHeaders: map[string]string{"X-Key": "H1"},
	})
	if err != nil || rl.n.Load() != 1 {
		t.Fatalf("create: %v, %d reloads", err, rl.n.Load())
	}

	// Omitted secrets are kept, even when plain fields change.
	if _, _, err := s.UpdateServer(ctx, sv.ID, ServerInput{URL: ptr("https://a.test/other")}); err != nil {
		t.Fatal(err)
	}
	got, _ := s.Store.GetServer(ctx, sv.ID)
	if got.URL != "https://a.test/other" || got.StaticBearer != "B1" || got.StaticHeaders["X-Key"] != "H1" || got.Transport != store.TransportSSE {
		t.Fatalf("merge lost data: %+v", got)
	}
	// Clear wins over a value and only touches its own secret.
	if _, _, err := s.UpdateServer(ctx, sv.ID, ServerInput{ClearBearer: true, StaticBearer: "ignored"}); err != nil {
		t.Fatal(err)
	}
	got, _ = s.Store.GetServer(ctx, sv.ID)
	if got.StaticBearer != "" || got.StaticHeaders["X-Key"] != "H1" {
		t.Fatalf("after clear: %+v", got)
	}
	// Static with nothing left is refused and stores nothing.
	before := rl.n.Load()
	_, _, err = s.UpdateServer(ctx, sv.ID, ServerInput{ClearHeaders: true})
	if !Is(err, KindInvalid) || rl.n.Load() != before {
		t.Fatalf("empty static: %v", err)
	}
	// Leaving static drops its secrets.
	none := store.AuthNone
	if _, _, err := s.UpdateServer(ctx, sv.ID, ServerInput{AuthMode: &none}); err != nil {
		t.Fatal(err)
	}
	got, _ = s.Store.GetServer(ctx, sv.ID)
	if got.StaticBearer != "" || got.StaticHeaders != nil || fo.disconnected.Load() != 0 {
		t.Fatalf("after mode change: %+v", got)
	}

	// Reserved headers and parameters are refused.
	if _, err := s.CreateServer(ctx, ServerInput{Name: ptr("x"), URL: ptr("https://x.test"), Transport: ptr(store.TransportSSE),
		AuthMode: &static, StaticHeaders: map[string]string{"host": "evil"}}); !Is(err, KindInvalid) {
		t.Fatalf("reserved header: %v", err)
	}
	oa := store.AuthOAuth
	if _, err := s.CreateServer(ctx, ServerInput{Name: ptr("y"), URL: ptr("https://y.test"), Transport: ptr(store.TransportSSE),
		AuthMode: &oa, OAuthAuthorizeParams: map[string]string{"state": "x"}}); !Is(err, KindInvalid) {
		t.Fatalf("reserved param: %v", err)
	}
	if _, err := s.CreateServer(ctx, ServerInput{Name: ptr("a"), URL: ptr("https://y.test"), Transport: ptr(store.TransportSSE), AuthMode: &none}); !Is(err, KindConflict) {
		t.Fatalf("duplicate name: %v", err)
	}
}

func TestMovingToAnotherHostNeedsSecretsAgain(t *testing.T) {
	s, _, _ := newService(t)
	ctx := context.Background()
	static := store.AuthStatic
	mk := func(name string, in ServerInput) *store.Server {
		in.Name, in.AuthMode, in.Transport, in.URL = &name, &static, ptr(store.TransportSSE), ptr("https://a.test:8443/mcp")
		sv, err := s.CreateServer(ctx, in)
		if err != nil {
			t.Fatal(err)
		}
		return sv
	}
	both := mk("both", ServerInput{StaticBearer: "BEARER-1", StaticHeaders: map[string]string{"X-Key": "H1"}})
	hdr := mk("hdr", ServerInput{StaticHeaders: map[string]string{"X-Key": "H1"}})
	for _, other := range []string{"https://b.test:8443/mcp", "http://a.test:8443/mcp", "https://a.test:9443/mcp", "https://A.test:8443/x"} {
		_, _, err := s.UpdateServer(ctx, both.ID, ServerInput{URL: &other})
		if other == "https://A.test:8443/x" {
			if err != nil { // same origin, different case and path
				t.Fatalf("same origin refused: %v", err)
			}
			continue
		}
		if !Is(err, KindInvalid) || !strings.Contains(err.Error(), "another host") {
			t.Fatalf("%s: %v", other, err)
		}
	}
	got, _ := s.Store.GetServer(ctx, both.ID)
	if got.StaticBearer != "BEARER-1" || got.StaticHeaders["X-Key"] != "H1" || got.URL != "https://A.test:8443/x" {
		t.Fatalf("refused move changed the row: %+v", got)
	}
	// Both must be dealt with: re-sent bearer alone is not enough.
	moved := "https://b.test:8443/mcp"
	if _, _, err := s.UpdateServer(ctx, both.ID, ServerInput{URL: &moved, StaticBearer: "BEARER-2"}); !Is(err, KindInvalid) {
		t.Fatalf("headers silently kept: %v", err)
	}
	if _, _, err := s.UpdateServer(ctx, both.ID, ServerInput{URL: &moved, StaticBearer: "BEARER-2", ClearHeaders: true}); err != nil {
		t.Fatalf("re-sent and cleared: %v", err)
	}
	got, _ = s.Store.GetServer(ctx, both.ID)
	if got.StaticBearer != "BEARER-2" || got.StaticHeaders != nil {
		t.Fatalf("after move: %+v", got)
	}
	if _, _, err := s.UpdateServer(ctx, hdr.ID, ServerInput{URL: &moved, StaticHeaders: map[string]string{"X-Key": "H2"}}); err != nil {
		t.Fatal(err)
	}
	// Leaving static mode drops the secrets, so a move needs nothing more.
	none := store.AuthNone
	third := "https://c.test/mcp"
	if _, _, err := s.UpdateServer(ctx, hdr.ID, ServerInput{URL: &third, AuthMode: &none}); err != nil {
		t.Fatal(err)
	}

	// The client secret follows the same rule.
	oa := store.AuthOAuth
	cs, _ := s.CreateServer(ctx, ServerInput{Name: ptr("o"), URL: ptr("https://o.test/mcp"), Transport: ptr(store.TransportSSE), AuthMode: &oa, OAuthClientSecret: "CLIENT-SECRET"})
	if _, _, err := s.UpdateServer(ctx, cs.ID, ServerInput{URL: &third}); !Is(err, KindInvalid) {
		t.Fatalf("client secret kept across hosts: %v", err)
	}
	if _, _, err := s.UpdateServer(ctx, cs.ID, ServerInput{URL: &third, ClearClientSecret: true}); err != nil {
		t.Fatal(err)
	}
}

func TestOAuthDisconnectRules(t *testing.T) {
	s, _, fo := newService(t)
	ctx := context.Background()
	oa := store.AuthOAuth
	sv, err := s.CreateServer(ctx, ServerInput{Name: ptr("o"), URL: ptr("https://o.test/mcp"), Transport: ptr(store.TransportSSE), AuthMode: &oa})
	if err != nil {
		t.Fatal(err)
	}
	steps := []struct {
		in   ServerInput
		want int32
	}{
		{ServerInput{OAuthScopes: ptr("read")}, 0},
		{ServerInput{OAuthRedirectURI: ptr("http://127.0.0.1:9/cb"), OAuthAuthorizeParams: map[string]string{"prompt": "consent"}}, 0},
		{ServerInput{Enabled: ptr(false)}, 0},
		{ServerInput{OAuthClientID: ptr("cid")}, 1},
		{ServerInput{OAuthClientSecret: "S"}, 2},
		{ServerInput{URL: ptr("https://other.test/mcp"), OAuthClientSecret: "S"}, 3},
		{ServerInput{AuthMode: ptr(store.AuthNone)}, 4},
	}
	for i, st := range steps {
		if _, _, err := s.UpdateServer(ctx, sv.ID, st.in); err != nil {
			t.Fatalf("step %d: %v", i, err)
		}
		if got := fo.disconnected.Load(); got != st.want {
			t.Fatalf("step %d: %d disconnects, want %d", i, got, st.want)
		}
	}
}

func TestOAuthErrorsNeverCarryTheCode(t *testing.T) {
	s, _, _ := newService(t)
	ctx := context.Background()
	oa := store.AuthOAuth
	sv, _ := s.CreateServer(ctx, ServerInput{Name: ptr("o"), URL: ptr("https://o.test/mcp"), Transport: ptr(store.TransportSSE), AuthMode: &oa})
	err := s.OAuthCompleteManual(ctx, sv.ID, "http://127.0.0.1/?code=SECRETCODE")
	if !Is(err, KindInternal) || err.Error() == "" || strings.Contains(err.Error(), "SECRETCODE") {
		t.Fatalf("err = %v", err)
	}
	s.OAuth = nil
	if err := s.OAuthDisconnect(ctx, sv.ID); !Is(err, KindUnsupported) {
		t.Fatalf("no oauth: %v", err)
	}
}

func TestNamespaceWritesReloadOnce(t *testing.T) {
	s, rl, _ := newService(t)
	ctx := context.Background()
	none := store.AuthNone
	sv, _ := s.CreateServer(ctx, ServerInput{Name: ptr("a"), URL: ptr("https://a.test"), Transport: ptr(store.TransportSSE), AuthMode: &none})
	rl.n.Store(0)

	ns, err := s.CreateNamespace(ctx, NamespaceInput{Slug: ptr("dev"), Name: ptr("Dev")})
	if err != nil || !ns.KeepUnavailableTools || rl.n.Load() != 1 {
		t.Fatalf("create: %v %+v %d", err, ns, rl.n.Load())
	}
	if _, err := s.UpdateNamespace(ctx, ns.ID, NamespaceInput{Servers: &[]int64{sv.ID}}); err != nil || rl.n.Load() != 2 {
		t.Fatalf("members: %v %d", err, rl.n.Load())
	}
	// Partial: the name and flag stay.
	got, _ := s.Store.GetNamespace(ctx, ns.ID)
	if got.Name != "Dev" || !got.KeepUnavailableTools {
		t.Fatalf("partial update changed %+v", got)
	}
	// A rename stored with members that fail still reloads once.
	_, err = s.UpdateNamespace(ctx, ns.ID, NamespaceInput{Slug: ptr("renamed"), Servers: &[]int64{999}})
	if err == nil || rl.n.Load() != 3 {
		t.Fatalf("bad members: %v %d", err, rl.n.Load())
	}
	// Keys need no reload and belong to their namespace.
	k, plain, err := s.CreateAPIKey(ctx, ns.ID, "k")
	if err != nil || plain == "" || rl.n.Load() != 3 {
		t.Fatalf("key: %v", err)
	}
	other, _ := s.CreateNamespace(ctx, NamespaceInput{Slug: ptr("o"), Name: ptr("O")})
	if err := s.RevokeAPIKey(ctx, other.ID, k.ID); !Is(err, KindNotFound) {
		t.Fatalf("cross revoke: %v", err)
	}
	if err := s.RevokeAPIKey(ctx, ns.ID, k.ID); err != nil {
		t.Fatal(err)
	}

	rl.err = errors.New("boom")
	if err := s.DeleteNamespace(ctx, other.ID); !Is(err, KindReload) {
		t.Fatalf("reload failure: %v", err)
	}
	if _, err := s.Store.GetNamespace(ctx, other.ID); err == nil {
		t.Fatal("not stored as deleted")
	}
}

func TestCheckServerRedactsErrors(t *testing.T) {
	s, _, _ := newService(t)
	_, err := s.CheckServer(context.Background(), 1)
	if err == nil || strings.Contains(err.Error(), "secret/path") {
		t.Fatalf("err = %v", err)
	}
}

func TestNamespaceIdentities(t *testing.T) {
	s, rl, _ := newService(t)
	ctx := context.Background()
	ns, err := s.CreateNamespace(ctx, NamespaceInput{Slug: ptr("dev"), Name: ptr("Dev")})
	if err != nil {
		t.Fatal(err)
	}
	before := rl.n.Load()
	if err := s.AddNamespaceIdentity(ctx, ns.ID, "Alice@Example.com"); err != nil {
		t.Fatal(err)
	}
	if err := s.AddNamespaceIdentity(ctx, ns.ID, "bad"); !Is(err, KindInvalid) {
		t.Fatalf("invalid: %v", err)
	}
	if err := s.AddNamespaceIdentity(ctx, 999, "a@example.com"); !Is(err, KindNotFound) {
		t.Fatalf("unknown namespace: %v", err)
	}
	if err := s.RemoveNamespaceIdentity(ctx, ns.ID, "alice@example.com"); err != nil {
		t.Fatal(err)
	}
	if err := s.RemoveNamespaceIdentity(ctx, ns.ID, "alice@example.com"); !Is(err, KindNotFound) {
		t.Fatalf("second remove: %v", err)
	}
	if rl.n.Load() != before {
		t.Fatal("identity changes reloaded the gateway")
	}
}
