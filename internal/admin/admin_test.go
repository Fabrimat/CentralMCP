package admin

import (
	"context"
	"crypto/rand"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/Fabrimat/CentralMCP/internal/config"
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

type env struct {
	t        *testing.T
	st       *store.Store
	pool     *upstream.Pool
	adm      *Admin
	reloads  *countingReloader
	srv      *httptest.Server
	client   *http.Client // follows redirects, keeps cookies
	noFollow *http.Client // same jar, does not follow redirects
}

func newEnv(t *testing.T) *env { t.Helper(); return newEnvWith(t, nil) }

// newEnvWith is newEnv with changes to the admin options; the store is
// passed so options can use it.
func newEnvWith(t *testing.T, opts func(*Options, *store.Store)) *env {
	t.Helper()
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	st, err := store.Open(context.Background(), t.TempDir(), key)
	if err != nil {
		t.Fatal(err)
	}
	pool := upstream.New(upstream.Options{Logger: quiet(), LazyConnect: true, MinBackoff: 20 * time.Millisecond, MaxBackoff: 50 * time.Millisecond})
	gw := gateway.New(st, pool, gateway.Options{Logger: quiet()})
	if err := gw.Reload(context.Background()); err != nil {
		t.Fatal(err)
	}
	rl := &countingReloader{gw: gw}
	o := Options{Password: "correct horse", PublicURL: "https://mcp.example.test", Logger: quiet()}
	if opts != nil {
		opts(&o, st)
	}
	adm, err := New(st, pool, rl, o)
	if err != nil {
		t.Fatal(err)
	}
	adm.loginDelay = 0
	srv := httptest.NewServer(httpserver.New(httpserver.Deps{DB: st, Upstreams: pool, Gateway: gw, Admin: adm}))
	jar, _ := cookiejar.New(nil)
	e := &env{t: t, st: st, pool: pool, adm: adm, reloads: rl, srv: srv,
		client: &http.Client{Jar: jar},
		noFollow: &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}},
	}
	t.Cleanup(func() {
		srv.CloseClientConnections()
		srv.Close()
		gw.Close()
		pool.Close()
		st.Close()
	})
	return e
}

func (e *env) do(c *http.Client, method, path string, form url.Values, header map[string]string) (*http.Response, string) {
	e.t.Helper()
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	req, err := http.NewRequest(method, e.srv.URL+path, body)
	if err != nil {
		e.t.Fatal(err)
	}
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	for k, v := range header {
		req.Header.Set(k, v)
	}
	resp, err := c.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp, string(b)
}

func (e *env) get(path string) (*http.Response, string) { return e.do(e.client, "GET", path, nil, nil) }

func (e *env) login() {
	e.t.Helper()
	resp, body := e.do(e.client, "POST", "/admin/login", url.Values{"password": {"correct horse"}}, nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "<h1>Servers</h1>") {
		e.t.Fatalf("login: %d %s", resp.StatusCode, body)
	}
}

var csrfRE = regexp.MustCompile(`name="csrf" value="([^"]+)"`)

func (e *env) csrf() string {
	e.t.Helper()
	_, body := e.get("/admin/servers")
	m := csrfRE.FindStringSubmatch(body)
	if m == nil {
		e.t.Fatal("no csrf token on the page")
	}
	return m[1]
}

// post submits a form with the CSRF token, following redirects.
func (e *env) post(path string, form url.Values) (*http.Response, string) {
	e.t.Helper()
	if form == nil {
		form = url.Values{}
	}
	form.Set("csrf", e.csrf())
	return e.do(e.client, "POST", path, form, nil)
}

var allRoutes = []struct{ method, path string }{
	{"GET", "/admin/"},
	{"GET", "/admin/servers"},
	{"GET", "/admin/servers/rows"},
	{"GET", "/admin/servers/events"},
	{"GET", "/admin/servers/new"},
	{"POST", "/admin/servers"},
	{"GET", "/admin/servers/1"},
	{"POST", "/admin/servers/1"},
	{"POST", "/admin/servers/1/delete"},
	{"POST", "/admin/servers/1/check"},
	{"POST", "/admin/servers/1/oauth/connect"},
	{"POST", "/admin/servers/1/oauth/complete"},
	{"POST", "/admin/servers/1/oauth/disconnect"},
	{"GET", "/admin/namespaces"},
	{"GET", "/admin/namespaces/new"},
	{"POST", "/admin/namespaces"},
	{"GET", "/admin/namespaces/1"},
	{"POST", "/admin/namespaces/1"},
	{"POST", "/admin/namespaces/1/delete"},
	{"POST", "/admin/namespaces/1/keys"},
	{"POST", "/admin/namespaces/1/keys/1/delete"},
	{"POST", "/admin/namespaces/1/identities"},
	{"POST", "/admin/namespaces/1/identities/delete"},
	{"GET", "/admin/settings"},
	{"GET", "/admin/usage"},
	{"POST", "/admin/settings/keys"},
	{"POST", "/admin/settings/keys/1/delete"},
	{"POST", "/admin/logout"},
}

func TestEveryRouteNeedsASession(t *testing.T) {
	e := newEnv(t)
	for _, rt := range allRoutes {
		resp, _ := e.do(e.noFollow, rt.method, rt.path, url.Values{}, nil)
		if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/admin/login" {
			t.Errorf("%s %s: %d %q, want a redirect to login", rt.method, rt.path, resp.StatusCode, resp.Header.Get("Location"))
		}
		// htmx requests get a 401 and an HX-Redirect instead of a page to swap in.
		resp, _ = e.do(e.noFollow, rt.method, rt.path, url.Values{}, map[string]string{"HX-Request": "true"})
		if resp.StatusCode != http.StatusUnauthorized || resp.Header.Get("HX-Redirect") != "/admin/login" {
			t.Errorf("%s %s (htmx): %d %q", rt.method, rt.path, resp.StatusCode, resp.Header.Get("HX-Redirect"))
		}
	}
	// The login page and static files are public.
	for _, p := range []string{"/admin/login", "/admin/static/style.css", "/admin/static/htmx.min.js"} {
		if resp, _ := e.get(p); resp.StatusCode != http.StatusOK {
			t.Errorf("GET %s: %d", p, resp.StatusCode)
		}
	}
}

func TestEveryPostNeedsTheCSRFToken(t *testing.T) {
	e := newEnv(t)
	e.login()
	for _, rt := range allRoutes {
		if rt.method != "POST" {
			continue
		}
		for name, token := range map[string]string{"missing": "", "wrong": "bm9wZQ"} {
			form := url.Values{}
			if token != "" {
				form.Set("csrf", token)
			}
			resp, _ := e.do(e.noFollow, "POST", rt.path, form, nil)
			if resp.StatusCode != http.StatusForbidden {
				t.Errorf("POST %s with %s token: %d, want 403", rt.path, name, resp.StatusCode)
			}
		}
	}
	if n := e.reloads.n.Load(); n != 0 {
		t.Fatalf("rejected posts caused %d reloads", n)
	}
}

func TestCrossOriginPostIsRejected(t *testing.T) {
	e := newEnv(t)
	e.login()
	form := url.Values{"csrf": {e.csrf()}, "slug": {"x"}, "name": {"X"}}
	resp, _ := e.do(e.noFollow, "POST", "/admin/namespaces", form, map[string]string{"Origin": "http://evil.example"})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("cross-origin POST: %d, want 403", resp.StatusCode)
	}
	if nss, _ := e.st.ListNamespaces(context.Background()); len(nss) != 0 {
		t.Fatal("cross-origin POST created a namespace")
	}
}

func TestLoginLogoutAndCookies(t *testing.T) {
	e := newEnv(t)

	resp, body := e.do(e.client, "POST", "/admin/login", url.Values{"password": {"wrong"}}, nil)
	if resp.StatusCode != http.StatusUnauthorized || !strings.Contains(body, "Wrong password.") {
		t.Fatalf("wrong password: %d", resp.StatusCode)
	}

	resp, _ = e.do(e.noFollow, "POST", "/admin/login", url.Values{"password": {"correct horse"}}, nil)
	var session *http.Cookie
	for _, c := range resp.Cookies() {
		if c.Name == cookieName {
			session = c
		}
	}
	if session == nil || !session.HttpOnly || session.Secure || session.SameSite != http.SameSiteLaxMode || session.Path != "/admin" {
		t.Fatalf("session cookie = %+v", session)
	}
	// Behind an HTTPS proxy the cookie is Secure.
	resp, _ = e.do(&http.Client{CheckRedirect: e.noFollow.CheckRedirect}, "POST", "/admin/login",
		url.Values{"password": {"correct horse"}}, map[string]string{"X-Forwarded-Proto": "https"})
	if c := resp.Cookies(); len(c) != 1 || !c[0].Secure {
		t.Fatalf("cookie behind https proxy = %+v", c)
	}

	if resp, _ := e.get("/admin/servers"); resp.Request.URL.Path != "/admin/servers" {
		t.Fatalf("logged in, but got %s", resp.Request.URL.Path)
	}

	// Logging out revokes the cookie, even if it is replayed.
	e.post("/admin/logout", nil)
	replay := func(adm http.Handler) int {
		req := httptest.NewRequest("GET", "/admin/servers", nil)
		req.AddCookie(session)
		rec := httptest.NewRecorder()
		adm.ServeHTTP(rec, req)
		return rec.Code
	}
	if code := replay(e.adm); code != http.StatusSeeOther {
		t.Fatalf("replayed cookie after logout: %d", code)
	}

	// A restart (new Admin, new signing key) invalidates old cookies.
	fresh, _ := e.adm.sessions.issue()
	restarted, err := New(e.st, e.pool, e.reloads, Options{Password: "correct horse", Logger: quiet()})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("GET", "/admin/servers", nil)
	req.AddCookie(&http.Cookie{Name: cookieName, Value: fresh})
	rec := httptest.NewRecorder()
	restarted.ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("cookie from before a restart: %d", rec.Code)
	}
}

func TestLoginThrottle(t *testing.T) {
	e := newEnv(t)
	for range 10 {
		e.do(e.client, "POST", "/admin/login", url.Values{"password": {"guess"}}, nil)
	}
	resp, _ := e.do(e.client, "POST", "/admin/login", url.Values{"password": {"correct horse"}}, nil)
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("after 10 failures: %d, want 429", resp.StatusCode)
	}
	// The lock is short: it ends with the window.
	e.adm.throttle.now = func() time.Time { return time.Now().Add(2 * time.Minute) }
	e.login()
}

func TestSecurityHeaders(t *testing.T) {
	e := newEnv(t)
	resp, _ := e.get("/admin/login")
	for k, want := range map[string]string{
		"X-Content-Type-Options": "nosniff",
		"Cache-Control":          "no-store",
		"X-Frame-Options":        "DENY",
	} {
		if got := resp.Header.Get(k); got != want {
			t.Errorf("%s = %q, want %q", k, got, want)
		}
	}
	csp := resp.Header.Get("Content-Security-Policy")
	if !strings.Contains(csp, "script-src 'self'") || strings.Contains(csp, "unsafe") {
		t.Errorf("CSP = %q", csp)
	}
}

const (
	markerBearer = "MARKER-BEARER-1f2e3d"
	markerHeader = "MARKER-HEADER-9a8b7c"
	markerSecret = "MARKER-CLIENT-5d6e7f"
)

func noMarkers(t *testing.T, where, body string) {
	t.Helper()
	for _, m := range []string{markerBearer, markerHeader, markerSecret} {
		if strings.Contains(body, m) {
			t.Fatalf("%s shows a stored secret (%s)", where, m)
		}
	}
}

func TestServerLifecycle(t *testing.T) {
	e := newEnv(t)
	e.login()
	ctx := context.Background()

	resp, body := e.post("/admin/servers", url.Values{
		"name": {"github"}, "url": {"https://mcp.example.test/mcp"}, "transport": {"streamable_http"},
		"auth_mode": {"static"}, "enabled": {"on"},
		"static_bearer": {markerBearer}, "static_headers": {"X-Key: " + markerHeader},
	})
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "Saved.") {
		t.Fatalf("create: %d %s", resp.StatusCode, body)
	}
	if n := e.reloads.n.Load(); n != 1 {
		t.Fatalf("create caused %d reloads, want 1", n)
	}
	noMarkers(t, "edit page", body)
	if !strings.Contains(body, "<code>X-Key</code>") {
		t.Fatal("stored header names not shown")
	}
	sv, err := e.store().GetServerByName(ctx, "github")
	if err != nil || sv.StaticBearer != markerBearer || sv.StaticHeaders["X-Key"] != markerHeader {
		t.Fatalf("stored = %+v, %v", sv, err)
	}
	for _, p := range []string{"/admin/servers", "/admin/servers/rows", "/admin/namespaces"} {
		_, b := e.get(p)
		noMarkers(t, p, b)
	}

	// Editing only the name keeps every secret.
	path := "/admin/servers/" + itoa(sv.ID)
	e.post(path, url.Values{"name": {"gh"}, "url": {sv.URL}, "transport": {"streamable_http"},
		"auth_mode": {"static"}, "enabled": {"on"}})
	sv, _ = e.store().GetServer(ctx, sv.ID)
	if sv.Name != "gh" || sv.StaticBearer != markerBearer || sv.StaticHeaders["X-Key"] != markerHeader {
		t.Fatalf("blank secret fields did not keep the stored values: %+v", sv)
	}

	// Clearing the bearer keeps the headers.
	e.post(path, url.Values{"name": {"gh"}, "url": {sv.URL}, "transport": {"streamable_http"},
		"auth_mode": {"static"}, "enabled": {"on"}, "clear_bearer": {"on"}})
	sv, _ = e.store().GetServer(ctx, sv.ID)
	if sv.StaticBearer != "" || sv.StaticHeaders["X-Key"] != markerHeader {
		t.Fatalf("after clearing the bearer: %+v", sv)
	}

	// Switching to oauth drops the static secrets and keeps the new client secret.
	_, body = e.post(path, url.Values{"name": {"gh"}, "url": {sv.URL}, "transport": {"sse"},
		"auth_mode": {"oauth"}, "enabled": {"on"}, "oauth_client_id": {"cid"}, "oauth_client_secret": {markerSecret}})
	noMarkers(t, "edit page after oauth", body)
	sv, _ = e.store().GetServer(ctx, sv.ID)
	if sv.StaticBearer != "" || sv.StaticHeaders != nil || sv.OAuthClientSecret != markerSecret || sv.Transport != store.TransportSSE {
		t.Fatalf("after switching to oauth: %+v", sv)
	}
	if !strings.Contains(body, "needs authorization") {
		t.Fatal("oauth server health not shown")
	}

	// Form errors.
	for name, tc := range map[string]struct {
		form url.Values
		code int
		msg  string
	}{
		"bad name":        {url.Values{"name": {"a b"}, "url": {"https://x.test"}, "transport": {"sse"}, "auth_mode": {"none"}}, 400, "server name"},
		"taken name":      {url.Values{"name": {"gh"}, "url": {"https://x.test"}, "transport": {"sse"}, "auth_mode": {"none"}}, 409, "already taken"},
		"reserved header": {url.Values{"name": {"x"}, "url": {"https://x.test"}, "transport": {"sse"}, "auth_mode": {"static"}, "static_headers": {"Host: evil"}}, 400, "cannot be overridden"},
		"empty static":    {url.Values{"name": {"x"}, "url": {"https://x.test"}, "transport": {"sse"}, "auth_mode": {"static"}}, 400, "needs a bearer token"},
		"bad mode":        {url.Values{"name": {"x"}, "url": {"https://x.test"}, "transport": {"sse"}, "auth_mode": {"auto"}}, 400, "auth_mode"},
	} {
		resp, body := e.post("/admin/servers", tc.form)
		if resp.StatusCode != tc.code || !strings.Contains(body, tc.msg) {
			t.Errorf("%s: %d, missing %q", name, resp.StatusCode, tc.msg)
		}
	}

	before := e.reloads.n.Load()
	e.post(path+"/delete", nil)
	if _, err := e.store().GetServer(ctx, sv.ID); err == nil {
		t.Fatal("server not deleted")
	}
	if e.reloads.n.Load() != before+1 {
		t.Fatal("delete did not reload once")
	}
	if resp, _ := e.get(path); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("deleted server page: %d", resp.StatusCode)
	}
}

func TestCheckServer(t *testing.T) {
	up := mcp.NewServer(&mcp.Implementation{Name: "fake", Version: "1"}, nil)
	mcp.AddTool(up, &mcp.Tool{Name: "echo"}, func(context.Context, *mcp.CallToolRequest, struct{}) (*mcp.CallToolResult, any, error) {
		return &mcp.CallToolResult{}, nil, nil
	})
	upSrv := httptest.NewServer(mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return up }, nil))
	t.Cleanup(func() { // registered before newEnv, so it runs after the pool closed
		upSrv.CloseClientConnections()
		upSrv.Close()
	})

	e := newEnv(t)
	e.login()
	e.post("/admin/servers", url.Values{"name": {"fake"}, "url": {upSrv.URL}, "transport": {"streamable_http"},
		"auth_mode": {"none"}, "enabled": {"on"}})
	sv, err := e.store().GetServerByName(context.Background(), "fake")
	if err != nil {
		t.Fatal(err)
	}
	_, body := e.get("/admin/servers")
	if !strings.Contains(body, "idle (not used yet)") {
		t.Fatal("new server not shown as idle")
	}
	_, body = e.post("/admin/servers/"+itoa(sv.ID)+"/check", nil)
	if !strings.Contains(body, "Connected. 1 tools: echo") {
		t.Fatalf("check: %s", body)
	}
	_, body = e.get("/admin/servers/rows")
	if strings.Contains(body, "<html") || !strings.Contains(body, `state-ok`) {
		t.Fatalf("rows fragment: %s", body)
	}
}

func TestNamespacesAndKeys(t *testing.T) {
	e := newEnv(t)
	e.login()
	ctx := context.Background()
	e.post("/admin/servers", url.Values{"name": {"one"}, "url": {"https://one.test/mcp"}, "transport": {"sse"},
		"auth_mode": {"none"}, "enabled": {"on"}})
	sv, _ := e.store().GetServerByName(ctx, "one")

	before := e.reloads.n.Load()
	resp, body := e.post("/admin/namespaces", url.Values{"slug": {"dev"}, "name": {"Dev"}})
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "https://mcp.example.test/n/dev/mcp") ||
		!strings.Contains(body, "<code>https://mcp.example.test/mcp</code>") {
		t.Fatalf("create namespace: %d", resp.StatusCode)
	}
	ns, err := e.store().GetNamespaceBySlug(ctx, "dev")
	if err != nil {
		t.Fatal(err)
	}
	path := "/admin/namespaces/" + itoa(ns.ID)
	e.post(path, url.Values{"slug": {"dev"}, "name": {"Dev"}, "server": {itoa(sv.ID)}})
	if got := e.reloads.n.Load() - before; got != 2 {
		t.Fatalf("namespace writes caused %d reloads, want 2", got)
	}
	members, _ := e.store().ListNamespaceServers(ctx, ns.ID)
	if len(members) != 1 || members[0].ID != sv.ID {
		t.Fatalf("members = %v", members)
	}

	// A new key is shown once.
	_, body = e.post(path+"/keys", url.Values{"key_name": {"laptop"}})
	m := regexp.MustCompile(`value="(cmcp_[A-Za-z0-9_-]+)"`).FindStringSubmatch(body)
	if m == nil {
		t.Fatal("new key not shown")
	}
	plain := m[1]
	if _, again := e.get(path); strings.Contains(again, plain) {
		t.Fatal("key shown again")
	}

	// It opens the namespace endpoint, and stops working once revoked.
	mcpStatus := func() int {
		req, _ := http.NewRequest("POST", e.srv.URL+"/n/dev/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
		req.Header.Set("Authorization", "Bearer "+plain)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	if code := mcpStatus(); code == http.StatusUnauthorized {
		t.Fatal("new key rejected by the gateway")
	}
	keys, _ := e.store().ListAPIKeys(ctx, ns.ID)
	e.post(path+"/keys/"+itoa(keys[0].ID)+"/delete", nil)
	if code := mcpStatus(); code != http.StatusUnauthorized {
		t.Fatalf("revoked key: %d, want 401", code)
	}

	// A key can only be revoked through its own namespace.
	other := &store.Namespace{Slug: "other", Name: "Other"}
	_ = e.store().CreateNamespace(ctx, other)
	k2, _, _ := e.store().CreateAPIKey(ctx, other.ID, "x")
	resp, _ = e.post(path+"/keys/"+itoa(k2.ID)+"/delete", nil)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("cross-namespace revoke: %d", resp.StatusCode)
	}

	before = e.reloads.n.Load()
	e.post(path+"/delete", nil)
	if _, err := e.store().GetNamespace(ctx, ns.ID); err == nil {
		t.Fatal("namespace not deleted")
	}
	if e.reloads.n.Load() != before+1 {
		t.Fatal("namespace delete did not reload once")
	}
}

func TestNamespaceIdentities(t *testing.T) {
	e := newEnv(t)
	e.login()
	ctx := context.Background()
	e.post("/admin/namespaces", url.Values{"slug": {"dev"}, "name": {"Dev"}})
	ns, _ := e.store().GetNamespaceBySlug(ctx, "dev")
	path := "/admin/namespaces/" + itoa(ns.ID)

	before := e.reloads.n.Load()
	resp, _ := e.post(path+"/identities", url.Values{"identity": {"Alice@Example.com"}})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("add: %d", resp.StatusCode)
	}
	e.post(path+"/identities", url.Values{"identity": {"tag:example"}})
	ids, _ := e.store().ListNamespaceIdentities(ctx, ns.ID)
	if strings.Join(ids, ",") != "alice@example.com,tag:example" {
		t.Fatalf("stored = %v", ids)
	}
	if _, body := e.get(path); !strings.Contains(body, "<code>alice@example.com</code>") || !strings.Contains(body, "<code>tag:example</code>") {
		t.Fatalf("page does not list the identities: %s", body)
	}
	if resp, _ := e.post(path+"/identities", url.Values{"identity": {"nobody"}}); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("invalid identity: %d", resp.StatusCode)
	}

	e.post(path+"/identities/delete", url.Values{"identity": {"tag:example"}})
	ids, _ = e.store().ListNamespaceIdentities(ctx, ns.ID)
	if strings.Join(ids, ",") != "alice@example.com" {
		t.Fatalf("after remove = %v", ids)
	}
	if resp, _ := e.post(path+"/identities/delete", url.Values{"identity": {"tag:example"}}); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("second remove: %d", resp.StatusCode)
	}
	if e.reloads.n.Load() != before {
		t.Fatal("identity changes reloaded the gateway")
	}
}

func (e *env) store() *store.Store { return e.st }

func itoa(n int64) string { return strconv.FormatInt(n, 10) }

func TestThrottleIsPerClientAndAtomic(t *testing.T) {
	th := newLoginThrottle(time.Now)
	var wg sync.WaitGroup
	var granted atomic.Int32
	for range 50 {
		wg.Go(func() {
			if th.acquire("10.0.0.1") {
				granted.Add(1)
			}
		})
	}
	wg.Wait()
	if n := granted.Load(); n != 10 {
		t.Fatalf("granted %d concurrent attempts, want 10", n)
	}
	if !th.acquire("10.0.0.2") {
		t.Fatal("another client is locked out by the first one")
	}

	// Guessing from many addresses hits the global cap...
	flood := newLoginThrottle(time.Now)
	flood.succeeded("192.0.2.9") // the admin logged in from here before
	refused := 0
	for i := range 500 {
		if !flood.acquire(fmt.Sprintf("198.51.100.%d", i)) {
			refused++
		}
	}
	if refused != 400 {
		t.Fatalf("refused %d of 500 attempts from many addresses, want 400", refused)
	}
	// ...which a recently successful address is exempt from.
	if !flood.acquire("192.0.2.9") {
		t.Fatal("trusted address locked out by a flood from elsewhere")
	}
	if len(flood.clients) > flood.global+1 {
		t.Fatalf("tracking %d addresses", len(flood.clients))
	}

	e := newEnv(t)
	login := func(addr, pw string) int {
		req := httptest.NewRequest("POST", "/admin/login", strings.NewReader(url.Values{"password": {pw}}.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.RemoteAddr = addr
		rec := httptest.NewRecorder()
		e.adm.ServeHTTP(rec, req)
		return rec.Code
	}
	for range 10 {
		login("192.0.2.1:1000", "guess")
	}
	if code := login("192.0.2.1:1001", "correct horse"); code != http.StatusTooManyRequests {
		t.Fatalf("locked client: %d, want 429", code)
	}
	if code := login("192.0.2.2:1000", "correct horse"); code != http.StatusSeeOther {
		t.Fatalf("other client: %d, want a successful login", code)
	}
}

func TestFailedSaveDoesNotClaimSecrets(t *testing.T) {
	e := newEnv(t)
	e.login()
	resp, body := e.post("/admin/servers", url.Values{"name": {"bad name"}, "url": {"https://x.test"},
		"transport": {"sse"}, "auth_mode": {"static"}, "static_bearer": {markerBearer}})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("status %d", resp.StatusCode)
	}
	noMarkers(t, "failed create", body)
	if strings.Contains(body, "set (leave blank to keep)") || !strings.Contains(body, "enter them again") {
		t.Fatal("failed save claims an unsaved secret is stored")
	}
	if resp.Header.Get("HX-Push-Url") != "false" {
		t.Fatal("POST render without HX-Push-Url: false")
	}
}

func TestPartialNamespaceSaveStillReloads(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.post("/admin/namespaces", url.Values{"slug": {"dev"}, "name": {"Dev"}})
	ns, _ := e.store().GetNamespaceBySlug(context.Background(), "dev")
	before := e.reloads.n.Load()
	resp, _ := e.post("/admin/namespaces/"+itoa(ns.ID), url.Values{"slug": {"renamed"}, "name": {"Dev"}, "server": {"999"}})
	if resp.StatusCode == http.StatusOK {
		t.Fatal("expected an error for a missing server")
	}
	if e.reloads.n.Load() != before+1 {
		t.Fatal("stored rename was not applied with a reload")
	}
}

type fakeOAuth struct {
	started, disconnected atomic.Int32
	completed             atomic.Int32
	connected             atomic.Bool
	manual                bool
	completeErr           error
	pasted                atomic.Value
	override              atomic.Pointer[oauth.Status] // returned as is when set
}

func (f *fakeOAuth) Start(context.Context, int64) (*oauth.StartResult, error) {
	f.started.Add(1)
	return &oauth.StartResult{AuthURL: "https://provider.example/authorize?state=abc", ManualCompletion: f.manual}, nil
}

func (f *fakeOAuth) CompleteManual(_ context.Context, _ int64, pasted string) error {
	f.completed.Add(1)
	f.pasted.Store(pasted)
	return f.completeErr
}

func (f *fakeOAuth) Disconnect(context.Context, int64) error {
	f.disconnected.Add(1)
	f.connected.Store(false)
	return nil
}

func (f *fakeOAuth) Status(context.Context, *store.Server) oauth.Status {
	if st := f.override.Load(); st != nil {
		return *st
	}
	if f.connected.Load() {
		return oauth.Status{Connected: true, ExpiresAt: time.Now().Add(time.Hour), CanRefresh: true, Issuer: "https://provider.example"}
	}
	return oauth.Status{}
}

func TestOAuthConnection(t *testing.T) {
	e := newEnv(t)
	fo := &fakeOAuth{}
	e.adm.opts.OAuth = fo
	e.adm.opts.OAuthRedirectURI = "https://mcp.example.test/oauth/callback"
	e.login()
	ctx := context.Background()
	e.post("/admin/servers", url.Values{"name": {"o"}, "url": {"https://o.test/mcp"}, "transport": {"streamable_http"},
		"auth_mode": {"oauth"}, "enabled": {"on"}})
	sv, _ := e.store().GetServerByName(ctx, "o")
	path := "/admin/servers/" + itoa(sv.ID)

	_, body := e.get(path)
	if !strings.Contains(body, "Not connected") || !strings.Contains(body, "https://mcp.example.test/oauth/callback") {
		t.Fatal("oauth card missing")
	}
	_, body = e.post(path+"/oauth/connect", nil)
	if !strings.Contains(body, `href="https://provider.example/authorize?state=abc"`) || fo.started.Load() != 1 {
		t.Fatalf("connect page: %s", body)
	}

	fo.connected.Store(true)
	_, body = e.get(path)
	if !strings.Contains(body, "Connected to") || !strings.Contains(body, "Reconnect") {
		t.Fatal("connected state not shown")
	}
	e.post(path+"/oauth/disconnect", nil)
	if fo.disconnected.Load() != 1 {
		t.Fatal("disconnect not called")
	}

	// Editing the URL drops the tokens; editing the scopes does not.
	e.post(path, url.Values{"name": {"o"}, "url": {"https://o.test/mcp"}, "transport": {"streamable_http"},
		"auth_mode": {"oauth"}, "enabled": {"on"}, "oauth_scopes": {"read"}})
	if fo.disconnected.Load() != 1 {
		t.Fatal("a scope edit dropped the tokens")
	}
	e.post(path, url.Values{"name": {"o"}, "url": {"https://other.test/mcp"}, "transport": {"streamable_http"},
		"auth_mode": {"oauth"}, "enabled": {"on"}})
	if fo.disconnected.Load() != 2 {
		t.Fatal("a URL change kept the tokens")
	}
	e.post(path, url.Values{"name": {"o"}, "url": {"https://other.test/mcp"}, "transport": {"streamable_http"},
		"auth_mode": {"none"}, "enabled": {"on"}})
	if fo.disconnected.Load() != 3 {
		t.Fatal("leaving oauth kept the tokens")
	}
}

// stubUpstreams overrides what the admin reads from the pool.
type stubUpstreams struct {
	*upstream.Pool
	health map[int64]upstream.Health
	events []upstream.Event
	limit  int
}

func (s *stubUpstreams) HealthAll() map[int64]upstream.Health { return s.health }

func (s *stubUpstreams) Events(limit int) []upstream.Event {
	s.limit = limit
	return s.events
}

func TestServerPagesShowDownSinceAndEvents(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.post("/admin/servers", url.Values{"name": {"one"}, "url": {"https://one.test/mcp"}, "transport": {"sse"},
		"auth_mode": {"none"}, "enabled": {"on"}})
	sv, _ := e.store().GetServerByName(context.Background(), "one")
	down := time.Now().Add(-10 * time.Minute)
	stub := &stubUpstreams{
		Pool: e.pool,
		health: map[int64]upstream.Health{sv.ID: {ServerID: sv.ID, Name: "one", State: upstream.StateDown,
			Since: down, DownSince: down, LastError: "connect: refused"}},
		events: []upstream.Event{
			{Time: time.Now(), ServerID: sv.ID, Name: "one", Kind: upstream.EventError, Message: "<script>alert(1)</script>"},
			{Time: down, ServerID: sv.ID, Name: "one", Kind: upstream.EventState, From: upstream.StateOK, To: upstream.StateDown, Message: "connect: refused"},
		},
	}
	e.adm.upstreams = stub

	for _, p := range []string{"/admin/servers", "/admin/servers/rows", "/admin/servers/" + itoa(sv.ID)} {
		_, body := e.get(p)
		if !strings.Contains(body, "down since 10 min ago") {
			t.Errorf("%s: no down-since in %s", p, body)
		}
	}
	_, body := e.get("/admin/servers")
	if !strings.Contains(body, "Recent events") || stub.limit != 50 {
		t.Fatalf("no events section (limit %d)", stub.limit)
	}
	if strings.Contains(body, "<script>alert") || !strings.Contains(body, "&lt;script&gt;alert(1)&lt;/script&gt;") {
		t.Fatal("event message not escaped")
	}
	if strings.Index(body, "alert(1)") > strings.Index(body, "connect: refused</td>") {
		t.Fatal("events not newest first")
	}
	_, frag := e.get("/admin/servers/events")
	if strings.Contains(frag, "<html") || !strings.Contains(frag, "&lt;script&gt;") {
		t.Fatalf("events fragment: %s", frag)
	}

	// A healthy server shows no outage.
	stub.health[sv.ID] = upstream.Health{ServerID: sv.ID, Name: "one", State: upstream.StateOK, Since: down}
	for _, p := range []string{"/admin/servers", "/admin/servers/rows", "/admin/servers/" + itoa(sv.ID)} {
		if _, body = e.get(p); strings.Contains(body, "down since") {
			t.Fatalf("%s: down-since shown for a healthy server", p)
		}
	}
}

func TestNamespaceKeepToolsCheckbox(t *testing.T) {
	e := newEnv(t)
	e.login()
	ctx := context.Background()

	// New namespaces default to on.
	_, body := e.get("/admin/namespaces/new")
	if !strings.Contains(body, `name="keep_unavailable_tools" value="on" checked`) {
		t.Fatal("create form does not default to checked")
	}
	e.post("/admin/namespaces", url.Values{"slug": {"on"}, "name": {"On"}, "keep_unavailable_tools": {"on"}})
	e.post("/admin/namespaces", url.Values{"slug": {"off"}, "name": {"Off"}})
	on, _ := e.store().GetNamespaceBySlug(ctx, "on")
	off, _ := e.store().GetNamespaceBySlug(ctx, "off")
	if !on.KeepUnavailableTools || off.KeepUnavailableTools {
		t.Fatalf("created: on=%v off=%v", on.KeepUnavailableTools, off.KeepUnavailableTools)
	}

	_, body = e.get("/admin/namespaces/" + itoa(on.ID))
	if !strings.Contains(body, `name="keep_unavailable_tools" value="on" checked`) {
		t.Fatal("edit form does not show the stored flag")
	}
	_, body = e.get("/admin/namespaces/" + itoa(off.ID))
	if strings.Contains(body, `value="on" checked`) || !strings.Contains(body, "Keep listing tools of unavailable servers") {
		t.Fatal("edit form of an off namespace")
	}

	e.post("/admin/namespaces/"+itoa(off.ID), url.Values{"slug": {"off"}, "name": {"Off"}, "keep_unavailable_tools": {"on"}})
	e.post("/admin/namespaces/"+itoa(on.ID), url.Values{"slug": {"on"}, "name": {"On"}})
	on, _ = e.store().GetNamespace(ctx, on.ID)
	off, _ = e.store().GetNamespace(ctx, off.ID)
	if on.KeepUnavailableTools || !off.KeepUnavailableTools {
		t.Fatalf("edited: on=%v off=%v", on.KeepUnavailableTools, off.KeepUnavailableTools)
	}
}

func TestNamespaceLazyToolsCheckbox(t *testing.T) {
	e := newEnv(t)
	e.login()
	ctx := context.Background()

	_, body := e.get("/admin/namespaces/new")
	if !strings.Contains(body, `name="lazy_tools"`) || strings.Contains(body, `name="lazy_tools" value="on" checked`) {
		t.Fatal("create form: lazy tools missing or checked by default")
	}
	e.post("/admin/namespaces", url.Values{"slug": {"lazy"}, "name": {"Lazy"}, "lazy_tools": {"on"}})
	e.post("/admin/namespaces", url.Values{"slug": {"full"}, "name": {"Full"}})
	lazy, _ := e.store().GetNamespaceBySlug(ctx, "lazy")
	full, _ := e.store().GetNamespaceBySlug(ctx, "full")
	if !lazy.LazyTools || full.LazyTools {
		t.Fatalf("created: lazy=%v full=%v", lazy.LazyTools, full.LazyTools)
	}
	_, body = e.get("/admin/namespaces/" + itoa(lazy.ID))
	if !strings.Contains(body, `name="lazy_tools" value="on" checked`) {
		t.Fatal("edit form does not show the stored flag")
	}
	_, body = e.get("/admin/namespaces/" + itoa(full.ID))
	if strings.Contains(body, `name="lazy_tools" value="on" checked`) || !strings.Contains(body, "Lazy tools: expose search_tools and call_tool") {
		t.Fatal("edit form of a full namespace")
	}

	e.post("/admin/namespaces/"+itoa(full.ID), url.Values{"slug": {"full"}, "name": {"Full"}, "lazy_tools": {"on"}})
	e.post("/admin/namespaces/"+itoa(lazy.ID), url.Values{"slug": {"lazy"}, "name": {"Lazy"}})
	lazy, _ = e.store().GetNamespace(ctx, lazy.ID)
	full, _ = e.store().GetNamespace(ctx, full.ID)
	if lazy.LazyTools || !full.LazyTools {
		t.Fatalf("edited: lazy=%v full=%v", lazy.LazyTools, full.LazyTools)
	}
}

func TestOAuthPasteBack(t *testing.T) {
	e := newEnv(t)
	fo := &fakeOAuth{manual: true}
	e.adm.opts.OAuth = fo
	e.login()
	ctx := context.Background()
	e.post("/admin/servers", url.Values{"name": {"o"}, "url": {"https://o.test/mcp"}, "transport": {"streamable_http"},
		"auth_mode": {"oauth"}, "enabled": {"on"}, "oauth_redirect_uri": {"http://127.0.0.1:8765/cb"},
		"oauth_authorize_params": {"prompt=consent\naccess_type = offline"}})
	sv, _ := e.store().GetServerByName(ctx, "o")
	if sv.OAuthRedirectURI != "http://127.0.0.1:8765/cb" || sv.OAuthAuthorizeParams["prompt"] != "consent" || sv.OAuthAuthorizeParams["access_type"] != "offline" {
		t.Fatalf("stored: %+v", sv)
	}
	path := "/admin/servers/" + itoa(sv.ID)
	_, body := e.get(path)
	for _, want := range []string{"Loopback redirect URI (only for providers that require it)", "Extra authorize parameters", "prompt=consent", "http://127.0.0.1:8765/cb"} {
		if !strings.Contains(body, want) {
			t.Errorf("form lacks %q", want)
		}
	}
	if strings.Contains(body, "oauth/complete") {
		t.Fatal("paste-back form shown before connecting")
	}

	_, body = e.post(path+"/oauth/connect", nil)
	if !strings.Contains(body, "copy the full address from the address bar") || !strings.Contains(body, path+"/oauth/complete") ||
		!strings.Contains(body, `name="redirect_url"`) {
		t.Fatalf("paste-back instructions missing: %s", body)
	}

	// Success redirects to the server page with a notice.
	resp, _ := e.do(e.noFollow, "POST", path+"/oauth/complete", url.Values{"csrf": {e.csrf()}, "redirect_url": {"http://127.0.0.1:8765/cb?code=SECRETCODE&state=s"}}, nil)
	if resp.StatusCode != http.StatusSeeOther || !strings.HasPrefix(resp.Header.Get("Location"), path) || fo.completed.Load() != 1 {
		t.Fatalf("complete: %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	_, body = e.get(resp.Header.Get("Location"))
	if !strings.Contains(body, "Authorization completed") {
		t.Fatal("no success notice")
	}

	// Errors are shown without echoing the pasted address.
	fo.completeErr = &oauth.CallbackError{Msg: "The pasted address is not a loopback address."}
	resp, body = e.post(path+"/oauth/complete", url.Values{"redirect_url": {"https://evil.example/?code=SECRETCODE"}})
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(body, "not a loopback address") {
		t.Fatalf("error page: %d", resp.StatusCode)
	}
	if strings.Contains(body, "SECRETCODE") || strings.Contains(body, "evil.example") {
		t.Fatal("the pasted address was echoed")
	}

	// A bad parameter line is reported.
	resp, body = e.post(path, url.Values{"name": {"o"}, "url": {"https://o.test/mcp"}, "transport": {"streamable_http"},
		"auth_mode": {"oauth"}, "enabled": {"on"}, "oauth_authorize_params": {"nonsense"}})
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(body, "Name=value") {
		t.Fatalf("bad params: %d", resp.StatusCode)
	}
	resp, _ = e.post(path, url.Values{"name": {"o"}, "url": {"https://o.test/mcp"}, "transport": {"streamable_http"},
		"auth_mode": {"oauth"}, "enabled": {"on"}, "oauth_authorize_params": {"state=x"}})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("reserved param: %d", resp.StatusCode)
	}

	// Editing the redirect or the parameters keeps the tokens.
	e.post(path, url.Values{"name": {"o"}, "url": {"https://o.test/mcp"}, "transport": {"streamable_http"},
		"auth_mode": {"oauth"}, "enabled": {"on"}, "oauth_redirect_uri": {"http://localhost:9/cb"}, "oauth_authorize_params": {"prompt=login"}})
	if fo.disconnected.Load() != 0 {
		t.Fatal("editing the redirect or parameters dropped the tokens")
	}
	if sv, _ = e.store().GetServerByName(ctx, "o"); sv.OAuthRedirectURI != "http://localhost:9/cb" || sv.OAuthAuthorizeParams["prompt"] != "login" {
		t.Fatalf("not saved: %+v", sv)
	}
}

func TestOAuthConnectOnANonOAuthServerChangesNothing(t *testing.T) {
	e := newEnv(t)
	fo := &fakeOAuth{}
	e.adm.opts.OAuth = fo
	e.login()
	ctx := context.Background()
	e.post("/admin/servers", url.Values{"name": {"plain"}, "url": {"https://p.test/mcp"}, "transport": {"streamable_http"},
		"auth_mode": {"none"}, "enabled": {"on"}})
	sv, _ := e.store().GetServerByName(ctx, "plain")
	reloads := e.reloads.n.Load()
	_, body := e.post("/admin/servers/"+itoa(sv.ID)+"/oauth/connect", nil)
	if !strings.Contains(body, oauth.ErrNotOAuth.Error()) {
		t.Fatalf("no ErrNotOAuth message: %s", body)
	}
	if fo.started.Load() != 0 || e.reloads.n.Load() != reloads {
		t.Fatal("Connect on a non-oauth server did something")
	}
	after, _ := e.store().GetServerByName(ctx, "plain")
	if after.AuthMode != sv.AuthMode || after.URL != sv.URL || !after.UpdatedAt.Equal(sv.UpdatedAt) {
		t.Fatalf("server changed: %+v", after)
	}
	_, _ = e.post("/admin/servers/"+itoa(sv.ID)+"/oauth/complete", url.Values{"redirect_url": {"http://127.0.0.1/?state=x"}})
	if fo.completed.Load() != 0 {
		t.Fatal("complete called for a non-oauth server")
	}
}

func TestOAuthCardShowsTokenHealth(t *testing.T) {
	e := newEnv(t)
	fo := &fakeOAuth{}
	e.adm.opts.OAuth = fo
	e.login()
	ctx := context.Background()
	e.post("/admin/servers", url.Values{"name": {"o"}, "url": {"https://o.test/mcp"}, "transport": {"streamable_http"},
		"auth_mode": {"oauth"}, "enabled": {"on"}})
	sv, _ := e.store().GetServerByName(ctx, "o")
	path := "/admin/servers/" + itoa(sv.ID)

	fo.override.Store(&oauth.Status{Connected: true, ExpiryUnknown: true, NoRefreshToken: true,
		LastRefreshAt: time.Now().Add(-time.Minute), LastRefreshResult: "<b>bad</b>", LastErrorCode: "http_401",
		ConsecutiveFailures: 2, GrantedScope: "read write", PersistPending: true})
	_, body := e.get(path)
	for _, want := range []string{"expiry unknown", "No refresh token was issued: reconnect when the access token expires",
		"offline_access", "prompt=consent", "http_401", "2 in a row", "read write", "&lt;b&gt;bad&lt;/b&gt;", "kept in memory"} {
		if !strings.Contains(body, want) {
			t.Errorf("card lacks %q", want)
		}
	}
	if strings.Contains(body, "no expiry") || strings.Contains(body, "<b>bad") {
		t.Error("card shows the old wording or unescaped provider text")
	}
}

func TestNamespaceDescriptionForm(t *testing.T) {
	e := newEnv(t)
	e.login()
	ctx := context.Background()
	_, body := e.get("/admin/namespaces/new")
	if !strings.Contains(body, `name="description"`) || !strings.Contains(body, "first 512") {
		t.Fatalf("new form lacks the description field or its guidance: %s", body)
	}
	e.post("/admin/namespaces", url.Values{"slug": {"dd"}, "name": {"DD"}, "description": {"Line one.\r\nLine two."}})
	ns, err := e.store().GetNamespaceBySlug(ctx, "dd")
	if err != nil || ns.Description != "Line one.\nLine two." {
		t.Fatalf("stored %+v, %v", ns, err)
	}
	path := "/admin/namespaces/" + itoa(ns.ID)
	_, body = e.get(path)
	if !strings.Contains(body, "Line one.") {
		t.Fatal("edit form does not show the description")
	}
	e.post(path, url.Values{"slug": {"dd"}, "name": {"DD"}, "description": {"New."}})
	if ns, _ = e.store().GetNamespaceBySlug(ctx, "dd"); ns.Description != "New." {
		t.Fatalf("after edit %q", ns.Description)
	}
	resp, body := e.post(path, url.Values{"slug": {"dd"}, "name": {"DD"}, "description": {strings.Repeat("x", store.MaxDescriptionChars+1)}})
	if resp.StatusCode < 400 || !strings.Contains(body, "4096") {
		t.Fatalf("too long: %d %s", resp.StatusCode, body)
	}
	if ns, _ = e.store().GetNamespaceBySlug(ctx, "dd"); ns.Description != "New." {
		t.Fatal("an over-long description was stored")
	}
}

func TestToolTimeoutForm(t *testing.T) {
	e := newEnv(t)
	e.login()
	ctx := context.Background()
	_, body := e.get("/admin/servers/new")
	if !strings.Contains(body, `name="tool_timeout"`) {
		t.Fatal("no tool timeout field")
	}
	e.post("/admin/servers", url.Values{"name": {"t"}, "url": {"https://t.test/mcp"}, "transport": {"streamable_http"},
		"auth_mode": {"none"}, "enabled": {"on"}, "tool_timeout": {"45"}})
	sv, err := e.store().GetServerByName(ctx, "t")
	if err != nil || sv.ToolTimeout != 45 {
		t.Fatalf("stored %+v, %v", sv, err)
	}
	path := "/admin/servers/" + itoa(sv.ID)
	// A form without the field keeps the stored value.
	e.post(path, url.Values{"name": {"t"}, "url": {"https://t.test/mcp"}, "transport": {"streamable_http"}, "auth_mode": {"none"}, "enabled": {"on"}})
	if sv, _ = e.store().GetServerByName(ctx, "t"); sv.ToolTimeout != 45 {
		t.Fatalf("timeout = %d after a form without the field", sv.ToolTimeout)
	}
	resp, body := e.post(path, url.Values{"name": {"t"}, "url": {"https://t.test/mcp"}, "transport": {"streamable_http"}, "auth_mode": {"none"}, "enabled": {"on"}, "tool_timeout": {"soon"}})
	if resp.StatusCode < 400 || !strings.Contains(body, "tool timeout") {
		t.Fatalf("bad value: %d %s", resp.StatusCode, body)
	}
	e.post(path, url.Values{"name": {"t"}, "url": {"https://t.test/mcp"}, "transport": {"streamable_http"}, "auth_mode": {"none"}, "enabled": {"on"}, "tool_timeout": {""}})
	if sv, _ = e.store().GetServerByName(ctx, "t"); sv.ToolTimeout != 0 {
		t.Fatalf("blank field gave %d", sv.ToolTimeout)
	}
}

func TestToolFilterForm(t *testing.T) {
	e := newEnv(t)
	e.login()
	ctx := context.Background()
	_, body := e.get("/admin/servers/new")
	for _, want := range []string{`name="tools_allow"`, `name="tools_deny"`, `name="redact_results"`, `name="redact_keys"`} {
		if !strings.Contains(body, want) {
			t.Fatalf("no %s field", want)
		}
	}
	if !strings.Contains(body, `name="redact_results" checked`) {
		t.Fatal("redaction is not on by default in the new server form")
	}
	base := url.Values{"name": {"tt"}, "url": {"https://t.test/mcp"}, "transport": {"streamable_http"}, "auth_mode": {"none"}, "enabled": {"on"}}
	with := func(extra url.Values) url.Values {
		v := url.Values{}
		for k, s := range base {
			v[k] = s
		}
		for k, s := range extra {
			v[k] = s
		}
		return v
	}
	e.post("/admin/servers", with(url.Values{"tools_allow": {"list_*\r\nget_*\r\n\r\ntrack_task\r\n"}, "tools_deny": {"get_me"},
		"redact_results": {"on"}, "redact_keys": {"session_key"}}))
	sv, err := e.store().GetServerByName(ctx, "tt")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(sv.ToolsAllow, []string{"list_*", "get_*", "track_task"}) || !slices.Equal(sv.ToolsDeny, []string{"get_me"}) ||
		!sv.RedactResults || !slices.Equal(sv.RedactKeys, []string{"session_key"}) {
		t.Fatalf("stored %+v", sv)
	}
	path := "/admin/servers/" + itoa(sv.ID)

	// The upstream tools last seen are listed, the hidden ones marked.
	if err := e.store().PutServerCatalog(ctx, &store.ServerCatalog{ServerID: sv.ID, URL: sv.URL,
		ToolsJSON: `[{"name":"get_me"},{"name":"get_task"},{"name":"delete_task"}]`}); err != nil {
		t.Fatal(err)
	}
	_, body = e.get(path)
	if !strings.Contains(body, "3 tools, 2 hidden, from the last-known-good list") ||
		strings.Count(body, "hidden by the tool filter") != 2 || strings.Count(body, `<span class="badge state-ok">allowed</span>`) != 1 {
		t.Fatalf("hidden markers wrong: %s", body)
	}
	if !strings.Contains(body, "list_*\nget_*\ntrack_task") {
		t.Fatalf("patterns are not shown one per line")
	}

	// A form without the fields keeps them.
	e.post(path, base)
	if sv, _ = e.store().GetServerByName(ctx, "tt"); len(sv.ToolsAllow) != 3 || !sv.RedactResults {
		t.Fatalf("a form without the fields changed them: %+v", sv)
	}
	// A form with the fields and an unchecked box turns redaction off and clears the lists.
	e.post(path, with(url.Values{"tools_allow": {""}, "tools_deny": {""}, "redact_keys": {""}}))
	if sv, _ = e.store().GetServerByName(ctx, "tt"); len(sv.ToolsAllow) != 0 || len(sv.ToolsDeny) != 0 || sv.RedactResults || len(sv.RedactKeys) != 0 {
		t.Fatalf("cleared form: %+v", sv)
	}
	for _, bad := range []string{"a b", "[x", "x\\"} {
		resp, body := e.post(path, with(url.Values{"tools_allow": {""}, "tools_deny": {bad}}))
		if resp.StatusCode < 400 || !strings.Contains(body, "pattern") {
			t.Fatalf("%q: %d %s", bad, resp.StatusCode, body)
		}
	}
	if sv, _ = e.store().GetServerByName(ctx, "tt"); len(sv.ToolsDeny) != 0 {
		t.Fatal("an invalid pattern was stored")
	}
}

// Admin bodies are bounded: an announced oversized body is refused before it
// is read, and a chunked one is cut, so its form is never used.
func TestRequestBodyLimit(t *testing.T) {
	e := newEnv(t)
	big := "password=correct+horse&pad=" + strings.Repeat("a", maxBodyBytes)

	req, _ := http.NewRequest("POST", e.srv.URL+"/admin/login", strings.NewReader(big))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := e.noFollow.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized body: %d, want 413", resp.StatusCode)
	}

	// A reader of unknown length is sent chunked, without Content-Length,
	// and cut at the limit.
	req, _ = http.NewRequest("POST", e.srv.URL+"/admin/login", io.MultiReader(strings.NewReader(big)))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err = e.noFollow.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	for _, c := range resp.Cookies() {
		if c.Name == cookieName && c.Value != "" {
			t.Fatalf("an oversized chunked body signed in (%d)", resp.StatusCode)
		}
	}

	// Normal forms still work.
	e.login()
}

// A bcrypt hash can replace the plain password; the plain one keeps working
// when no hash is set (every other test).
func TestLoginWithPasswordHash(t *testing.T) {
	h, err := config.HashPassword("correct horse")
	if err != nil {
		t.Fatal(err)
	}
	e := newEnvWith(t, func(o *Options, _ *store.Store) { o.Password, o.PasswordHash = "", h })
	resp, _ := e.do(e.client, "POST", "/admin/login", url.Values{"password": {"wrong"}}, nil)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("wrong password: %d", resp.StatusCode)
	}
	e.login()
}
