package oauth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"golang.org/x/oauth2"

	"github.com/Fabrimat/CentralMCP/internal/store"
	"github.com/Fabrimat/CentralMCP/internal/upstream"
)

func quiet() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func rnd() string {
	b := make([]byte, 12)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// fakeAS is an authorization server that enforces PKCE, exact redirect
// URIs, the resource parameter, single-use codes and refresh token reuse
// detection.
type fakeAS struct {
	t   *testing.T
	srv *httptest.Server

	dcr             bool
	resource        string // expected resource parameter
	firstTTL        int    // expires_in of the first access token of a grant
	ttl             int    // expires_in of later tokens
	rejectRefresh   atomic.Bool
	blankRefresh401 atomic.Bool  // answer refreshes with an empty 401
	failRefresh     atomic.Int32 // answer 503 to this many refreshes
	refreshDelay    time.Duration
	lastScope       atomic.Value
	refreshCalls    atomic.Int32
	registrations   atomic.Int32

	mu      sync.Mutex
	clients map[string]fakeClient
	codes   map[string]fakeCode
	access  map[string]bool
	refresh map[string]string // refresh token -> client id; "" once used
}

type fakeClient struct{ secret, redirect string }

type fakeCode struct {
	client, redirect, challenge, resource string
}

func newFakeAS(t *testing.T, dcr bool) *fakeAS {
	a := &fakeAS{t: t, dcr: dcr, firstTTL: 3600, ttl: 3600,
		clients: map[string]fakeClient{}, codes: map[string]fakeCode{}, access: map[string]bool{}, refresh: map[string]string{}}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/oauth-authorization-server", a.metadata)
	mux.HandleFunc("POST /register", a.register)
	mux.HandleFunc("GET /authorize", a.authorize)
	mux.HandleFunc("POST /token", a.token)
	a.srv = httptest.NewServer(mux)
	t.Cleanup(a.srv.Close)
	return a
}

func (a *fakeAS) metadata(w http.ResponseWriter, r *http.Request) {
	m := map[string]any{
		"issuer":                                         a.srv.URL,
		"authorization_endpoint":                         a.srv.URL + "/authorize",
		"token_endpoint":                                 a.srv.URL + "/token",
		"response_types_supported":                       []string{"code"},
		"code_challenge_methods_supported":               []string{"S256"},
		"authorization_response_iss_parameter_supported": true,
		"scopes_supported":                               []string{"read", "offline_access"},
	}
	if a.dcr {
		m["registration_endpoint"] = a.srv.URL + "/register"
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(m)
}

func (a *fakeAS) register(w http.ResponseWriter, r *http.Request) {
	if !a.dcr {
		http.NotFound(w, r)
		return
	}
	var req struct {
		RedirectURIs []string `json:"redirect_uris"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	id := "dcr-" + rnd()
	a.mu.Lock()
	a.clients[id] = fakeClient{redirect: req.RedirectURIs[0]}
	a.mu.Unlock()
	a.registrations.Add(1)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(map[string]any{"client_id": id, "redirect_uris": req.RedirectURIs,
		"token_endpoint_auth_method": "none"})
}

func (a *fakeAS) preregister(id, secret, redirect string) {
	a.mu.Lock()
	a.clients[id] = fakeClient{secret: secret, redirect: redirect}
	a.mu.Unlock()
}

func (a *fakeAS) authorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	a.mu.Lock()
	c, ok := a.clients[q.Get("client_id")]
	a.mu.Unlock()
	switch {
	case !ok:
		http.Error(w, "unknown client", 400)
		return
	case q.Get("redirect_uri") != c.redirect:
		http.Error(w, "redirect_uri mismatch", 400)
		return
	case q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") == "":
		http.Error(w, "pkce required", 400)
		return
	case q.Get("resource") != a.resource:
		http.Error(w, "wrong resource", 400)
		return
	}
	a.lastScope.Store(q.Get("scope"))
	code := rnd()
	a.mu.Lock()
	a.codes[code] = fakeCode{client: q.Get("client_id"), redirect: c.redirect, challenge: q.Get("code_challenge"), resource: q.Get("resource")}
	a.mu.Unlock()
	u, _ := url.Parse(c.redirect)
	v := url.Values{"code": {code}, "state": {q.Get("state")}, "iss": {a.srv.URL}}
	u.RawQuery = v.Encode()
	http.Redirect(w, r, u.String(), http.StatusFound)
}

func (a *fakeAS) tokenError(w http.ResponseWriter, code string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusBadRequest)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": code})
}

func (a *fakeAS) clientAuth(r *http.Request) (string, bool) {
	id, secret, basic := r.BasicAuth()
	if !basic {
		id, secret = r.PostFormValue("client_id"), r.PostFormValue("client_secret")
	}
	a.mu.Lock()
	c, ok := a.clients[id]
	a.mu.Unlock()
	return id, ok && c.secret == secret
}

func (a *fakeAS) issue(w http.ResponseWriter, client string, ttl int) {
	access, refresh := "at-"+rnd(), "rt-"+rnd()
	a.mu.Lock()
	a.access[access] = true
	a.refresh[refresh] = client
	a.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"access_token": access, "refresh_token": refresh,
		"token_type": "Bearer", "expires_in": ttl})
}

func (a *fakeAS) token(w http.ResponseWriter, r *http.Request) {
	client, ok := a.clientAuth(r)
	if !ok {
		a.tokenError(w, "invalid_client")
		return
	}
	switch r.PostFormValue("grant_type") {
	case "authorization_code":
		a.mu.Lock()
		c, ok := a.codes[r.PostFormValue("code")]
		delete(a.codes, r.PostFormValue("code")) // single use
		a.mu.Unlock()
		sum := sha256.Sum256([]byte(r.PostFormValue("code_verifier")))
		switch {
		case !ok, c.client != client, c.redirect != r.PostFormValue("redirect_uri"),
			base64.RawURLEncoding.EncodeToString(sum[:]) != c.challenge,
			r.PostFormValue("resource") != c.resource:
			a.tokenError(w, "invalid_grant")
			return
		}
		a.issue(w, client, a.firstTTL)
	case "refresh_token":
		a.refreshCalls.Add(1)
		if a.blankRefresh401.Load() {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		time.Sleep(a.refreshDelay)
		if a.failRefresh.Load() > 0 {
			a.failRefresh.Add(-1)
			http.Error(w, "temporarily unavailable", http.StatusServiceUnavailable)
			return
		}
		if r.PostFormValue("resource") != a.resource {
			a.tokenError(w, "invalid_target")
			return
		}
		if a.rejectRefresh.Load() {
			a.tokenError(w, "invalid_grant")
			return
		}
		rt := r.PostFormValue("refresh_token")
		a.mu.Lock()
		owner, known := a.refresh[rt]
		if known {
			a.refresh[rt] = "" // rotated: reuse is detected below
		}
		a.mu.Unlock()
		if !known || owner == "" || owner != client {
			a.tokenError(w, "invalid_grant")
			return
		}
		a.issue(w, client, a.ttl)
	default:
		a.tokenError(w, "unsupported_grant_type")
	}
}

func (a *fakeAS) revokeAccess() {
	a.mu.Lock()
	clear(a.access)
	a.mu.Unlock()
}

func (a *fakeAS) validAccess(tok string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.access[tok]
}

// fakeMCP is an MCP server protected by fakeAS.
type fakeMCP struct {
	srv      *httptest.Server
	url      string // the MCP endpoint, the OAuth resource
	sawAuth  atomic.Int32
	requests atomic.Int32
}

// upstreamVersions, when set, pins the protocol versions of fake upstreams.
var upstreamVersions []string

func newFakeMCP(t *testing.T, as *fakeAS, protected bool) *fakeMCP {
	f := &fakeMCP{}
	s := mcp.NewServer(&mcp.Implementation{Name: "fake", Version: "1"}, &mcp.ServerOptions{SupportedProtocolVersions: upstreamVersions})
	mcp.AddTool(s, &mcp.Tool{Name: "echo"}, func(context.Context, *mcp.CallToolRequest, struct{}) (*mcp.CallToolResult, any, error) {
		return &mcp.CallToolResult{}, nil, nil
	})
	h := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return s }, nil)
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/.well-known/oauth-protected-resource/mcp" && as != nil {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"resource": f.url, "authorization_servers": []string{as.srv.URL}})
			return
		}
		f.requests.Add(1)
		authz := r.Header.Get("Authorization")
		if authz != "" {
			f.sawAuth.Add(1)
		}
		if protected && !as.validAccess(strings.TrimPrefix(authz, "Bearer ")) {
			w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Bearer resource_metadata="%s/.well-known/oauth-protected-resource/mcp"`, f.srv.URL))
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		h.ServeHTTP(w, r)
	}))
	f.url = f.srv.URL + "/mcp"
	t.Cleanup(func() {
		f.srv.CloseClientConnections()
		f.srv.Close()
	})
	return f
}

type env struct {
	t    *testing.T
	as   *fakeAS
	up   *fakeMCP
	st   *store.Store
	mgr  *Manager
	pool *upstream.Pool
	sv   *store.Server
	cb   *httptest.Server // serves /oauth/callback
}

func newEnv(t *testing.T, dcr bool) *env {
	t.Helper()
	as := newFakeAS(t, dcr)
	up := newFakeMCP(t, as, true)
	as.resource = up.url
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	st, err := store.Open(context.Background(), t.TempDir(), key)
	if err != nil {
		t.Fatal(err)
	}
	e := &env{t: t, as: as, up: up, st: st}
	cbMux := http.NewServeMux()
	e.cb = httptest.NewServer(cbMux)
	e.sv = &store.Server{Name: "secured", URL: up.url, Transport: store.TransportStreamableHTTP, AuthMode: store.AuthOAuth, Enabled: true}
	if err := st.CreateServer(context.Background(), e.sv); err != nil {
		t.Fatal(err)
	}
	e.mgr, e.pool = e.newRuntime()
	cbMux.Handle("/oauth/callback", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		e.mgr.CallbackHandler().ServeHTTP(w, r)
	}))
	t.Cleanup(func() {
		e.cb.Close()
		e.pool.Close()
		st.Close()
	})
	return e
}

// newRuntime builds a manager and pool over the env's store, the way main
// does: index loaded before the first Sync.
func (e *env) newRuntime() (*Manager, *upstream.Pool) {
	mgr := New(e.st, Options{RedirectURI: e.cb.URL + "/oauth/callback", Logger: quiet()})
	pool := upstream.New(upstream.Options{Logger: quiet(), LazyConnect: true, Tokens: mgr, MinBackoff: 20 * time.Millisecond, MaxBackoff: 50 * time.Millisecond})
	mgr.SetOnChange(pool.Restart)
	servers, err := e.st.ListServers(context.Background())
	if err != nil {
		e.t.Fatal(err)
	}
	if err := mgr.LoadIndex(context.Background(), servers); err != nil {
		e.t.Fatal(err)
	}
	pool.Sync(servers)
	return mgr, pool
}

var noRedirect = &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

// authorize plays the browser: open the provider URL, take its redirect to
// the callback, and return the callback page.
func (e *env) authorize(authURL string) (int, string) {
	e.t.Helper()
	resp, err := noRedirect.Get(authURL)
	if err != nil {
		e.t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		e.t.Fatalf("authorize: %d", resp.StatusCode)
	}
	cb, err := http.Get(resp.Header.Get("Location"))
	if err != nil {
		e.t.Fatal(err)
	}
	defer cb.Body.Close()
	b, _ := io.ReadAll(cb.Body)
	return cb.StatusCode, string(b)
}

func (e *env) connect() {
	e.t.Helper()
	authURL, err := e.mgr.Start(context.Background(), e.sv.ID)
	if err != nil {
		e.t.Fatal(err)
	}
	if code, body := e.authorize(authURL); code != http.StatusOK || !strings.Contains(body, "Connected") {
		e.t.Fatalf("callback: %d %s", code, body)
	}
}

func (e *env) health() upstream.Health {
	h, _ := e.pool.Health(e.sv.ID)
	return h
}

func TestFullFlowWithDynamicRegistration(t *testing.T) {
	e := newEnv(t, true)
	if h := e.health(); h.State != upstream.StateNeedsAuth {
		t.Fatalf("before connecting: %s", h.State)
	}
	if _, err := e.pool.Tools(context.Background(), e.sv.ID); !errors.Is(err, upstream.ErrNeedsAuth) {
		t.Fatalf("before connecting: err = %v", err)
	}
	e.connect()
	tools, err := e.pool.Tools(context.Background(), e.sv.ID)
	if err != nil {
		t.Fatalf("after connecting: %v", err)
	}
	if len(tools) != 1 || e.health().State != upstream.StateOK {
		t.Fatalf("tools %d, health %+v", len(tools), e.health())
	}
	st := e.mgr.Status(context.Background(), e.sv)
	if !st.Connected || !st.CanRefresh || !st.Registered || st.Issuer != e.as.srv.URL {
		t.Fatalf("status = %+v", st)
	}
}

func TestManualClient(t *testing.T) {
	e := newEnv(t, false)
	if _, err := e.mgr.Start(context.Background(), e.sv.ID); !errors.Is(err, ErrManualClientRequired) {
		t.Fatalf("err = %v, want ErrManualClientRequired", err)
	}
	e.as.preregister("manual-id", "manual-secret", e.cb.URL+"/oauth/callback")
	e.sv.OAuthClientID, e.sv.OAuthClientSecret = "manual-id", "manual-secret"
	if err := e.st.UpdateServer(context.Background(), e.sv); err != nil {
		t.Fatal(err)
	}
	e.connect()
	if _, err := e.pool.Tools(context.Background(), e.sv.ID); err != nil {
		t.Fatal(err)
	}
	// The secret is used for refreshes too.
	if _, err := e.mgr.Token(context.Background(), e.sv, true); err != nil {
		t.Fatalf("refresh with a manual client: %v", err)
	}
	if e.as.registrations.Load() != 0 {
		t.Fatal("registered a client although one was configured")
	}
}

func TestRefreshIsSingleFlightAndRotationIsPersisted(t *testing.T) {
	e := newEnv(t, true)
	e.as.firstTTL = 30 // inside the refresh margin: the next use refreshes
	e.connect()
	ctx := context.Background()

	var wg sync.WaitGroup
	tokens := make([]string, 20)
	for i := range tokens {
		wg.Go(func() {
			tok, err := e.mgr.Token(ctx, e.sv, false)
			if err != nil {
				t.Error(err)
			}
			tokens[i] = tok
		})
	}
	wg.Wait()
	if n := e.as.refreshCalls.Load(); n != 1 {
		t.Fatalf("%d refreshes for 20 concurrent callers, want 1", n)
	}
	for _, tok := range tokens {
		if tok != tokens[0] {
			t.Fatal("callers got different tokens")
		}
	}

	// The rotated refresh token was kept: forcing another refresh works
	// (the fake rejects reuse of the old one)...
	if _, err := e.mgr.Token(ctx, e.sv, true); err != nil {
		t.Fatalf("second refresh: %v", err)
	}
	// ...and it was persisted: a fresh manager can refresh too.
	fresh := New(e.st, Options{RedirectURI: e.cb.URL + "/oauth/callback", Logger: quiet()})
	if _, err := fresh.Token(ctx, e.sv, true); err != nil {
		t.Fatalf("refresh from the stored token: %v", err)
	}
	creds, _ := e.st.GetOAuthCredentials(ctx, e.sv.ID)
	if time.Until(creds.ExpiresAt) < 30*time.Minute {
		t.Fatalf("stored expiry not updated: %s", creds.ExpiresAt)
	}
}

func TestRefreshRejectedMeansNeedsAuth(t *testing.T) {
	e := newEnv(t, true)
	e.connect()
	ctx := context.Background()
	if _, err := e.pool.Tools(ctx, e.sv.ID); err != nil {
		t.Fatal(err)
	}
	e.as.rejectRefresh.Store(true)
	e.as.revokeAccess()
	e.up.srv.CloseClientConnections()

	// The call hits a 401; the reconnect forces one refresh, which the
	// provider rejects: the server needs a new authorization.
	_, _ = e.pool.CallTool(ctx, e.sv.ID, &mcp.CallToolParams{Name: "echo"})
	deadline := time.Now().Add(10 * time.Second)
	for e.health().State != upstream.StateNeedsAuth {
		if time.Now().After(deadline) {
			t.Fatalf("health = %+v", e.health())
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !strings.Contains(e.health().LastError, "invalid_grant") {
		t.Fatalf("last error = %q", e.health().LastError)
	}
	calls := e.as.refreshCalls.Load()
	time.Sleep(300 * time.Millisecond)
	if e.as.refreshCalls.Load() != calls {
		t.Fatal("kept refreshing after the provider rejected the grant")
	}
	if _, err := e.pool.Tools(ctx, e.sv.ID); !errors.Is(err, upstream.ErrNeedsAuth) {
		t.Fatalf("err = %v", err)
	}

	// Reconnecting brings it back.
	e.as.rejectRefresh.Store(false)
	e.connect()
	if _, err := e.pool.Tools(ctx, e.sv.ID); err != nil {
		t.Fatalf("after reconnecting: %v", err)
	}
}

func TestAbandonedReconnectKeepsTheServerWorking(t *testing.T) {
	e := newEnv(t, true)
	e.connect()
	ctx := context.Background()
	// A new attempt registers a new client but is never completed.
	if _, err := e.mgr.Start(ctx, e.sv.ID); err != nil {
		t.Fatal(err)
	}
	if e.as.registrations.Load() != 2 {
		t.Fatalf("registrations = %d", e.as.registrations.Load())
	}
	if _, err := e.mgr.Token(ctx, e.sv, true); err != nil {
		t.Fatalf("refresh after an abandoned attempt: %v", err)
	}
	if _, err := e.pool.Tools(ctx, e.sv.ID); err != nil {
		t.Fatal(err)
	}
}

func TestCredentialsAreBoundToTheURL(t *testing.T) {
	e := newEnv(t, true)
	e.connect()
	ctx := context.Background()
	other := newFakeMCP(t, nil, false)

	moved := *e.sv
	moved.URL = other.url
	if err := e.st.UpdateServer(ctx, &moved); err != nil {
		t.Fatal(err)
	}
	if _, err := e.mgr.Token(ctx, &moved, false); !errors.Is(err, upstream.ErrNeedsAuth) {
		t.Fatalf("token for another URL: err = %v", err)
	}
	e.pool.Sync([]*store.Server{&moved})
	if _, err := e.pool.Tools(ctx, moved.ID); !errors.Is(err, upstream.ErrNeedsAuth) {
		t.Fatalf("err = %v", err)
	}
	if other.sawAuth.Load() != 0 {
		t.Fatal("a token was sent to the new URL")
	}
}

func TestColdStartConnectsWithStoredCredentials(t *testing.T) {
	e := newEnv(t, true)
	e.connect()
	mgr, pool := e.newRuntime()
	defer pool.Close()
	_ = mgr
	h, _ := pool.Health(e.sv.ID)
	if h.State != upstream.StateIdle {
		t.Fatalf("fresh pool: %s, want idle", h.State)
	}
	if _, err := pool.Tools(context.Background(), e.sv.ID); err != nil {
		t.Fatalf("fresh pool: %v", err)
	}
}

func TestCallbackFromAnotherInstance(t *testing.T) {
	e := newEnv(t, true)
	authURL, err := e.mgr.Start(context.Background(), e.sv.ID)
	if err != nil {
		t.Fatal(err)
	}
	// Restart between Start and the callback.
	e.pool.Close()
	e.mgr, e.pool = e.newRuntime()
	if code, body := e.authorize(authURL); code != http.StatusOK {
		t.Fatalf("callback after restart: %d %s", code, body)
	}
	if _, err := e.pool.Tools(context.Background(), e.sv.ID); err != nil {
		t.Fatal(err)
	}
}

func TestCallbackHardening(t *testing.T) {
	e := newEnv(t, true)
	get := func(q string) (int, string, http.Header) {
		resp, err := http.Get(e.cb.URL + "/oauth/callback?" + q)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b), resp.Header
	}

	code, body, h := get("state=nope&code=x")
	if code != 400 || !strings.Contains(body, "invalid or has expired") {
		t.Fatalf("unknown state: %d %s", code, body)
	}
	if h.Get("Cache-Control") != "no-store" || h.Get("Referrer-Policy") != "no-referrer" {
		t.Fatalf("headers = %v", h)
	}
	if resp, _ := http.Post(e.cb.URL+"/oauth/callback", "text/plain", nil); resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("POST: %d", resp.StatusCode)
	}

	// Provider error text is escaped and the state is consumed.
	authURL, _ := e.mgr.Start(context.Background(), e.sv.ID)
	state := mustQuery(t, authURL, "state")
	code, body, _ = get("state=" + state + "&error=access_denied&error_description=%3Cscript%3Ex%3C%2Fscript%3E")
	if code != 400 || strings.Contains(body, "<script>") || !strings.Contains(body, "access_denied") {
		t.Fatalf("provider error: %d %s", code, body)
	}
	if code, _, _ = get("state=" + state + "&code=x"); code != 400 {
		t.Fatal("consumed state accepted again")
	}

	// Wrong issuer.
	authURL, _ = e.mgr.Start(context.Background(), e.sv.ID)
	resp, _ := noRedirect.Get(authURL)
	loc, _ := url.Parse(resp.Header.Get("Location"))
	q := loc.Query()
	q.Set("iss", "https://evil.example")
	code, body, _ = get(q.Encode())
	if code != 400 || !strings.Contains(body, "unexpected issuer") {
		t.Fatalf("wrong issuer: %d %s", code, body)
	}

	// Replay of a successful callback.
	authURL, _ = e.mgr.Start(context.Background(), e.sv.ID)
	resp, _ = noRedirect.Get(authURL)
	cbURL := resp.Header.Get("Location")
	if r, _ := http.Get(cbURL); r.StatusCode != 200 {
		t.Fatalf("first callback: %d", r.StatusCode)
	}
	if r, _ := http.Get(cbURL); r.StatusCode != 400 {
		t.Fatalf("replayed callback: %d", r.StatusCode)
	}

	// The server switched away from OAuth while the admin was at the provider.
	authURL, _ = e.mgr.Start(context.Background(), e.sv.ID)
	resp, _ = noRedirect.Get(authURL)
	sv := *e.sv
	sv.AuthMode = store.AuthNone
	if err := e.st.UpdateServer(context.Background(), &sv); err != nil {
		t.Fatal(err)
	}
	r, _ := http.Get(resp.Header.Get("Location"))
	b, _ := io.ReadAll(r.Body)
	if r.StatusCode != 400 || !strings.Contains(string(b), "settings changed") {
		t.Fatalf("after a mode change: %d %s", r.StatusCode, b)
	}
}

func TestDisconnect(t *testing.T) {
	e := newEnv(t, true)
	e.connect()
	ctx := context.Background()
	if _, err := e.pool.Tools(ctx, e.sv.ID); err != nil {
		t.Fatal(err)
	}
	authURL, _ := e.mgr.Start(ctx, e.sv.ID) // pending attempt, removed too
	if err := e.mgr.Disconnect(ctx, e.sv.ID); err != nil {
		t.Fatal(err)
	}
	if e.health().State != upstream.StateNeedsAuth {
		t.Fatalf("after disconnect: %s", e.health().State)
	}
	if _, err := e.mgr.Token(ctx, e.sv, false); !errors.Is(err, upstream.ErrNeedsAuth) {
		t.Fatalf("token after disconnect: %v", err)
	}
	if code, _ := e.authorize(authURL); code != 400 {
		t.Fatal("pending attempt survived the disconnect")
	}
	if e.mgr.Status(ctx, e.sv).Connected {
		t.Fatal("still connected")
	}
}

func mustQuery(t *testing.T, raw, key string) string {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u.Query().Get(key)
}

func TestOfflineAccessIsRequested(t *testing.T) {
	e := newEnv(t, true)
	e.connect()
	if scope, _ := e.as.lastScope.Load().(string); !strings.Contains(scope, "offline_access") {
		t.Fatalf("scope = %q", scope)
	}
}

// Reconnecting a server whose session is open must not deadlock: closing
// the old stateful session sends a DELETE, which needs a token, while the
// callback restarts the session.
func TestReconnectWithAnOpenSession(t *testing.T) {
	upstreamVersions = []string{"2025-11-25"}
	defer func() { upstreamVersions = nil }()
	e := newEnv(t, true)
	e.connect()
	ctx := context.Background()
	if _, err := e.pool.Tools(ctx, e.sv.ID); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		e.connect()
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("reconnect deadlocked")
	}
	if _, err := e.pool.Tools(ctx, e.sv.ID); err != nil {
		t.Fatalf("after reconnect: %v", err)
	}
}

// A refresh that fails for a transient reason is retried, never parked.
func TestTransientRefreshFailureRecovers(t *testing.T) {
	e := newEnv(t, true)
	e.connect()
	ctx := context.Background()
	if _, err := e.pool.Tools(ctx, e.sv.ID); err != nil {
		t.Fatal(err)
	}
	e.as.failRefresh.Store(1)
	e.as.revokeAccess()
	e.up.srv.CloseClientConnections()
	_, _ = e.pool.CallTool(ctx, e.sv.ID, &mcp.CallToolParams{Name: "echo"})
	deadline := time.Now().Add(10 * time.Second)
	for e.health().State != upstream.StateOK || e.as.failRefresh.Load() != 0 {
		if e.health().State == upstream.StateNeedsAuth {
			t.Fatalf("parked after a transient failure: %+v", e.health())
		}
		if time.Now().After(deadline) {
			t.Fatalf("health = %+v", e.health())
		}
		_, _ = e.pool.Tools(ctx, e.sv.ID)
		time.Sleep(20 * time.Millisecond)
	}
}

// A caller giving up during a refresh must not lose the rotated token.
func TestRefreshSurvivesCallerCancel(t *testing.T) {
	e := newEnv(t, true)
	e.as.firstTTL = 30
	e.connect()
	e.as.refreshDelay = 300 * time.Millisecond
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	_, _ = e.mgr.Token(ctx, e.sv, false)
	e.as.refreshDelay = 0
	if _, err := e.mgr.Token(context.Background(), e.sv, true); err != nil {
		t.Fatalf("refresh after a cancelled one: %v", err)
	}
	fresh := New(e.st, Options{RedirectURI: e.cb.URL + "/oauth/callback", Logger: quiet()})
	if _, err := fresh.Token(context.Background(), e.sv, true); err != nil {
		t.Fatalf("stored token after a cancelled refresh: %v", err)
	}
}

func TestTerminalByStatusWithoutErrorBody(t *testing.T) {
	for status, want := range map[int]bool{400: true, 401: true, 403: false, 429: false, 500: false, 503: false} {
		err := &oauth2.RetrieveError{Response: &http.Response{StatusCode: status, Status: http.StatusText(status)}}
		if got := terminal(err); got != want {
			t.Errorf("status %d without error code: terminal = %v, want %v", status, got, want)
		}
	}
	if !terminal(&oauth2.RetrieveError{ErrorCode: "invalid_grant", Response: &http.Response{StatusCode: 500}}) {
		t.Error("invalid_grant not terminal")
	}
}

// A provider answering a refresh with a blank 401 (no JSON) parks the
// server instead of retrying forever.
func TestBlankRefreshRejectionParks(t *testing.T) {
	e := newEnv(t, true)
	e.connect()
	e.as.blankRefresh401.Store(true)
	_, err := e.mgr.Token(context.Background(), e.sv, true)
	if !errors.Is(err, upstream.ErrNeedsAuth) {
		t.Fatalf("err = %v, want ErrNeedsAuth", err)
	}
}
