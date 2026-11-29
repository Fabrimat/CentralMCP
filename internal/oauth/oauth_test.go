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
	cimd            bool         // advertises client_id_metadata_document_supported
	loopbackOnly    bool         // /register accepts only loopback redirect URIs and issues a secret
	base            string       // overrides srv.URL as the issuer and endpoint base
	resource        string       // expected resource parameter
	lastQuery       atomic.Value // url.Values of the last accepted authorize request
	cimdFetches     atomic.Int32
	mux             *http.ServeMux
	firstTTL        int // expires_in of the first access token of a grant
	ttl             int // expires_in of later tokens
	rejectRefresh   atomic.Bool
	blankRefresh401 atomic.Bool  // answer refreshes with an empty 401
	failRefresh     atomic.Int32 // answer 503 to this many refreshes
	noRefreshToken  atomic.Bool  // issue no refresh token with the code exchange
	scope           atomic.Value // string: scope of issued tokens, default "read"
	expiresInString atomic.Bool  // send expires_in as a JSON string
	refreshBody400  atomic.Value // string: answer refreshes with 400 and this JSON body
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
	a.mux = mux
	a.srv = httptest.NewServer(mux)
	t.Cleanup(a.srv.Close)
	return a
}

func (a *fakeAS) baseURL() string {
	if a.base != "" {
		return a.base
	}
	return a.srv.URL
}

func (a *fakeAS) metadata(w http.ResponseWriter, r *http.Request) {
	m := map[string]any{
		"issuer":                                         a.baseURL(),
		"authorization_endpoint":                         a.baseURL() + "/authorize",
		"token_endpoint":                                 a.baseURL() + "/token",
		"response_types_supported":                       []string{"code"},
		"code_challenge_methods_supported":               []string{"S256"},
		"authorization_response_iss_parameter_supported": true,
		"scopes_supported":                               []string{"read", "offline_access"},
	}
	if a.dcr {
		m["registration_endpoint"] = a.baseURL() + "/register"
	}
	if a.cimd {
		m["client_id_metadata_document_supported"] = true
	}
	if a.loopbackOnly {
		m["token_endpoint_auth_methods_supported"] = []string{"client_secret_post"}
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
	if a.loopbackOnly {
		for _, u := range req.RedirectURIs {
			if store.ValidateLoopbackRedirect(u) != nil {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"error":"invalid_redirect_uri"}`))
				return
			}
		}
	}
	id := "dcr-" + rnd()
	resp := map[string]any{"client_id": id, "redirect_uris": req.RedirectURIs, "token_endpoint_auth_method": "none"}
	secret := ""
	if a.loopbackOnly {
		secret = "sec-" + rnd()
		resp["client_secret"] = secret
		resp["token_endpoint_auth_method"] = "client_secret_post"
	}
	a.mu.Lock()
	a.clients[id] = fakeClient{secret: secret, redirect: req.RedirectURIs[0]}
	a.mu.Unlock()
	a.registrations.Add(1)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(resp)
}

func (a *fakeAS) preregister(id, secret, redirect string) {
	a.mu.Lock()
	a.clients[id] = fakeClient{secret: secret, redirect: redirect}
	a.mu.Unlock()
}

func (a *fakeAS) authorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	if a.cimd && strings.HasPrefix(q.Get("client_id"), "http") {
		if !a.fetchClientMetadata(w, q.Get("client_id"), q.Get("redirect_uri")) {
			return
		}
	}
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
	a.lastQuery.Store(q)
	code := rnd()
	a.mu.Lock()
	a.codes[code] = fakeCode{client: q.Get("client_id"), redirect: c.redirect, challenge: q.Get("code_challenge"), resource: q.Get("resource")}
	a.mu.Unlock()
	u, _ := url.Parse(c.redirect)
	v := url.Values{"code": {code}, "state": {q.Get("state")}, "iss": {a.baseURL()}}
	u.RawQuery = v.Encode()
	http.Redirect(w, r, u.String(), http.StatusFound)
}

// fetchClientMetadata plays a provider resolving a client ID that is a URL:
// the document must name that exact URL as its client_id and list the
// redirect URI. The client is then known by that ID.
func (a *fakeAS) fetchClientMetadata(w http.ResponseWriter, clientID, redirect string) bool {
	a.cimdFetches.Add(1)
	resp, err := http.Get(clientID)
	if err != nil {
		http.Error(w, "cannot fetch client metadata", 400)
		return false
	}
	defer resp.Body.Close()
	var doc struct {
		ClientID     string   `json:"client_id"`
		RedirectURIs []string `json:"redirect_uris"`
		AuthMethod   string   `json:"token_endpoint_auth_method"`
	}
	if resp.StatusCode != 200 || json.NewDecoder(resp.Body).Decode(&doc) != nil || doc.ClientID != clientID {
		http.Error(w, "client metadata mismatch", 400)
		return false
	}
	if !contains(doc.RedirectURIs, redirect) || doc.AuthMethod != "none" {
		http.Error(w, "redirect_uri not in client metadata", 400)
		return false
	}
	a.mu.Lock()
	a.clients[clientID] = fakeClient{redirect: redirect}
	a.mu.Unlock()
	return true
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
	resp := map[string]any{"access_token": access, "refresh_token": refresh,
		"token_type": "Bearer", "expires_in": ttl, "scope": "read"}
	if sc, _ := a.scope.Load().(string); sc != "" {
		resp["scope"] = sc
	}
	if ttl == 0 {
		delete(resp, "expires_in")
	} else if a.expiresInString.Load() {
		resp["expires_in"] = fmt.Sprint(ttl)
	}
	_ = json.NewEncoder(w).Encode(resp)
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
		if a.noRefreshToken.Load() {
			access := "at-" + rnd()
			a.mu.Lock()
			a.access[access] = true
			a.mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": access, "token_type": "Bearer", "expires_in": a.firstTTL})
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
		if body, _ := a.refreshBody400.Load().(string); body != "" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(body))
			return
		}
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
	noPRM    bool         // do not serve protected resource metadata
	asMux    http.Handler // when set, serves every path except /mcp
}

// upstreamVersions, when set, pins the protocol versions of fake upstreams.
var upstreamVersions []string

func newFakeMCP(t *testing.T, as *fakeAS, protected bool) *fakeMCP {
	return newFakeMCPOpts(t, as, protected, nil)
}

func newFakeMCPOpts(t *testing.T, as *fakeAS, protected bool, tweak func(*fakeMCP)) *fakeMCP {
	f := &fakeMCP{}
	if tweak != nil {
		tweak(f)
	}
	s := mcp.NewServer(&mcp.Implementation{Name: "fake", Version: "1"}, &mcp.ServerOptions{SupportedProtocolVersions: upstreamVersions})
	mcp.AddTool(s, &mcp.Tool{Name: "echo"}, func(context.Context, *mcp.CallToolRequest, struct{}) (*mcp.CallToolResult, any, error) {
		return &mcp.CallToolResult{}, nil, nil
	})
	h := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return s }, nil)
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if f.asMux != nil && r.URL.Path != "/mcp" {
			f.asMux.ServeHTTP(w, r)
			return
		}
		if r.URL.Path == "/.well-known/oauth-protected-resource/mcp" && as != nil && !f.noPRM {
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
	meta *httptest.Server // serves the client metadata document
	log  *slog.Logger
	gap  time.Duration
}

type envConfig struct {
	dcr, cimd, loopbackOnly bool
	// noPRM: the upstream serves no protected resource metadata and hosts
	// the authorization server on its own origin (the discovery fallback).
	noPRM bool
	// metadataURL serves the manager's client metadata document on a
	// loopback http URL, injected through Options like main does for https.
	metadataURL bool
	server      func(*store.Server)
	// logger receives the manager's logs.
	logger *slog.Logger
	// strikeGap is the manager's least time between counted strikes; tests
	// that make several quickly leave it zero.
	strikeGap time.Duration
}

func newEnv(t *testing.T, dcr bool) *env {
	return newEnvWith(t, envConfig{dcr: dcr})
}

func newEnvWith(t *testing.T, c envConfig) *env {
	t.Helper()
	as := newFakeAS(t, c.dcr)
	as.cimd, as.loopbackOnly = c.cimd, c.loopbackOnly
	var up *fakeMCP
	if c.noPRM {
		up = newFakeMCPOpts(t, as, true, func(f *fakeMCP) { f.noPRM, f.asMux = true, as.mux })
		as.base = up.srv.URL
		as.resource = ""
	} else {
		up = newFakeMCP(t, as, true)
		as.resource = up.url
	}
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	st, err := store.Open(context.Background(), t.TempDir(), key)
	if err != nil {
		t.Fatal(err)
	}
	e := &env{t: t, as: as, up: up, st: st, log: c.logger, gap: c.strikeGap}
	cbMux := http.NewServeMux()
	e.cb = httptest.NewServer(cbMux)
	if c.metadataURL {
		e.meta = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			e.mgr.ClientMetadataHandler().ServeHTTP(w, r)
		}))
		t.Cleanup(e.meta.Close)
	}
	e.sv = &store.Server{Name: "secured", URL: up.url, Transport: store.TransportStreamableHTTP, AuthMode: store.AuthOAuth, Enabled: true}
	if c.server != nil {
		c.server(e.sv)
	}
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
	opts := Options{RedirectURI: e.cb.URL + "/oauth/callback", Logger: quiet()}
	if e.log != nil {
		opts.Logger = e.log
	}
	if e.meta != nil {
		opts.ClientMetadataURL = e.meta.URL + "/oauth/client-metadata.json"
	}
	mgr := New(e.st, opts)
	mgr.strikeGap = e.gap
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
	res, err := e.mgr.Start(context.Background(), e.sv.ID)
	if err != nil {
		e.t.Fatal(err)
	}
	if code, body := e.authorize(res.AuthURL); code != http.StatusOK || !strings.Contains(body, "Connected") {
		e.t.Fatalf("callback: %d %s", code, body)
	}
}

func (e *env) startURL(ctx context.Context) string {
	e.t.Helper()
	res, err := e.mgr.Start(ctx, e.sv.ID)
	if err != nil {
		e.t.Fatal(err)
	}
	return res.AuthURL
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
	authURL := e.startURL(context.Background())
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
	authURL := e.startURL(context.Background())
	state := mustQuery(t, authURL, "state")
	code, body, _ = get("state=" + state + "&error=access_denied&error_description=%3Cscript%3Ex%3C%2Fscript%3E")
	if code != 400 || strings.Contains(body, "<script>") || !strings.Contains(body, "access_denied") {
		t.Fatalf("provider error: %d %s", code, body)
	}
	if code, _, _ = get("state=" + state + "&code=x"); code != 400 {
		t.Fatal("consumed state accepted again")
	}

	// Wrong issuer.
	authURL = e.startURL(context.Background())
	resp, _ := noRedirect.Get(authURL)
	loc, _ := url.Parse(resp.Header.Get("Location"))
	q := loc.Query()
	q.Set("iss", "https://evil.example")
	code, body, _ = get(q.Encode())
	if code != 400 || !strings.Contains(body, "unexpected issuer") {
		t.Fatalf("wrong issuer: %d %s", code, body)
	}

	// Replay of a successful callback.
	authURL = e.startURL(context.Background())
	resp, _ = noRedirect.Get(authURL)
	cbURL := resp.Header.Get("Location")
	if r, _ := http.Get(cbURL); r.StatusCode != 200 {
		t.Fatalf("first callback: %d", r.StatusCode)
	}
	if r, _ := http.Get(cbURL); r.StatusCode != 400 {
		t.Fatalf("replayed callback: %d", r.StatusCode)
	}

	// The server switched away from OAuth while the admin was at the provider.
	authURL = e.startURL(context.Background())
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
	authURL := e.startURL(ctx) // pending attempt, removed too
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

func (e *env) setServer(f func(*store.Server)) {
	e.t.Helper()
	f(e.sv)
	if err := e.st.UpdateServer(context.Background(), e.sv); err != nil {
		e.t.Fatal(err)
	}
}

// browse opens the provider URL and returns the address it redirects to.
func (e *env) browse(authURL string) string {
	e.t.Helper()
	resp, err := noRedirect.Get(authURL)
	if err != nil {
		e.t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		e.t.Fatalf("authorize: %d", resp.StatusCode)
	}
	return resp.Header.Get("Location")
}

const loopbackRedirect = "http://127.0.0.1:8765/callback"

func TestNoPRMSendsNoResourceParameter(t *testing.T) {
	e := newEnvWith(t, envConfig{dcr: true, noPRM: true})
	e.connect() // the fake rejects any resource parameter at authorize, exchange and refresh
	if _, err := e.pool.Tools(context.Background(), e.sv.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := e.mgr.Token(context.Background(), e.sv, true); err != nil {
		t.Fatalf("refresh without a resource: %v", err)
	}
	if q, _ := e.as.lastQuery.Load().(url.Values); q.Has("resource") {
		t.Fatalf("resource sent without protected resource metadata: %v", q)
	}
}

func TestPRMResourceIsSentEverywhere(t *testing.T) {
	e := newEnv(t, true) // the fake enforces resource == PRM resource at all three requests
	e.connect()
	if q, _ := e.as.lastQuery.Load().(url.Values); q.Get("resource") != e.up.url {
		t.Fatalf("authorize resource = %q", q.Get("resource"))
	}
	if _, err := e.mgr.Token(context.Background(), e.sv, true); err != nil {
		t.Fatalf("refresh: %v", err)
	}
}

func TestAuthorizeParamsReachTheProvider(t *testing.T) {
	e := newEnvWith(t, envConfig{dcr: true, server: func(sv *store.Server) {
		sv.OAuthAuthorizeParams = map[string]string{"prompt": "consent", "access_type": "offline"}
	}})
	e.connect()
	q, _ := e.as.lastQuery.Load().(url.Values)
	if q.Get("prompt") != "consent" || q.Get("access_type") != "offline" {
		t.Fatalf("authorize query = %v", q)
	}
}

func newCIMDEnv(t *testing.T, supported bool) *env {
	return newEnvWith(t, envConfig{cimd: supported, metadataURL: true})
}

func TestCIMDFullFlow(t *testing.T) {
	e := newCIMDEnv(t, true)
	e.connect()
	if e.as.cimdFetches.Load() == 0 {
		t.Fatal("the provider never fetched the client metadata document")
	}
	if e.as.registrations.Load() != 0 {
		t.Fatal("registered a client although the document was usable")
	}
	if _, err := e.pool.Tools(context.Background(), e.sv.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := e.mgr.Token(context.Background(), e.sv, true); err != nil {
		t.Fatalf("refresh with a CIMD client: %v", err)
	}
	st := e.mgr.Status(context.Background(), e.sv)
	if !st.Connected || st.Registered {
		t.Fatalf("status = %+v", st)
	}
}

func TestCIMDRequiresProviderSupport(t *testing.T) {
	e := newCIMDEnv(t, false)
	if _, err := e.mgr.Start(context.Background(), e.sv.ID); !errors.Is(err, ErrManualClientRequired) {
		t.Fatalf("err = %v, want ErrManualClientRequired", err)
	}
}

func TestCIMDNotUsedWithLoopbackRedirect(t *testing.T) {
	e := newCIMDEnv(t, true)
	e.setServer(func(sv *store.Server) { sv.OAuthRedirectURI = loopbackRedirect })
	if _, err := e.mgr.Start(context.Background(), e.sv.ID); !errors.Is(err, ErrManualClientRequired) {
		t.Fatalf("err = %v, want ErrManualClientRequired", err)
	}
	if e.as.cimdFetches.Load() != 0 {
		t.Fatal("CIMD used with a loopback redirect")
	}
}

func TestClientMetadataDocument(t *testing.T) {
	e := newCIMDEnv(t, true)
	resp, err := http.Get(e.meta.URL + "/oauth/client-metadata.json")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var doc map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&doc); err != nil {
		t.Fatal(err)
	}
	if resp.Header.Get("Content-Type") != "application/json" || resp.Header.Get("Cache-Control") == "" {
		t.Fatalf("headers = %v", resp.Header)
	}
	if doc["client_id"] != e.meta.URL+"/oauth/client-metadata.json" || doc["token_endpoint_auth_method"] != "none" ||
		doc["client_name"] != "CentralMCP" {
		t.Fatalf("doc = %v", doc)
	}
	if uris, _ := doc["redirect_uris"].([]any); len(uris) != 1 || uris[0] != e.cb.URL+"/oauth/callback" {
		t.Fatalf("redirect_uris = %v", doc["redirect_uris"])
	}

	// Without a configured URL there is no document.
	plain := New(e.st, Options{RedirectURI: "https://gw.example/oauth/callback", Logger: quiet()})
	rec := httptest.NewRecorder()
	plain.ClientMetadataHandler().ServeHTTP(rec, httptest.NewRequest("GET", "/oauth/client-metadata.json", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("unconfigured: %d", rec.Code)
	}
}

func TestClientMetadataURL(t *testing.T) {
	for in, want := range map[string]string{
		"https://gw.example":      "https://gw.example/oauth/client-metadata.json",
		"https://gw.example/":     "https://gw.example/oauth/client-metadata.json",
		"https://gw.example/base": "https://gw.example/base/oauth/client-metadata.json",
		"http://gw.example":       "",
		"http://127.0.0.1:8080":   "",
		"":                        "",
	} {
		if got := ClientMetadataURL(in); got != want {
			t.Errorf("ClientMetadataURL(%q) = %q, want %q", in, got, want)
		}
	}
}

func newLoopbackEnv(t *testing.T) *env {
	return newEnvWith(t, envConfig{dcr: true, loopbackOnly: true, server: func(sv *store.Server) { sv.OAuthRedirectURI = loopbackRedirect }})
}

func TestLoopbackProviderFullFlow(t *testing.T) {
	e := newLoopbackEnv(t)
	ctx := context.Background()
	res, err := e.mgr.Start(ctx, e.sv.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !res.ManualCompletion {
		t.Fatal("ManualCompletion not set for a loopback redirect")
	}
	pasted := e.browse(res.AuthURL)
	if !strings.HasPrefix(pasted, loopbackRedirect+"?") {
		t.Fatalf("redirected to %q", pasted)
	}
	if err := e.mgr.CompleteManual(ctx, e.sv.ID, pasted); err != nil {
		t.Fatal(err)
	}
	if _, err := e.pool.Tools(ctx, e.sv.ID); err != nil {
		t.Fatal(err)
	}
	// The client secret and its client_secret_post method keep working.
	if _, err := e.mgr.Token(ctx, e.sv, true); err != nil {
		t.Fatalf("refresh: %v", err)
	}
	// A public attempt is not manual.
	if res, err := newEnv(t, true).mgr.Start(ctx, 1); err != nil || res.ManualCompletion {
		t.Fatalf("public attempt: %+v %v", res, err)
	}
}

func TestCompleteManualRejections(t *testing.T) {
	e := newLoopbackEnv(t)
	ctx := context.Background()
	fresh := func() string {
		return e.browse(e.startURL(ctx))
	}
	mutate := func(raw string, f func(*url.URL)) string {
		u, _ := url.Parse(raw)
		f(u)
		return u.String()
	}
	cases := map[string]struct {
		serverID int64
		url      func(string) string
	}{
		"not loopback": {e.sv.ID, func(raw string) string {
			return mutate(raw, func(u *url.URL) { u.Scheme, u.Host = "https", "evil.example" })
		}},
		"wrong server": {e.sv.ID + 100, func(raw string) string { return raw }},
		"path mismatch": {e.sv.ID, func(raw string) string {
			return mutate(raw, func(u *url.URL) { u.Path = "/other" })
		}},
		"port mismatch": {e.sv.ID, func(raw string) string {
			return mutate(raw, func(u *url.URL) { u.Host = "127.0.0.1:9" })
		}},
		"fragment": {e.sv.ID, func(raw string) string { return raw + "#x" }},
		"no state": {e.sv.ID, func(raw string) string {
			return mutate(raw, func(u *url.URL) { u.RawQuery = "code=x" })
		}},
	}
	for name, c := range cases {
		raw := fresh()
		err := e.mgr.CompleteManual(ctx, c.serverID, c.url(raw))
		if err == nil {
			t.Errorf("%s: accepted", name)
			continue
		}
		if strings.Contains(err.Error(), "code=") || strings.Contains(err.Error(), "state=") {
			t.Errorf("%s: error echoes the pasted URL: %v", name, err)
		}
	}
	if _, err := e.mgr.Token(ctx, e.sv, false); !errors.Is(err, upstream.ErrNeedsAuth) {
		t.Fatalf("a rejected paste stored credentials: %v", err)
	}

	// Replay: the state is single use.
	raw := fresh()
	if err := e.mgr.CompleteManual(ctx, e.sv.ID, raw); err != nil {
		t.Fatal(err)
	}
	if err := e.mgr.CompleteManual(ctx, e.sv.ID, raw); !errors.Is(err, ErrInvalidState) {
		t.Fatalf("replay: %v", err)
	}
}

func TestCompleteManualChecksIssuerAndProviderError(t *testing.T) {
	e := newLoopbackEnv(t)
	ctx := context.Background()
	raw := e.browse(e.startURL(ctx))
	u, _ := url.Parse(raw)
	q := u.Query()
	q.Set("iss", "https://evil.example")
	u.RawQuery = q.Encode()
	if err := e.mgr.CompleteManual(ctx, e.sv.ID, u.String()); err == nil || !strings.Contains(err.Error(), "issuer") {
		t.Fatalf("wrong issuer: %v", err)
	}
	raw = e.browse(e.startURL(ctx))
	u, _ = url.Parse(raw)
	u.RawQuery = "state=" + u.Query().Get("state") + "&error=access_denied"
	if err := e.mgr.CompleteManual(ctx, e.sv.ID, u.String()); err == nil || !strings.Contains(err.Error(), "access_denied") {
		t.Fatalf("provider error: %v", err)
	}
}

func TestPublicCallbackRejectsLoopbackAttempts(t *testing.T) {
	e := newLoopbackEnv(t)
	ctx := context.Background()
	raw := e.browse(e.startURL(ctx))
	u, _ := url.Parse(raw)
	resp, err := http.Get(e.cb.URL + "/oauth/callback?" + u.RawQuery)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 400 || !strings.Contains(string(b), "invalid or has expired") {
		t.Fatalf("public callback: %d %s", resp.StatusCode, b)
	}
	if _, err := e.mgr.Token(ctx, e.sv, false); !errors.Is(err, upstream.ErrNeedsAuth) {
		t.Fatalf("connected through the public callback: %v", err)
	}
}

func TestClientOrderWithCIMDAndDCRAdvertised(t *testing.T) {
	// Opted in: the document wins over registration.
	e := newEnvWith(t, envConfig{dcr: true, cimd: true, metadataURL: true})
	e.connect()
	if e.as.registrations.Load() != 0 || e.as.cimdFetches.Load() == 0 {
		t.Fatalf("opted in: registrations %d, fetches %d", e.as.registrations.Load(), e.as.cimdFetches.Load())
	}
	// Not opted in: registration, and the document is never fetched.
	e = newEnvWith(t, envConfig{dcr: true, cimd: true})
	e.connect()
	if e.as.registrations.Load() != 1 || e.as.cimdFetches.Load() != 0 {
		t.Fatalf("opted out: registrations %d, fetches %d", e.as.registrations.Load(), e.as.cimdFetches.Load())
	}
	// A configured client beats both.
	e = newEnvWith(t, envConfig{dcr: true, cimd: true, metadataURL: true})
	e.as.preregister("manual-id", "manual-secret", e.cb.URL+"/oauth/callback")
	e.setServer(func(sv *store.Server) { sv.OAuthClientID, sv.OAuthClientSecret = "manual-id", "manual-secret" })
	e.connect()
	if e.as.registrations.Load() != 0 || e.as.cimdFetches.Load() != 0 {
		t.Fatalf("manual client: registrations %d, fetches %d", e.as.registrations.Load(), e.as.cimdFetches.Load())
	}
}

// Credentials stored before the resource indicator existed sent the server
// URL as resource; their refreshes must keep doing so.
func TestLegacyContextKeepsSendingResourceOnRefresh(t *testing.T) {
	e := newEnv(t, true)
	e.connect()
	ctx := context.Background()
	creds, err := e.st.GetOAuthCredentials(ctx, e.sv.ID)
	if err != nil {
		t.Fatal(err)
	}
	var raw map[string]any
	if err := json.Unmarshal([]byte(creds.ClientRegistrationJSON), &raw); err != nil {
		t.Fatal(err)
	}
	if raw["v"] == nil {
		t.Fatal("new contexts carry no version")
	}
	delete(raw, "v")
	delete(raw, "resource_indicator")
	b, _ := json.Marshal(raw)
	creds.ClientRegistrationJSON = string(b)
	if err := e.st.PutOAuthCredentials(ctx, creds); err != nil {
		t.Fatal(err)
	}
	mgr, pool := e.newRuntime()
	defer pool.Close()
	if _, err := mgr.Token(ctx, e.sv, true); err != nil {
		t.Fatalf("refresh of a legacy context: %v", err)
	}
}

func TestInvalidTargetIsTerminal(t *testing.T) {
	if !terminal(&oauth2.RetrieveError{ErrorCode: "invalid_target", Response: &http.Response{StatusCode: 400}}) {
		t.Fatal("invalid_target not terminal")
	}
}

func TestLoopbackRedirectNormalisation(t *testing.T) {
	for _, c := range []struct {
		redirect string
		paste    func(q string) string
	}{
		{"http://127.0.0.1:8765", func(q string) string { return "http://127.0.0.1:8765/?" + q }},
		{"http://localhost:80/cb", func(q string) string { return "http://localhost/cb?" + q }},
		{"http://localhost:8765/cb", func(q string) string { return "http://LOCALHOST:8765/cb?" + q }},
	} {
		e := newEnvWith(t, envConfig{dcr: true, loopbackOnly: true, server: func(sv *store.Server) { sv.OAuthRedirectURI = c.redirect }})
		ctx := context.Background()
		loc, err := url.Parse(e.browse(e.startURL(ctx)))
		if err != nil {
			t.Fatal(err)
		}
		if err := e.mgr.CompleteManual(ctx, e.sv.ID, c.paste(loc.RawQuery)); err != nil {
			t.Errorf("redirect %q: %v", c.redirect, err)
			continue
		}
		if _, err := e.pool.Tools(ctx, e.sv.ID); err != nil {
			t.Errorf("redirect %q: %v", c.redirect, err)
		}
	}
}

// A paste for the wrong server or address must not use up the attempt.
func TestWrongPasteDoesNotBurnTheAttempt(t *testing.T) {
	e := newLoopbackEnv(t)
	ctx := context.Background()
	pasted := e.browse(e.startURL(ctx))
	if err := e.mgr.CompleteManual(ctx, e.sv.ID+1, pasted); !errors.Is(err, ErrInvalidState) {
		t.Fatalf("wrong server: %v", err)
	}
	u, _ := url.Parse(pasted)
	u.Path = "/other"
	if err := e.mgr.CompleteManual(ctx, e.sv.ID, u.String()); err == nil {
		t.Fatal("path mismatch accepted")
	}
	if err := e.mgr.CompleteManual(ctx, e.sv.ID, pasted); err != nil {
		t.Fatalf("the attempt was used up by wrong pastes: %v", err)
	}
}
