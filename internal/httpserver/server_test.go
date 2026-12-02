package httpserver

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Fabrimat/CentralMCP/internal/upstream"
)

type pingerFunc func(context.Context) error

func (f pingerFunc) Ping(ctx context.Context) error { return f(ctx) }

type summaryFunc func() map[upstream.State]int

func (f summaryFunc) Summary() map[upstream.State]int { return f() }

func TestHealthz(t *testing.T) {
	allDown := summaryFunc(func() map[upstream.State]int {
		return map[upstream.State]int{upstream.StateDown: 3, upstream.StateOK: 1}
	})
	tests := []struct {
		name      string
		ping      error
		upstreams UpstreamSummary
		wantCode  int
		wantDB    string
	}{
		{"db ok", nil, nil, http.StatusOK, "ok"},
		{"db down", errors.New("database is locked"), nil, http.StatusServiceUnavailable, "error"},
		// Upstream failures are reported but never fail the health check.
		{"upstreams down", nil, allDown, http.StatusOK, "ok"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			db := pingerFunc(func(context.Context) error { return tt.ping })
			rec := httptest.NewRecorder()
			New(Deps{DB: db, Upstreams: tt.upstreams}).
				ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
			if rec.Code != tt.wantCode {
				t.Fatalf("status = %d, want %d", rec.Code, tt.wantCode)
			}
			var body map[string]any
			if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
				t.Fatal(err)
			}
			if body["db"] != tt.wantDB {
				t.Fatalf("body = %v", body)
			}
			if tt.ping != nil && strings.Contains(rec.Body.String(), tt.ping.Error()) {
				t.Fatal("error detail leaked in the response")
			}
			if tt.upstreams != nil {
				ups, ok := body["upstreams"].(map[string]any)
				if !ok || ups["down"] != float64(3) || ups["ok"] != float64(1) || ups["idle"] != float64(0) {
					t.Fatalf("upstreams = %v", body["upstreams"])
				}
			}
		})
	}
}

func TestPublicRouteTable(t *testing.T) {
	ok := func(body string) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(body)) })
	}
	h := NewPublic(PublicDeps{OAuthCallback: ok("callback"), ClientMetadata: ok("metadata")})
	tests := []struct {
		method, path string
		code         int
		body         string
	}{
		{"GET", "/oauth/callback", 200, "callback"},
		{"GET", "/oauth/client-metadata.json", 200, "metadata"},
		{"GET", "/admin/", 404, ""},
		{"GET", "/admin/login", 404, ""},
		{"GET", "/admin/mcp", 404, ""},
		{"GET", "/n/x/mcp", 404, ""},
		{"POST", "/n/x/mcp", 404, ""},
		{"GET", "/mcp", 404, ""},
		{"GET", "/healthz", 404, ""},
		{"GET", "/", 404, ""},
		{"GET", "/oauth/", 404, ""},
		{"GET", "/oauth/callback/x", 404, ""},
	}
	for _, tt := range tests {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(tt.method, tt.path, nil))
		if rec.Code != tt.code || (tt.body != "" && rec.Body.String() != tt.body) {
			t.Errorf("%s %s: %d %q, want %d", tt.method, tt.path, rec.Code, rec.Body.String(), tt.code)
		}
	}
	// Other methods on the public paths are refused: 405 from the mux for
	// POST and the like; HEAD matches the GET pattern and reaches the
	// handler, which answers 405 itself.
	real := NewPublic(PublicDeps{
		OAuthCallback: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet {
				http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			}
		}),
		ClientMetadata: ok("metadata"),
	})
	for method, want := range map[string]int{"POST": 405, "PUT": 405, "DELETE": 405, "HEAD": 405} {
		rec := httptest.NewRecorder()
		real.ServeHTTP(rec, httptest.NewRequest(method, "/oauth/callback", nil))
		if rec.Code != want {
			t.Errorf("%s /oauth/callback: %d, want %d", method, rec.Code, want)
		}
	}
}

func TestPrivateHandlerMountsPublicRoutes(t *testing.T) {
	ok := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) })
	h := New(Deps{DB: pingerFunc(func(context.Context) error { return nil }), OAuthCallback: ok, OAuthClientMetadata: ok})
	for _, p := range []string{"/oauth/callback", "/oauth/client-metadata.json"} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest("GET", p, nil))
		if rec.Code != 204 {
			t.Errorf("%s: %d", p, rec.Code)
		}
	}
}

func TestAdminMCPMounting(t *testing.T) {
	db := pingerFunc(func(context.Context) error { return nil })
	say := func(body string) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(body)) })
	}
	serve := func(h http.Handler, method, path string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(method, path, nil))
		return rec
	}

	// Off: 404, not the admin UI's redirect to the login page.
	off := New(Deps{DB: db, Admin: say("admin")})
	if rec := serve(off, "POST", "/admin/mcp"); rec.Code != http.StatusNotFound {
		t.Fatalf("disabled: %d", rec.Code)
	}
	if rec := serve(off, "GET", "/admin/other"); rec.Body.String() != "admin" {
		t.Fatalf("admin UI not mounted: %q", rec.Body.String())
	}

	// On: the endpoint, not the admin UI, answers /admin/mcp.
	on := New(Deps{DB: db, Admin: say("admin"), AdminMCP: say("mcp")})
	for _, m := range []string{"GET", "POST", "DELETE"} {
		if rec := serve(on, m, "/admin/mcp"); rec.Body.String() != "mcp" {
			t.Fatalf("%s /admin/mcp: %q", m, rec.Body.String())
		}
	}
	if rec := serve(on, "GET", "/admin/servers"); rec.Body.String() != "admin" {
		t.Fatalf("admin UI shadowed: %q", rec.Body.String())
	}
}

func TestPrivateHandlerMountsTheGatewayOnBothPaths(t *testing.T) {
	ok := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) })
	h := New(Deps{DB: pingerFunc(func(context.Context) error { return nil }), Gateway: ok})
	for _, p := range []string{"/mcp", "/n/x/mcp"} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest("POST", p, nil))
		if rec.Code != 204 {
			t.Errorf("%s: %d", p, rec.Code)
		}
	}
}

func marked(name string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(name)) })
}

func setDeps() Deps {
	return Deps{
		DB:                  pingerFunc(func(context.Context) error { return nil }),
		Gateway:             marked("gateway"),
		Admin:               marked("admin"),
		AdminMCP:            marked("adminmcp"),
		OAuthCallback:       marked("callback"),
		OAuthClientMetadata: marked("cimd"),
	}
}

func get(h http.Handler, method, path string) (int, string) {
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(method, path, nil))
	return rec.Code, strings.TrimSpace(rec.Body.String())
}

func TestSetWithTailscaleOffIsUnchanged(t *testing.T) {
	set := NewSet(setDeps(), Tailscale{})
	if set.Tailnet != nil || set.Funnel != nil {
		t.Fatal("extra listeners without Tailscale")
	}
	for path, want := range map[string]string{"/admin/mcp": "adminmcp", "/mcp": "gateway", "/oauth/callback": "callback"} {
		if code, body := get(set.Plain, "GET", path); code != 200 || body != want {
			t.Errorf("plain %s: %d %q, want %q", path, code, body, want)
		}
	}
}

func TestSetWithTailscaleOn(t *testing.T) {
	set := NewSet(setDeps(), Tailscale{Enabled: true, Funnel: true, Hosts: func() []string { return nil }})

	// The admin MCP is tailnet-only: the plain listener answers 404.
	if code, _ := get(set.Plain, "POST", "/admin/mcp"); code != http.StatusNotFound {
		t.Errorf("plain /admin/mcp: %d, want 404", code)
	}
	if code, body := get(set.Tailnet, "POST", "/admin/mcp"); code != 200 || body != "adminmcp" {
		t.Errorf("tailnet /admin/mcp: %d %q", code, body)
	}
	// The rest of the plain listener is unchanged.
	for path, want := range map[string]string{"/mcp": "gateway", "/admin/": "admin"} {
		if code, body := get(set.Plain, "GET", path); code != 200 || body != want {
			t.Errorf("plain %s: %d %q", path, code, body)
		}
		if code, body := get(set.Tailnet, "GET", path); code != 200 || body != want {
			t.Errorf("tailnet %s: %d %q", path, code, body)
		}
	}

	// Funnel: the two public routes only.
	for path, want := range map[string]string{"/oauth/callback": "callback", "/oauth/client-metadata.json": "cimd"} {
		if code, body := get(set.Funnel, "GET", path); code != 200 || body != want {
			t.Errorf("funnel %s: %d %q", path, code, body)
		}
	}
	for _, path := range []string{"/mcp", "/n/a/mcp", "/admin/", "/admin/mcp", "/healthz", "/"} {
		for _, method := range []string{"GET", "POST", "HEAD"} {
			if code, _ := get(set.Funnel, method, path); code != http.StatusNotFound {
				t.Errorf("funnel %s %s: %d, want 404", method, path, code)
			}
		}
	}
	// The public routes take GET only: POST is refused. HEAD matches the GET
	// pattern and reaches the public handler itself (which refuses it, see the
	// oauth tests), never another one.
	for _, path := range []string{"/oauth/callback", "/oauth/client-metadata.json"} {
		if code, _ := get(set.Funnel, "POST", path); code != http.StatusMethodNotAllowed {
			t.Errorf("funnel POST %s: %d, want 405", path, code)
		}
		if _, body := get(set.Funnel, "HEAD", path); body != "" && body != "callback" && body != "cimd" {
			t.Errorf("funnel HEAD %s reached %q", path, body)
		}
	}
}

func TestSetWithoutFunnel(t *testing.T) {
	set := NewSet(setDeps(), Tailscale{Enabled: true})
	if set.Funnel != nil || set.Tailnet == nil {
		t.Fatalf("set = %+v", set)
	}
}

// The control socket has its own handler: no route of any listener serves
// the status endpoint or anything like it.
func TestNoControlPathOnAnyHandler(t *testing.T) {
	ok := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})
	db := pingerFunc(func(context.Context) error { return nil })
	d := Deps{DB: db, Gateway: ok, Admin: ok, AdminMCP: ok, OAuthCallback: ok, OAuthClientMetadata: ok}
	set := NewSet(d, Tailscale{Enabled: true, Funnel: true})
	handlers := map[string]http.Handler{
		"plain": NewSet(Deps{DB: db}, Tailscale{}).Plain, "plain with ts": set.Plain,
		"private": New(Deps{DB: db}), "public": NewPublic(PublicDeps{OAuthCallback: ok, ClientMetadata: ok}), "funnel": set.Funnel,
	}
	for name, h := range handlers {
		for _, p := range []string{"/status", "/control", "/control/status", "/control.sock", "/status/"} {
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, p, nil))
			if rec.Code != http.StatusNotFound {
				t.Errorf("%s GET %s: %d, want 404", name, p, rec.Code)
			}
		}
	}
}

// /metrics is served on the private listeners only when metrics are on, and
// never on the public (Funnel) handler.
func TestMetricsMounting(t *testing.T) {
	mark := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("metrics")) })
	off := NewSet(setDeps(), Tailscale{Enabled: true, Funnel: true, Hosts: func() []string { return nil }})
	for name, h := range map[string]http.Handler{"plain": off.Plain, "tailnet": off.Tailnet, "funnel": off.Funnel} {
		if code, _ := get(h, "GET", "/metrics"); code != http.StatusNotFound {
			t.Errorf("metrics off, %s: %d, want 404", name, code)
		}
	}
	d := setDeps()
	d.Metrics = mark
	on := NewSet(d, Tailscale{Enabled: true, Funnel: true, Hosts: func() []string { return nil }})
	for name, h := range map[string]http.Handler{"plain": on.Plain, "tailnet": on.Tailnet} {
		if code, body := get(h, "GET", "/metrics"); code != 200 || body != "metrics" {
			t.Errorf("metrics on, %s: %d %q", name, code, body)
		}
	}
	if code, _ := get(on.Funnel, "GET", "/metrics"); code != http.StatusNotFound {
		t.Errorf("metrics on, funnel: %d, want 404", code)
	}
}
