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
