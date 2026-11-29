// Package httpserver wires the HTTP routes of CentralMCP.
package httpserver

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"runtime"
	"time"

	"github.com/Fabrimat/CentralMCP/internal/upstream"
)

// Pinger reports whether the database answers. *store.Store implements it.
type Pinger interface {
	Ping(ctx context.Context) error
}

// UpstreamSummary counts upstream servers per health state.
// *upstream.Pool implements it.
type UpstreamSummary interface {
	Summary() map[upstream.State]int
}

// Deps are the services the routes use.
type Deps struct {
	DB Pinger
	// Upstreams is optional.
	Upstreams UpstreamSummary
	// Gateway serves /mcp and /n/{slug}/mcp. Optional; on the alias it reads the {slug} path
	// value.
	Gateway http.Handler
	// Admin serves /admin/. Optional.
	Admin http.Handler
	// AdminMCP serves /admin/mcp. Optional: when it is nil the path answers
	// 404 (it would otherwise fall to the admin UI, which sends a redirect
	// to the login page). It authenticates with an admin API key and must
	// not sit behind the admin session wrapper.
	AdminMCP http.Handler
	// OAuthCallback serves /oauth/callback. Optional.
	OAuthCallback http.Handler
	// OAuthClientMetadata serves /oauth/client-metadata.json. Optional.
	OAuthClientMetadata http.Handler
}

// PublicDeps are the handlers of the public listener.
type PublicDeps struct {
	OAuthCallback  http.Handler
	ClientMetadata http.Handler
}

// NewPublic returns the handler for the listener reachable from the
// internet: the OAuth callback and the client metadata document, nothing
// else. Any other path is a 404. On those two paths the mux answers 405 to
// methods other than GET and HEAD (a GET pattern also matches HEAD, which the
// handlers then refuse with 405 themselves).
func NewPublic(d PublicDeps) http.Handler {
	mux := http.NewServeMux()
	if d.OAuthCallback != nil {
		mux.Handle("GET /oauth/callback", d.OAuthCallback)
	}
	if d.ClientMetadata != nil {
		mux.Handle("GET /oauth/client-metadata.json", d.ClientMetadata)
	}
	return mux
}

// New returns the root handler. Later milestones mount the MCP namespace
// endpoints, the OAuth callback and the admin UI here.
func New(d Deps) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", healthz(d))
	if d.Gateway != nil {
		mux.Handle("/mcp", d.Gateway)
		mux.Handle("/n/{slug}/mcp", d.Gateway)
	}
	if d.OAuthCallback != nil {
		mux.Handle("/oauth/callback", d.OAuthCallback)
	}
	if d.OAuthClientMetadata != nil {
		mux.Handle("/oauth/client-metadata.json", d.OAuthClientMetadata)
	}
	if d.AdminMCP != nil {
		// More specific than "/admin/", so the session wrapper never sees it.
		mux.Handle("/admin/mcp", d.AdminMCP)
	}
	if d.Admin != nil {
		mux.Handle("/admin/", d.Admin)
		if d.AdminMCP == nil {
			mux.Handle("/admin/mcp", http.NotFoundHandler())
		}
		mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "/admin/", http.StatusSeeOther)
		})
	}
	return mux
}

// healthz reports the process and the database. Upstream states are
// informational: an unreachable upstream must not fail the container health
// check and get the gateway restarted.
func healthz(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
		defer cancel()

		status, dbStatus, code := "ok", "ok", http.StatusOK
		if err := d.DB.Ping(ctx); err != nil {
			slog.Warn("healthz: database ping failed", "err", err)
			status, dbStatus, code = "error", "error", http.StatusServiceUnavailable
		}

		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		body := map[string]any{
			"status":         status,
			"db":             dbStatus,
			"heap_alloc_mib": m.HeapAlloc >> 20,
			"sys_mib":        m.Sys >> 20,
			"goroutines":     runtime.NumGoroutine(),
		}
		if d.Upstreams != nil {
			counts := map[string]int{}
			for _, s := range upstream.AllStates {
				counts[string(s)] = 0
			}
			for s, n := range d.Upstreams.Summary() {
				counts[string(s)] = n
			}
			body["upstreams"] = counts
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(body)
	}
}
