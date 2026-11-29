// Package httpserver wires the HTTP routes of CentralMCP.
package httpserver

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"runtime"
	"time"
)

// Pinger reports whether the database answers. *store.Store implements it.
type Pinger interface {
	Ping(ctx context.Context) error
}

// New returns the root handler. Later milestones mount the MCP namespace
// endpoints, the OAuth callback and the admin UI here.
func New(db Pinger) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", healthz(db))
	return mux
}

func healthz(db Pinger) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
		defer cancel()

		status, dbStatus, code := "ok", "ok", http.StatusOK
		if err := db.Ping(ctx); err != nil {
			slog.Warn("healthz: database ping failed", "err", err)
			status, dbStatus, code = "error", "error", http.StatusServiceUnavailable
		}

		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status":         status,
			"db":             dbStatus,
			"heap_alloc_mib": m.HeapAlloc >> 20,
			"sys_mib":        m.Sys >> 20,
			"goroutines":     runtime.NumGoroutine(),
		})
	}
}
