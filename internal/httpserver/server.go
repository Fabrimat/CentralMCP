// Package httpserver wires the HTTP routes of CentralMCP.
package httpserver

import (
	"encoding/json"
	"net/http"
	"runtime"
)

// New returns the root handler. Later milestones mount the MCP namespace
// endpoints, the OAuth callback and the admin UI here.
func New() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", healthz)
	return mux
}

func healthz(w http.ResponseWriter, _ *http.Request) {
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"status":         "ok",
		"heap_alloc_mib": m.HeapAlloc >> 20,
		"sys_mib":        m.Sys >> 20,
		"goroutines":     runtime.NumGoroutine(),
	})
}
