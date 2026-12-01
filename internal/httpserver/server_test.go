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
