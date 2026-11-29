package httpserver

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type pingerFunc func(context.Context) error

func (f pingerFunc) Ping(ctx context.Context) error { return f(ctx) }

func TestHealthz(t *testing.T) {
	tests := []struct {
		name     string
		ping     error
		wantCode int
		wantDB   string
	}{
		{"db ok", nil, http.StatusOK, "ok"},
		{"db down", errors.New("database is locked"), http.StatusServiceUnavailable, "error"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			db := pingerFunc(func(context.Context) error { return tt.ping })
			rec := httptest.NewRecorder()
			New(db).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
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
		})
	}
}
