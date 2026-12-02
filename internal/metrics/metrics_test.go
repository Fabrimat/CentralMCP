package metrics

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Fabrimat/CentralMCP/internal/oauth"
	"github.com/Fabrimat/CentralMCP/internal/store"
	"github.com/Fabrimat/CentralMCP/internal/upstream"
)

type fakeSources struct {
	mu      sync.Mutex
	servers []*store.Server
	err     error
}

func (f *fakeSources) list(context.Context) ([]*store.Server, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.servers, f.err
}

func newTest(f *fakeSources, token string) *Metrics {
	return New(Sources{
		Servers: f.list,
		Health: func() map[int64]upstream.Health {
			return map[int64]upstream.Health{1: {ServerID: 1, Name: "alpha", State: upstream.StateOK, Tools: 3, LastSuccess: time.Unix(1700000000, 0)}}
		},
		OAuth: func(_ context.Context, sv *store.Server) oauth.Status {
			return oauth.Status{Connected: true, ExpiresAt: time.Unix(1800000000, 0), ConsecutiveFailures: 2}
		},
		Version: "v1.2.3", Started: time.Unix(1600000000, 0),
	}, token, slog.New(slog.NewTextHandler(io.Discard, nil)))
}

func scrape(t *testing.T, m *Metrics, auth string) (int, string) {
	t.Helper()
	r := httptest.NewRequest("GET", "/metrics", nil)
	if auth != "" {
		r.Header.Set("Authorization", auth)
	}
	w := httptest.NewRecorder()
	m.ServeHTTP(w, r)
	return w.Code, w.Body.String()
}

func TestScrape(t *testing.T) {
	f := &fakeSources{servers: []*store.Server{
		{ID: 1, Name: "alpha", Enabled: true, AuthMode: store.AuthNone},
		{ID: 2, Name: "beta", Enabled: true, AuthMode: store.AuthOAuth},
		{ID: 3, Name: "gamma", Enabled: false},
	}}
	m := newTest(f, "")
	m.ObserveCall("alpha", "ok", 30*time.Millisecond)
	m.ObserveCall("alpha", "ok", 2*time.Second)
	m.ObserveCall("alpha", "timeout", 200*time.Second)
	code, body := scrape(t, m, "")
	if code != http.StatusOK {
		t.Fatalf("status %d", code)
	}
	for _, want := range []string{
		`centralmcp_build_info{version="v1.2.3"} 1`,
		`centralmcp_database_up 1`,
		`centralmcp_upstream_state{server="alpha",state="ok"} 1`,
		`centralmcp_upstream_state{server="alpha",state="down"} 0`,
		`centralmcp_upstream_state{server="beta",state="idle"} 1`,
		`centralmcp_upstream_state{server="gamma",state="disabled"} 1`,
		`centralmcp_upstream_tools{server="alpha"} 3`,
		`centralmcp_upstream_last_success_seconds{server="alpha"} 1.7e+09`,
		`centralmcp_oauth_connected{server="beta"} 1`,
		`centralmcp_oauth_token_expiry_seconds{server="beta"} 1.8e+09`,
		`centralmcp_oauth_refresh_failures{server="beta"} 2`,
		`centralmcp_tool_calls_total{server="alpha",outcome="ok"} 2`,
		`centralmcp_tool_calls_total{server="alpha",outcome="timeout"} 1`,
		`centralmcp_tool_call_duration_seconds_bucket{server="alpha",le="0.05"} 1`,
		`centralmcp_tool_call_duration_seconds_bucket{server="alpha",le="2.5"} 2`,
		`centralmcp_tool_call_duration_seconds_bucket{server="alpha",le="+Inf"} 3`,
		`centralmcp_tool_call_duration_seconds_count{server="alpha"} 3`,
		"# TYPE centralmcp_tool_call_duration_seconds histogram",
	} {
		if !strings.Contains(body, want+"\n") {
			t.Errorf("missing %q", want)
		}
	}
	if strings.Contains(body, `oauth_connected{server="alpha"}`) {
		t.Error("oauth series for a static server")
	}
	if t.Failed() {
		t.Log(body)
	}
}

// Series of a server that no longer exists are dropped.
func TestRemovedServerSeriesAreDropped(t *testing.T) {
	f := &fakeSources{servers: []*store.Server{{ID: 1, Name: "alpha", Enabled: true}}}
	m := newTest(f, "")
	m.ObserveCall("old-name", "ok", time.Millisecond)
	_, body := scrape(t, m, "")
	if strings.Contains(body, "old-name") {
		t.Fatal("series of an unknown server")
	}
	m.mu.Lock()
	n := len(m.calls)
	m.mu.Unlock()
	if n != 0 {
		t.Fatalf("%d call series kept", n)
	}
}

func TestToken(t *testing.T) {
	m := newTest(&fakeSources{}, "s3cret-token")
	for auth, want := range map[string]int{
		"":                    http.StatusUnauthorized,
		"Bearer wrong":        http.StatusUnauthorized,
		"Basic s3cret-token":  http.StatusUnauthorized,
		"Bearer s3cret-token": http.StatusOK,
	} {
		code, body := scrape(t, m, auth)
		if code != want {
			t.Errorf("%q: %d, want %d", auth, code, want)
		}
		if code != http.StatusOK && strings.Contains(body, "centralmcp_") {
			t.Errorf("%q: metrics served without the token", auth)
		}
	}
}

func TestDatabaseDown(t *testing.T) {
	m := newTest(&fakeSources{err: errors.New("locked")}, "")
	code, body := scrape(t, m, "")
	if code != http.StatusOK || !strings.Contains(body, "centralmcp_database_up 0\n") || !strings.Contains(body, "centralmcp_goroutines") {
		t.Fatalf("%d\n%s", code, body)
	}
}

func TestLabelEscaping(t *testing.T) {
	if got := labels("a", "x\"y\\z\nw"); got != `{a="x\"y\\z\nw"}` {
		t.Fatalf("labels = %s", got)
	}
}
