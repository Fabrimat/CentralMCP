package upstream

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/Fabrimat/CentralMCP/internal/store"
)

// forceCountingTokens is a TokenProvider with a fixed valid token that
// counts forced refreshes.
type forceCountingTokens struct{ forced atomic.Int32 }

func (c *forceCountingTokens) HasCredentials(int64, string) bool { return true }
func (c *forceCountingTokens) Token(_ context.Context, _ *store.Server, force bool) (string, error) {
	if force {
		c.forced.Add(1)
	}
	return "good", nil
}

// apiGatewayFake is an MCP server behind something like AWS API Gateway, as
// Reclaim is: POST works with the right bearer token; the standalone GET
// stream is not served the way the transport expects (it hangs, or answers
// 403 without a challenge); DELETE and other methods get 403 "Missing
// Authentication Token"; no request with a bad token gets past a 401.
func apiGatewayFake(t *testing.T, get string) *httptest.Server {
	t.Helper()
	s := mcp.NewServer(&mcp.Implementation{Name: "gw", Version: "1"}, nil)
	mcp.AddTool(s, &mcp.Tool{Name: "echo", Description: "echo text"},
		func(_ context.Context, _ *mcp.CallToolRequest, in echoIn) (*mcp.CallToolResult, any, error) {
			return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: in.Text}}}, nil, nil
		})
	h := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return s }, nil)
	release := make(chan struct{})
	missingToken := func(w http.ResponseWriter) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Amzn-Errortype", "MissingAuthenticationTokenException")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"message":"Missing Authentication Token"}`))
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost && r.Method != http.MethodGet {
			missingToken(w)
			return
		}
		if r.Header.Get("Authorization") != "Bearer good" {
			w.Header().Set("X-Amzn-Remapped-Www-Authenticate", `Bearer resource_metadata="http://`+r.Host+`/.well-known/oauth-protected-resource"`)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"message":"Unauthorized"}`))
			return
		}
		if r.Method == http.MethodGet {
			switch get {
			case "hang":
				// A proxy that buffers the whole response: no headers
				// until the stream ends, which it never does.
				select {
				case <-r.Context().Done():
				case <-release:
				}
				return
			case "403":
				missingToken(w)
				return
			case "slow 403":
				// A proxy that gives up on the buffered stream after its
				// own timeout, later than the gateway's connect timeout.
				select {
				case <-time.After(1500 * time.Millisecond):
					missingToken(w)
				case <-r.Context().Done():
				case <-release:
				}
				return
			}
		}
		h.ServeHTTP(w, r)
	}))
	t.Cleanup(func() {
		close(release)
		srv.CloseClientConnections()
		srv.Close()
	})
	return srv
}

// The standalone GET stream and DELETE are optional for an MCP server: a
// server whose gateway hangs or refuses them must still connect, and never
// be taken for one that rejects the credentials (which would force a token
// refresh and then ask for a new authorization). "slow 403" is what Reclaim
// did in production: the GET was refused after the connect timeout, so the
// connect timed out and the 403 made it look like rejected credentials.
func TestGatewayQuirksDoNotLookLikeRejectedCredentials(t *testing.T) {
	for _, get := range []string{"hang", "403", "slow 403"} {
		t.Run("get "+get, func(t *testing.T) {
			srv := apiGatewayFake(t, get)
			tokens := &forceCountingTokens{}
			p := newTestPool(t, Options{Tokens: tokens, ConnectTimeout: time.Second})
			sv := &store.Server{ID: 1, Name: "gw", URL: srv.URL, Transport: store.TransportStreamableHTTP,
				AuthMode: store.AuthOAuth, Enabled: true}
			p.Sync([]*store.Server{sv})

			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			tools, err := p.Tools(ctx, 1)
			if err != nil {
				h, _ := p.Health(1)
				t.Fatalf("tools: %v (health %+v)", err, h)
			}
			if got := toolNames(tools); len(got) != 1 || got[0] != "echo" {
				t.Fatalf("tools = %v", got)
			}
			res, err := p.CallTool(ctx, 1, &mcp.CallToolParams{Name: "echo", Arguments: map[string]any{"text": "hi"}})
			if err != nil || textOf(t, res) != "hi" {
				t.Fatalf("call: %v", err)
			}
			if n := tokens.forced.Load(); n != 0 {
				t.Fatalf("%d forced token refreshes", n)
			}
			if h, _ := p.Health(1); h.State != StateOK {
				t.Fatalf("health = %+v", h)
			}
		})
	}
}

// A connect that times out is not a credentials problem, even when an
// optional request (DELETE) was refused with 403 on the way.
func TestConnectTimeoutIsNotRejectedCredentials(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			http.Error(w, `{"message":"Missing Authentication Token"}`, http.StatusForbidden)
			return
		}
		select { // never answers
		case <-r.Context().Done():
		case <-release:
		}
	}))
	t.Cleanup(func() {
		close(release)
		srv.CloseClientConnections()
		srv.Close()
	})
	tokens := &forceCountingTokens{}
	p := newTestPool(t, Options{Tokens: tokens, ConnectTimeout: 300 * time.Millisecond})
	sv := &store.Server{ID: 1, Name: "slow", URL: srv.URL, Transport: store.TransportStreamableHTTP,
		AuthMode: store.AuthOAuth, Enabled: true}
	p.Sync([]*store.Server{sv})

	if _, err := p.Tools(context.Background(), 1); err == nil {
		t.Fatal("expected an error")
	}
	waitFor(t, "a failed attempt", func() bool {
		h, _ := p.Health(1)
		return h.LastError != ""
	})
	h, _ := p.Health(1)
	if h.State == StateNeedsAuth || strings.Contains(h.LastError, "rejected the credentials") {
		t.Fatalf("health = %+v", h)
	}
	if n := tokens.forced.Load(); n != 0 {
		t.Fatalf("%d forced token refreshes", n)
	}
}

// staleTokens hands out a stale token until a forced refresh, then a good one.
type staleTokens struct{ forced atomic.Int32 }

func (c *staleTokens) HasCredentials(int64, string) bool { return true }
func (c *staleTokens) Token(_ context.Context, _ *store.Server, force bool) (string, error) {
	if force {
		c.forced.Add(1)
	}
	if c.forced.Load() > 0 {
		return "good", nil
	}
	return "stale", nil
}

// The other way round: a token the server refuses on POST is still a
// credentials problem, refreshed once and then used.
func TestRejectedTokenOnPostStillRefreshes(t *testing.T) {
	srv := apiGatewayFake(t, "403")
	tokens := &staleTokens{}
	p := newTestPool(t, Options{Tokens: tokens, ConnectTimeout: time.Second})
	p.Sync([]*store.Server{{ID: 1, Name: "gw", URL: srv.URL, Transport: store.TransportStreamableHTTP,
		AuthMode: store.AuthOAuth, Enabled: true}})

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := p.Tools(ctx, 1); err != nil {
		h, _ := p.Health(1)
		t.Fatalf("tools: %v (health %+v)", err, h)
	}
	if n := tokens.forced.Load(); n != 1 {
		t.Fatalf("%d forced token refreshes, want 1", n)
	}
}

// With the legacy SSE transport the GET is the session's event stream, so a
// 401 on it still means rejected credentials.
func TestSSEStreamUnauthorizedIsRejectedCredentials(t *testing.T) {
	f := newFake(t, fakeOptions{sse: true, wantAuth: "Bearer right"})
	p := newTestPool(t, Options{})
	sv := server(1, f)
	sv.Transport = store.TransportSSE
	sv.AuthMode = store.AuthStatic
	sv.StaticBearer = "wrong"
	p.Sync([]*store.Server{sv})

	if _, err := p.Tools(context.Background(), 1); err == nil {
		t.Fatal("expected an error")
	}
	h, _ := p.Health(1)
	if h.State != StateDown || !strings.Contains(h.LastError, "rejected the credentials (HTTP 401)") {
		t.Fatalf("health = %+v", h)
	}
}

func TestStandaloneStreamWait(t *testing.T) {
	for connect, want := range map[time.Duration]time.Duration{
		15 * time.Second:       5 * time.Second,
		3 * time.Second:        time.Second,
		300 * time.Millisecond: 100 * time.Millisecond,
	} {
		if got := standaloneStreamWait(connect); got != want {
			t.Errorf("standaloneStreamWait(%s) = %s, want %s", connect, got, want)
		}
	}
}
