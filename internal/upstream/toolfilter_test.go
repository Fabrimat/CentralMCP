package upstream

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/Fabrimat/CentralMCP/internal/store"
)

// fakeMe is a get_me-like payload with invented values only.
const fakeMe = `{"id": 7, "name": "Test User", "token": "tok-fake-1", "account_token": "acct-fake-2",
 "account_owner": {"token": "owner-fake-3"}, "icalendar_feed": "https://cal.example.test/feed/fake-4",
 "apps": [{"integrations": [{"access_token": "ya29.fake-5", "refresh_token": "1//fake-6", "email": "a@example.test"}]}]}`

// addMe gives a fake upstream a get_me tool and returns its call counter.
func addMe(f *fake) *atomic.Int32 {
	var calls atomic.Int32
	mcp.AddTool(f.server, &mcp.Tool{Name: "get_me", Description: "the user"},
		func(context.Context, *mcp.CallToolRequest, struct{}) (*mcp.CallToolResult, any, error) {
			calls.Add(1)
			return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: fakeMe}}}, nil, nil
		})
	return &calls
}

// A filter change reaches the pool at once, without replacing the session,
// and a hidden tool is never forwarded.
func TestPoolRefusesFilteredTools(t *testing.T) {
	f := newFake(t, fakeOptions{})
	calls := addMe(f)
	p := newTestPool(t, Options{})
	sv := server(1, f)
	sv.RedactResults = true
	p.Sync([]*store.Server{sv})
	ctx := context.Background()

	if _, err := p.CallTool(ctx, 1, &mcp.CallToolParams{Name: "get_me"}); err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 1 {
		t.Fatalf("calls = %d", calls.Load())
	}
	before, _ := p.Health(1)

	changed := *sv
	changed.ToolsDeny = []string{"get_*"}
	events := len(p.Events(1000))
	p.Sync([]*store.Server{&changed})
	after, _ := p.Health(1)
	if !after.Since.Equal(before.Since) || len(p.Events(1000)) != events {
		t.Fatalf("the filter change restarted the session: %+v -> %+v", before, after)
	}
	_, err := p.CallTool(ctx, 1, &mcp.CallToolParams{Name: "get_me"})
	if !errors.Is(err, ErrToolDisabled) {
		t.Fatalf("err = %v, want ErrToolDisabled", err)
	}
	if calls.Load() != 1 {
		t.Fatalf("the filtered call reached the upstream: %d", calls.Load())
	}
	if _, err := p.CallTool(ctx, 1, &mcp.CallToolParams{Name: "echo", Arguments: map[string]any{"text": "x"}}); err != nil {
		t.Fatalf("echo: %v", err)
	}

	// Restart keeps the current policy, not the one the upstream was built with.
	p.Restart(1)
	if _, err := p.CallTool(ctx, 1, &mcp.CallToolParams{Name: "get_me"}); !errors.Is(err, ErrToolDisabled) {
		t.Fatalf("after restart: err = %v", err)
	}
	// Allow-list semantics: not listed means not callable.
	changed.ToolsDeny, changed.ToolsAllow = nil, []string{"echo"}
	p.Sync([]*store.Server{&changed})
	if _, err := p.CallTool(ctx, 1, &mcp.CallToolParams{Name: "get_me"}); !errors.Is(err, ErrToolDisabled) {
		t.Fatalf("allow list: err = %v", err)
	}
	if calls.Load() != 1 {
		t.Fatalf("calls = %d", calls.Load())
	}
}

func TestPoolRedactsResults(t *testing.T) {
	f := newFake(t, fakeOptions{})
	addMe(f)
	p := newTestPool(t, Options{})
	sv := server(1, f)
	sv.RedactResults = true
	p.Sync([]*store.Server{sv})
	ctx := context.Background()

	res, err := p.CallTool(ctx, 1, &mcp.CallToolParams{Name: "get_me"})
	if err != nil {
		t.Fatal(err)
	}
	got := textOf(t, res)
	for _, leak := range []string{"tok-fake-1", "acct-fake-2", "owner-fake-3", "fake-4", "ya29.fake-5", "1//fake-6"} {
		if strings.Contains(got, leak) {
			t.Fatalf("%q leaked: %s", leak, got)
		}
	}
	if !strings.Contains(got, "a@example.test") || !strings.Contains(got, `"id":7`) {
		t.Fatalf("non-sensitive data lost: %s", got)
	}

	// Switching redaction off applies without a restart.
	off := *sv
	off.RedactResults = false
	p.Sync([]*store.Server{&off})
	res, err = p.CallTool(ctx, 1, &mcp.CallToolParams{Name: "get_me"})
	if err != nil {
		t.Fatal(err)
	}
	if got := textOf(t, res); got != fakeMe {
		t.Fatalf("redaction off changed the result: %s", got)
	}
}

func TestSameConfigIgnoresTheToolFilter(t *testing.T) {
	a := &store.Server{ID: 1, Name: "a", URL: "https://a.test/mcp", Transport: store.TransportStreamableHTTP, AuthMode: store.AuthNone, Enabled: true}
	b := *a
	b.ToolsAllow, b.ToolsDeny = []string{"list_*"}, []string{"get_me"}
	b.RedactResults, b.RedactKeys = true, []string{"x"}
	if !sameConfig(a, &b) {
		t.Fatal("a filter or redaction edit counts as a config change")
	}
}

// A filter written around validation (a hand-edited row) refuses every call.
func TestPoolRefusesEveryToolOnInvalidFilter(t *testing.T) {
	f := newFake(t, fakeOptions{})
	calls := addMe(f)
	p := newTestPool(t, Options{})
	sv := server(1, f)
	sv.ToolsDeny = []string{"[x"}
	p.Sync([]*store.Server{sv})
	for _, name := range []string{"get_me", "echo", "[x"} {
		if _, err := p.CallTool(context.Background(), 1, &mcp.CallToolParams{Name: name}); !errors.Is(err, ErrToolDisabled) {
			t.Fatalf("%s: err = %v", name, err)
		}
	}
	if calls.Load() != 0 {
		t.Fatal("a call reached the upstream")
	}
}

// The message of a progress notification is redacted like a result.
func TestPoolRedactsProgressMessages(t *testing.T) {
	f := newFake(t, fakeOptions{})
	mcp.AddTool(f.server, &mcp.Tool{Name: "slow", Description: "slow"},
		func(ctx context.Context, req *mcp.CallToolRequest, _ struct{}) (*mcp.CallToolResult, any, error) {
			_ = req.Session.NotifyProgress(ctx, &mcp.ProgressNotificationParams{
				ProgressToken: req.Params.GetProgressToken(), Progress: 1,
				Message: `refreshing {"access_token": "ya29.fake-5", "step": 1}`})
			return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "done"}}}, nil, nil
		})
	for _, redact := range []bool{true, false} {
		p := newTestPool(t, Options{})
		sv := server(1, f)
		sv.RedactResults = redact
		p.Sync([]*store.Server{sv})
		var mu sync.Mutex
		var msgs []string
		_, err := p.CallToolProgress(context.Background(), 1, &mcp.CallToolParams{Name: "slow"}, func(n *mcp.ProgressNotificationParams) {
			mu.Lock()
			msgs = append(msgs, n.Message)
			mu.Unlock()
		})
		if err != nil {
			t.Fatal(err)
		}
		mu.Lock()
		if len(msgs) != 1 || strings.Contains(msgs[0], "ya29.fake-5") == redact || !strings.Contains(msgs[0], `"step": 1`) {
			t.Fatalf("redact=%v: messages = %q", redact, msgs)
		}
		mu.Unlock()
	}
}

// A removed server leaves no policy behind.
func TestSyncDropsThePolicyOfRemovedServers(t *testing.T) {
	f := newFake(t, fakeOptions{})
	p := newTestPool(t, Options{})
	p.Sync([]*store.Server{server(1, f)})
	p.Sync(nil)
	if p.policy[1] != nil {
		t.Fatal("policy of a removed server is kept")
	}
}

// A server without a policy is unknown: no call runs unfiltered.
func TestPoolRefusesCallsWithoutPolicy(t *testing.T) {
	f := newFake(t, fakeOptions{})
	p := newTestPool(t, Options{})
	p.Sync([]*store.Server{server(1, f)})
	p.mu.Lock()
	delete(p.policy, 1)
	p.mu.Unlock()
	if _, err := p.CallTool(context.Background(), 1, &mcp.CallToolParams{Name: "echo"}); !errors.Is(err, ErrUnknownServer) {
		t.Fatalf("err = %v", err)
	}
}
