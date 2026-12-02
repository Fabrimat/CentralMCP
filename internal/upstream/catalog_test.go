package upstream

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Fabrimat/CentralMCP/internal/store"
	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// A list that fails with a server error during a refresh keeps what the
// server offered before, instead of emptying it until the next refresh.
func TestCatalogKeptOnListError(t *testing.T) {
	f := newFake(t, fakeOptions{})
	f.server.AddPrompt(&mcp.Prompt{Name: "greet"}, func(context.Context, *mcp.GetPromptRequest) (*mcp.GetPromptResult, error) {
		return &mcp.GetPromptResult{}, nil
	})
	f.server.AddResource(&mcp.Resource{URI: "file:///a", Name: "a"}, func(context.Context, *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
		return &mcp.ReadResourceResult{}, nil
	})
	var failLists atomic.Bool
	f.server.AddReceivingMiddleware(func(next mcp.MethodHandler) mcp.MethodHandler {
		return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
			if failLists.Load() && (method == "prompts/list" || method == "resources/list") {
				return nil, &jsonrpc.Error{Code: jsonrpc.CodeInternalError, Message: "rate limited"}
			}
			return next(ctx, method, req)
		}
	})

	p := newTestPool(t, Options{})
	p.Sync([]*store.Server{server(1, f)})
	if _, err := p.Tools(context.Background(), 1); err != nil {
		t.Fatal(err)
	}
	c, _ := p.CachedCatalog(1)
	if len(c.Prompts) != 1 || len(c.Resources) != 1 {
		t.Fatalf("catalog before = %d prompts, %d resources", len(c.Prompts), len(c.Resources))
	}

	failLists.Store(true)
	u, err := p.get(1)
	if err != nil {
		t.Fatal(err)
	}
	lastSuccess := func() time.Time {
		u.mu.Lock()
		defer u.mu.Unlock()
		return u.lastSuccess
	}
	before := lastSuccess()
	u.signalRefresh()
	waitFor(t, "refresh", func() bool { return lastSuccess().After(before) })

	c, _ = p.CachedCatalog(1)
	if len(c.Prompts) != 1 || len(c.Resources) != 1 {
		t.Fatalf("catalog after a failed refresh = %d prompts, %d resources, want 1 and 1", len(c.Prompts), len(c.Resources))
	}
	if h, _ := p.Health(1); h.State != StateOK {
		t.Fatalf("state = %s, a server error on a list must not change health", h.State)
	}
}
