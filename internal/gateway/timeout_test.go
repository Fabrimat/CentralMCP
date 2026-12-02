package gateway

import (
	"context"
	"net/http"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type workIn struct {
	Steps int  `json:"steps,omitempty"`
	GapMS int  `json:"gap_ms,omitempty"`
	Hang  bool `json:"hang,omitempty"`
}

// addWorkTool adds a tool that sends Steps progress notifications GapMS
// apart (when the caller asked for progress), then answers, or never
// answers when Hang is set.
func addWorkTool(s *mcp.Server) {
	mcp.AddTool(s, &mcp.Tool{Name: "work", Description: "slow work"},
		func(ctx context.Context, req *mcp.CallToolRequest, in workIn) (*mcp.CallToolResult, any, error) {
			if in.Hang {
				<-ctx.Done()
				return nil, nil, ctx.Err()
			}
			for i := 1; i <= in.Steps; i++ {
				select {
				case <-time.After(time.Duration(in.GapMS) * time.Millisecond):
				case <-ctx.Done():
					return nil, nil, ctx.Err()
				}
				if tok := req.Params.GetProgressToken(); tok != nil {
					_ = req.Session.NotifyProgress(ctx, &mcp.ProgressNotificationParams{
						ProgressToken: tok, Progress: float64(i), Total: float64(in.Steps), Message: "step"})
				}
			}
			return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "done"}}}, nil, nil
		})
}

// progressClient connects to a namespace and records the progress
// notifications it receives.
type progressClient struct {
	cs   *mcp.ClientSession
	mu   sync.Mutex
	seen []*mcp.ProgressNotificationParams
}

func (p *progressClient) got() []*mcp.ProgressNotificationParams {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]*mcp.ProgressNotificationParams(nil), p.seen...)
}

func (e *env) connectProgress(slug string) *progressClient {
	e.t.Helper()
	pc := &progressClient{}
	mc := mcp.NewClient(&mcp.Implementation{Name: "c", Version: "1"}, &mcp.ClientOptions{
		ProgressNotificationHandler: func(_ context.Context, r *mcp.ProgressNotificationClientRequest) {
			pc.mu.Lock()
			pc.seen = append(pc.seen, r.Params)
			pc.mu.Unlock()
		},
	})
	cs, err := mc.Connect(context.Background(), &mcp.StreamableClientTransport{
		Endpoint:   e.url(slug),
		HTTPClient: &http.Client{Transport: headerTransport{key: e.keys[slug], base: http.DefaultTransport}},
		MaxRetries: -1,
	}, nil)
	if err != nil {
		e.t.Fatal(err)
	}
	e.t.Cleanup(func() { _ = cs.Close() })
	pc.cs = cs
	return pc
}

func (e *env) setToolTimeout(name string, seconds int) {
	e.t.Helper()
	ctx := context.Background()
	sv, err := e.st.GetServerByName(ctx, name)
	if err != nil {
		e.t.Fatal(err)
	}
	sv.ToolTimeout = seconds
	if err := e.st.UpdateServer(ctx, sv); err != nil {
		e.t.Fatal(err)
	}
	e.reload()
}

func workEnv(t *testing.T, lazy bool) (*env, *progressClient) {
	e := newEnv(t)
	e.addServer("a", newFakeUpstreamWith(t, "a:", addWorkTool))
	e.addNamespace("n", "a")
	if lazy {
		ns, _ := e.st.GetNamespaceBySlug(context.Background(), "n")
		ns.LazyTools = true
		if err := e.st.UpdateNamespace(context.Background(), ns); err != nil {
			t.Fatal(err)
		}
	}
	e.reload()
	pc := e.connectProgress("n")
	if _, err := pc.cs.ListTools(context.Background(), nil); err != nil { // connects the upstream
		t.Fatal(err)
	}
	return e, pc
}

func callWork(t *testing.T, pc *progressClient, lazy bool, in map[string]any, token any) (*mcp.CallToolResult, error) {
	t.Helper()
	params := &mcp.CallToolParams{Name: "a__work", Arguments: in}
	if lazy {
		params = &mcp.CallToolParams{Name: "call_tool", Arguments: map[string]any{"name": "a__work", "arguments": in}}
	}
	if token != nil {
		params.SetProgressToken(token)
	}
	return pc.cs.CallTool(context.Background(), params)
}

// Progress from the upstream is relayed under the client's own token and
// starts the timeout again: the call lasts longer than the timeout.
func TestProgressIsForwardedAndResetsTheTimeout(t *testing.T) {
	for _, lazy := range []bool{false, true} {
		e, pc := workEnv(t, lazy)
		e.setToolTimeout("a", 1)
		start := time.Now()
		res, err := callWork(t, pc, lazy, map[string]any{"steps": 4, "gap_ms": 400}, "client-token")
		if err != nil || res.IsError || text(res) != "done" {
			t.Fatalf("lazy=%v: %v %+v", lazy, err, res)
		}
		if d := time.Since(start); d < 1500*time.Millisecond {
			t.Fatalf("lazy=%v: call took %s, it should outlast the 1s timeout", lazy, d)
		}
		got := pc.got()
		if len(got) != 4 {
			t.Fatalf("lazy=%v: %d progress notifications, want 4", lazy, len(got))
		}
		for i, p := range got {
			if p.ProgressToken != "client-token" || p.Progress != float64(i+1) || p.Total != 4 || p.Message != "step" {
				t.Errorf("lazy=%v: notification %d = %+v", lazy, i, p)
			}
		}
	}
}

// Without a progress token from the client nothing is relayed, but the
// upstream's progress still resets the timeout.
func TestProgressResetsTheTimeoutWithoutAClientToken(t *testing.T) {
	e, pc := workEnv(t, false)
	e.setToolTimeout("a", 1)
	res, err := callWork(t, pc, false, map[string]any{"steps": 4, "gap_ms": 400}, nil)
	if err != nil || res.IsError || text(res) != "done" {
		t.Fatalf("%v %+v", err, res)
	}
	if n := len(pc.got()); n != 0 {
		t.Fatalf("%d notifications relayed without a token", n)
	}
}

func TestSilentCallTimesOut(t *testing.T) {
	e, pc := workEnv(t, false)
	e.setToolTimeout("a", 1)
	hb, _ := e.pool.Health(e.svIDs["a"])
	time.Sleep(20 * time.Millisecond)
	start := time.Now()
	res, err := callWork(t, pc, false, map[string]any{"hang": true}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError || text(res) != "upstream server a did not answer within 1 s" {
		t.Fatalf("result = %+v %q", res, text(res))
	}
	if d := time.Since(start); d < 900*time.Millisecond || d > 3*time.Second {
		t.Fatalf("timed out after %s", d)
	}
	// Not retried, and the server is still fine. Giving up on a silent call
	// is no success either: last_success is untouched.
	if h, _ := e.pool.Health(e.svIDs["a"]); h.State != "ok" || !h.LastSuccess.Equal(hb.LastSuccess) {
		t.Fatalf("health after a timeout: %+v (before %+v)", h, hb)
	}
	res, err = callWork(t, pc, false, map[string]any{"steps": 1, "gap_ms": 10}, nil)
	if err != nil || text(res) != "done" {
		t.Fatalf("call after a timeout: %v %+v", err, res)
	}
}

// The default, 0, never times out.
func TestNoTimeoutByDefault(t *testing.T) {
	e, pc := workEnv(t, false)
	if sv, _ := e.st.GetServerByName(context.Background(), "a"); sv.ToolTimeout != 0 {
		t.Fatalf("default timeout = %d", sv.ToolTimeout)
	}
	res, err := callWork(t, pc, false, map[string]any{"steps": 1, "gap_ms": 1300}, nil)
	if err != nil || res.IsError || text(res) != "done" {
		t.Fatalf("%v %+v", err, res)
	}
	if strings.Contains(text(res), "did not answer") {
		t.Fatal("timed out without a timeout")
	}
}

// Changing the timeout applies to calls at once, without a new session.
func TestToolTimeoutEditAppliesToRegisteredTools(t *testing.T) {
	e, pc := workEnv(t, false)
	if res, err := callWork(t, pc, false, map[string]any{"steps": 1, "gap_ms": 10}, nil); err != nil || text(res) != "done" {
		t.Fatalf("%v %+v", err, res)
	}
	e.setToolTimeout("a", 1)
	res, err := callWork(t, pc, false, map[string]any{"hang": true}, nil)
	if err != nil || !res.IsError || !strings.Contains(text(res), "did not answer within 1 s") {
		t.Fatalf("%v %+v", err, res)
	}
}

// Progress notifications that race with the result must neither panic (a
// send on a closed queue would kill the process from an SDK goroutine) nor
// leak goroutines.
func TestProgressRacingTheResultIsSafe(t *testing.T) {
	e, pc := workEnv(t, false)
	e.setToolTimeout("a", 5)
	call := func(i int) {
		res, err := callWork(t, pc, false, map[string]any{"steps": 6, "gap_ms": 0}, "tok")
		if err != nil || res.IsError {
			t.Errorf("call %d: %v %+v", i, err, res)
		}
	}
	batch := func() {
		var wg sync.WaitGroup
		for w := 0; w < 8; w++ {
			wg.Go(func() {
				for i := 0; i < 40; i++ {
					call(i)
				}
			})
		}
		wg.Wait()
	}
	settle := func(limit int) int {
		deadline := time.Now().Add(3 * time.Second)
		n := runtime.NumGoroutine()
		for n > limit && time.Now().Before(deadline) {
			time.Sleep(50 * time.Millisecond)
			n = runtime.NumGoroutine()
		}
		return n
	}
	// The first batch opens the connections concurrency needs; a leak per
	// call would show as growth over the second.
	batch()
	mid := settle(0)
	batch()
	if after := settle(mid + 3); after > mid+3 {
		t.Fatalf("goroutines: %d after the first batch, %d after the second", mid, after)
	}
}
