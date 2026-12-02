package upstream

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/Fabrimat/CentralMCP/internal/store"
)

// fake is an upstream MCP server on httptest.
type fake struct {
	t      *testing.T
	server *mcp.Server
	http   *httptest.Server

	down      atomic.Bool // answer 503 to everything
	failCalls atomic.Bool // answer 503 to tools/call only
	wantAuth  string      // required Authorization header, if set
	mu        sync.Mutex
	gotHeader http.Header // headers of the last request
}

type fakeOptions struct {
	sse      bool
	versions []string // restrict protocol versions
	wantAuth string
}

type echoIn struct {
	Text string `json:"text"`
}

func newFake(t *testing.T, o fakeOptions) *fake {
	t.Helper()
	f := &fake{t: t, wantAuth: o.wantAuth}
	f.server = mcp.NewServer(&mcp.Implementation{Name: "fake", Version: "1"},
		&mcp.ServerOptions{SupportedProtocolVersions: o.versions})
	mcp.AddTool(f.server, &mcp.Tool{Name: "echo", Description: "echo text"},
		func(_ context.Context, _ *mcp.CallToolRequest, in echoIn) (*mcp.CallToolResult, any, error) {
			return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: in.Text}}}, nil, nil
		})
	mcp.AddTool(f.server, &mcp.Tool{Name: "fail", Description: "always fails"},
		func(context.Context, *mcp.CallToolRequest, struct{}) (*mcp.CallToolResult, any, error) {
			return nil, nil, errors.New("tool exploded")
		})

	getServer := func(*http.Request) *mcp.Server { return f.server }
	var h http.Handler
	if o.sse {
		h = mcp.NewSSEHandler(getServer, nil)
	} else {
		h = mcp.NewStreamableHTTPHandler(getServer, nil)
	}
	f.http = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.gotHeader = r.Header.Clone()
		f.mu.Unlock()
		if f.down.Load() {
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
			return
		}
		if f.failCalls.Load() && r.Method == http.MethodPost {
			body, _ := io.ReadAll(r.Body)
			if bytes.Contains(body, []byte(`"tools/call"`)) {
				http.Error(w, "unavailable", http.StatusServiceUnavailable)
				return
			}
			r.Body = io.NopCloser(bytes.NewReader(body))
		}
		if f.wantAuth != "" && r.Header.Get("Authorization") != f.wantAuth {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		h.ServeHTTP(w, r)
	}))
	t.Cleanup(func() {
		f.http.CloseClientConnections()
		f.http.Close()
	})
	return f
}

func (f *fake) header(name string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.gotHeader.Get(name)
}

func quietLogger() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

// newTestPool returns a pool with lazy connecting, so tests control when a
// session opens.
func newTestPool(t *testing.T, o Options) *Pool { return newPool(t, o, true) }

func newPool(t *testing.T, o Options, lazy bool) *Pool {
	t.Helper()
	if lazy {
		o.LazyConnect = true
	}
	if o.Logger == nil {
		o.Logger = quietLogger()
	}
	if o.ConnectTimeout == 0 {
		o.ConnectTimeout = 5 * time.Second
	}
	if o.MinBackoff == 0 {
		o.MinBackoff = 20 * time.Millisecond
		o.MaxBackoff = 100 * time.Millisecond
	}
	p := New(o)
	t.Cleanup(p.Close) // registered after the fakes, so it runs first
	return p
}

func server(id int64, f *fake) *store.Server {
	return &store.Server{
		ID:        id,
		Name:      "srv",
		URL:       f.http.URL,
		Transport: store.TransportStreamableHTTP,
		AuthMode:  store.AuthNone,
		Enabled:   true,
	}
}

func toolNames(tools []*mcp.Tool) []string {
	var out []string
	for _, tl := range tools {
		out = append(out, tl.Name)
	}
	slices.Sort(out)
	return out
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func textOf(t *testing.T, res *mcp.CallToolResult) string {
	t.Helper()
	if len(res.Content) != 1 {
		t.Fatalf("content = %v", res.Content)
	}
	tc, ok := res.Content[0].(*mcp.TextContent)
	if !ok {
		t.Fatalf("content = %T", res.Content[0])
	}
	return tc.Text
}

func TestConnectListAndCall(t *testing.T) {
	for _, tc := range []struct {
		name string
		o    fakeOptions
		tr   store.Transport
	}{
		{"streamable", fakeOptions{}, store.TransportStreamableHTTP},
		{"streamable legacy protocol", fakeOptions{versions: []string{"2025-11-25"}}, store.TransportStreamableHTTP},
		{"sse", fakeOptions{sse: true}, store.TransportSSE},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFake(t, tc.o)
			p := newTestPool(t, Options{})
			sv := server(1, f)
			sv.Transport = tc.tr
			p.Sync([]*store.Server{sv})

			if h, _ := p.Health(1); h.State != StateIdle {
				t.Fatalf("before use: state = %s, want idle", h.State)
			}
			tools, err := p.Tools(context.Background(), 1)
			if err != nil {
				t.Fatal(err)
			}
			if got := toolNames(tools); !slices.Equal(got, []string{"echo", "fail"}) {
				t.Fatalf("tools = %v", got)
			}
			res, err := p.CallTool(context.Background(), 1,
				&mcp.CallToolParams{Name: "echo", Arguments: map[string]any{"text": "hi"}})
			if err != nil {
				t.Fatal(err)
			}
			if got := textOf(t, res); got != "hi" {
				t.Fatalf("echo = %q", got)
			}
			h, _ := p.Health(1)
			if h.State != StateOK || h.Tools != 2 || h.LastSuccess.IsZero() {
				t.Fatalf("health = %+v", h)
			}
		})
	}
}

// The connect timeout must not cut the session: the SSE transport binds its
// event stream to the context given to Connect.
func TestSessionOutlivesConnectTimeout(t *testing.T) {
	for _, sse := range []bool{false, true} {
		name := map[bool]string{false: "streamable", true: "sse"}[sse]
		t.Run(name, func(t *testing.T) {
			f := newFake(t, fakeOptions{sse: sse})
			p := newTestPool(t, Options{ConnectTimeout: 300 * time.Millisecond})
			sv := server(1, f)
			if sse {
				sv.Transport = store.TransportSSE
			}
			p.Sync([]*store.Server{sv})
			if _, err := p.Tools(context.Background(), 1); err != nil {
				t.Fatal(err)
			}
			time.Sleep(600 * time.Millisecond)
			res, err := p.CallTool(context.Background(), 1,
				&mcp.CallToolParams{Name: "echo", Arguments: map[string]any{"text": "late"}})
			if err != nil {
				t.Fatalf("call after the connect timeout: %v", err)
			}
			if textOf(t, res) != "late" {
				t.Fatal("wrong answer")
			}
			// A reconnect would hide a killed stream, so also check that the
			// first session was never lost.
			if h, _ := p.Health(1); h.State != StateOK || h.LastError != "" {
				t.Fatalf("health = %+v", h)
			}
		})
	}
}

func TestStaticCredentials(t *testing.T) {
	f := newFake(t, fakeOptions{wantAuth: "Bearer s3cret"})
	p := newTestPool(t, Options{})
	sv := server(1, f)
	sv.AuthMode = store.AuthStatic
	sv.StaticBearer = "s3cret"
	sv.StaticHeaders = map[string]string{"X-Tenant": "acme"}
	p.Sync([]*store.Server{sv})

	if _, err := p.Tools(context.Background(), 1); err != nil {
		t.Fatal(err)
	}
	if got := f.header("X-Tenant"); got != "acme" {
		t.Fatalf("X-Tenant = %q", got)
	}
}

// auth_mode is the only source of truth: leftover static credentials of a
// server in another mode are never sent.
func TestNoneModeIgnoresLeftoverCredentials(t *testing.T) {
	f := newFake(t, fakeOptions{})
	p := newTestPool(t, Options{})
	sv := server(1, f)
	sv.AuthMode = store.AuthNone
	sv.StaticBearer = "leftover"
	sv.StaticHeaders = map[string]string{"X-Tenant": "acme"}
	p.Sync([]*store.Server{sv})

	if _, err := p.Tools(context.Background(), 1); err != nil {
		t.Fatal(err)
	}
	if got := f.header("Authorization") + f.header("X-Tenant"); got != "" {
		t.Fatalf("credentials sent in none mode: %q", got)
	}
}

func TestRedactURLs(t *testing.T) {
	for in, want := range map[string]string{
		`Post "https://mcp.example.test/v1/sk-abc123/mcp?key=s3cret": EOF`: `Post "https://mcp.example.test/...": EOF`,
		"connect to http://127.0.0.1:8080 failed":                          "connect to http://127.0.0.1:8080 failed",
		"no url here":                     "no url here",
		"a https://h/x and http://g/?t=1": "a https://h/... and http://g/...",
	} {
		if got := redactURLs(in); got != want {
			t.Errorf("redactURLs(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestLastErrorHasNoURLSecrets(t *testing.T) {
	f := newFake(t, fakeOptions{})
	f.down.Store(true)
	p := newTestPool(t, Options{})
	sv := server(1, f)
	sv.URL = f.http.URL + "/token-in-path/mcp?apikey=hunter2"
	p.Sync([]*store.Server{sv})
	if _, err := p.Tools(context.Background(), 1); err == nil {
		t.Fatal("expected an error")
	}
	h, _ := p.Health(1)
	if h.LastError == "" || strings.Contains(h.LastError, "hunter2") || strings.Contains(h.LastError, "token-in-path") {
		t.Fatalf("last error = %q", h.LastError)
	}
}

func TestUnauthorized(t *testing.T) {
	f := newFake(t, fakeOptions{wantAuth: "Bearer right"})
	p := newTestPool(t, Options{})
	sv := server(1, f)
	sv.AuthMode = store.AuthStatic
	sv.StaticBearer = "wrong"
	p.Sync([]*store.Server{sv})

	_, err := p.Tools(context.Background(), 1)
	if err == nil {
		t.Fatal("expected an error")
	}
	h, _ := p.Health(1)
	if h.State != StateDown || !strings.Contains(h.LastError, "HTTP 401") {
		t.Fatalf("health = %+v", h)
	}
	if strings.Contains(h.LastError, "wrong") {
		t.Fatal("last error leaks the bearer token")
	}
	// While backing off, callers fail fast instead of waiting.
	start := time.Now()
	_, err = p.Tools(context.Background(), 1)
	if !errors.Is(err, ErrUnavailable) || time.Since(start) > time.Second {
		t.Fatalf("err = %v after %s", err, time.Since(start))
	}
}

func TestCredentialsNotSentOnRedirect(t *testing.T) {
	var leaked atomic.Value
	leaked.Store("")
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		leaked.Store(r.Header.Get("Authorization") + r.Header.Get("X-Secret"))
	}))
	defer other.Close()
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok" || r.Header.Get("X-Secret") != "hdr" {
			t.Errorf("origin did not get the credentials: %v", r.Header)
		}
		http.Redirect(w, r, other.URL+"/elsewhere", http.StatusTemporaryRedirect)
	}))
	defer origin.Close()

	endpoint, _ := http.NewRequest(http.MethodGet, origin.URL, nil)
	var authFailures atomic.Int32
	client := &http.Client{Transport: newAuthTransport(http.DefaultTransport, endpoint.URL, "tok",
		map[string]string{"X-Secret": "hdr"}, func(int) { authFailures.Add(1) })}
	req, _ := http.NewRequest(http.MethodGet, origin.URL+"/mcp", nil)
	req.Header.Set("Accept", "text/plain")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if got := leaked.Load().(string); got != "" {
		t.Fatalf("redirect target received credentials: %q", got)
	}
	if req.Header.Get("Authorization") != "" {
		t.Fatal("the caller's request was mutated")
	}
}

// Calls failing while a session is torn down must not be held against the
// next session: after recovery, steady traffic keeps the server ok.
func TestRecoveryUnderConcurrentCalls(t *testing.T) {
	f := newFake(t, fakeOptions{})
	changes := make(chan int64, 1000)
	p := newTestPool(t, Options{OnChange: func(id int64) { changes <- id }})
	p.Sync([]*store.Server{server(1, f)})
	ctx := context.Background()
	if _, err := p.Tools(ctx, 1); err != nil {
		t.Fatal(err)
	}

	stopTraffic := make(chan struct{})
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for {
				select {
				case <-stopTraffic:
					return
				default:
				}
				_, _ = p.CallTool(ctx, 1, &mcp.CallToolParams{Name: "echo", Arguments: map[string]any{"text": "x"}})
				time.Sleep(time.Millisecond)
			}
		})
	}
	defer func() { close(stopTraffic); wg.Wait() }()

	time.Sleep(50 * time.Millisecond)
	f.down.Store(true)
	f.http.CloseClientConnections()
	waitFor(t, "failure noticed", func() bool {
		h, _ := p.Health(1)
		return h.State == StateDegraded || h.State == StateDown
	})
	f.down.Store(false)
	waitFor(t, "ok again", func() bool {
		h, _ := p.Health(1)
		return h.State == StateOK
	})

	time.Sleep(100 * time.Millisecond) // let teardown stragglers land
	before, _ := p.Health(1)
	time.Sleep(500 * time.Millisecond)
	after, _ := p.Health(1)
	if after.State != StateOK || !after.LastErrorAt.Equal(before.LastErrorAt) {
		t.Fatalf("session flapping after recovery: before %+v, after %+v", before, after)
	}

	// The lost session was announced.
	lost := 0
	for len(changes) > 0 {
		<-changes
		lost++
	}
	if lost < 2 { // initial load + loss (+ reconnect)
		t.Fatalf("OnChange called %d times", lost)
	}
}

func TestSyncAnnouncesRemoval(t *testing.T) {
	f := newFake(t, fakeOptions{})
	changes := make(chan int64, 10)
	p := newTestPool(t, Options{OnChange: func(id int64) { changes <- id }})
	p.Sync([]*store.Server{server(4, f)})
	p.Sync(nil)
	select {
	case id := <-changes:
		if id != 4 {
			t.Fatalf("id = %d", id)
		}
	case <-time.After(time.Second):
		t.Fatal("removal not announced")
	}
}

// A call the transport could not deliver (the SDK reports it as a JSON-RPC
// "rejected by transport" error) is an outage, not an answer.
func TestCallRejectedByTransport(t *testing.T) {
	f := newFake(t, fakeOptions{versions: []string{"2025-11-25"}})
	p := newTestPool(t, Options{})
	p.Sync([]*store.Server{server(1, f)})
	ctx := context.Background()
	if _, err := p.Tools(ctx, 1); err != nil {
		t.Fatal(err)
	}
	f.failCalls.Store(true)
	_, err := p.CallTool(ctx, 1, &mcp.CallToolParams{Name: "echo", Arguments: map[string]any{"text": "x"}})
	if !errors.Is(err, ErrCallFailed) {
		t.Fatalf("err = %v, want ErrCallFailed", err)
	}
	waitFor(t, "session dropped", func() bool {
		h, _ := p.Health(1)
		return h.LastError != ""
	})
	if h, _ := p.Health(1); !strings.Contains(h.LastError, "call failed") {
		t.Fatalf("last error = %q", h.LastError)
	}
}

func TestServerAnswered(t *testing.T) {
	rejected := &jsonrpc.Error{Code: codeRejectedByTransport, Message: "rejected by transport"}
	for name, tc := range map[string]struct {
		err  error
		want bool
	}{
		"plain":            {errors.New("EOF"), false},
		"rejected":         {fmt.Errorf("x: %w: %w", rejected, errors.New("Service Unavailable")), false},
		"client closing":   {fmt.Errorf("x: %w", &jsonrpc.Error{Code: codeClientClosing}), false},
		"server closing":   {&jsonrpc.Error{Code: codeServerClosing}, false},
		"invalid params":   {fmt.Errorf("x: %w", &jsonrpc.Error{Code: jsonrpc.CodeInvalidParams}), true},
		"rejected wrapped": {fmt.Errorf("x: %w: %w", rejected, &jsonrpc.Error{Code: jsonrpc.CodeInvalidRequest}), true},
		"joined":           {errors.Join(errors.New("a"), &jsonrpc.Error{Code: -32000}), true},
	} {
		if got := serverAnswered(tc.err); got != tc.want {
			t.Errorf("%s: serverAnswered = %v, want %v", name, got, tc.want)
		}
	}
}

func TestFlappingServer(t *testing.T) {
	f := newFake(t, fakeOptions{})
	p := newTestPool(t, Options{DownAfter: 3})
	p.Sync([]*store.Server{server(1, f)})
	ctx := context.Background()

	if _, err := p.Tools(ctx, 1); err != nil {
		t.Fatal(err)
	}
	f.down.Store(true)
	f.http.CloseClientConnections()
	_, err := p.CallTool(ctx, 1, &mcp.CallToolParams{Name: "echo", Arguments: map[string]any{"text": "x"}})
	if err == nil {
		t.Fatal("expected the call to fail")
	}
	// A failed call is not retried and marks the server degraded.
	waitFor(t, "degraded", func() bool {
		h, _ := p.Health(1)
		return h.State == StateDegraded
	})
	// It keeps failing to reconnect and ends up down.
	waitFor(t, "down", func() bool {
		h, _ := p.Health(1)
		return h.State == StateDown
	})
	h, _ := p.Health(1)
	if h.LastError == "" || h.LastErrorAt.IsZero() {
		t.Fatalf("no last error recorded: %+v", h)
	}

	f.down.Store(false)
	waitFor(t, "ok again", func() bool {
		h, _ := p.Health(1)
		return h.State == StateOK
	})
	res, err := p.CallTool(ctx, 1, &mcp.CallToolParams{Name: "echo", Arguments: map[string]any{"text": "back"}})
	if err != nil {
		t.Fatal(err)
	}
	if textOf(t, res) != "back" {
		t.Fatal("wrong answer")
	}
	// The last error is kept after recovery.
	if h, _ := p.Health(1); h.LastError == "" {
		t.Fatal("last error cleared on recovery")
	}
}

func TestToolErrorsDoNotChangeHealth(t *testing.T) {
	f := newFake(t, fakeOptions{})
	p := newTestPool(t, Options{})
	p.Sync([]*store.Server{server(1, f)})
	ctx := context.Background()

	res, err := p.CallTool(ctx, 1, &mcp.CallToolParams{Name: "fail"})
	if err != nil {
		t.Fatalf("tool error surfaced as a call error: %v", err)
	}
	if !res.IsError {
		t.Fatal("expected IsError")
	}
	_, err = p.CallTool(ctx, 1, &mcp.CallToolParams{Name: "no-such-tool"})
	if err == nil || errors.Is(err, ErrCallFailed) {
		t.Fatalf("unknown tool: err = %v, want a server answer", err)
	}
	time.Sleep(100 * time.Millisecond)
	if h, _ := p.Health(1); h.State != StateOK {
		t.Fatalf("state = %s after tool errors", h.State)
	}

	// A caller giving up does not change health either.
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := p.CallTool(cctx, 1, &mcp.CallToolParams{Name: "echo"}); err == nil {
		t.Fatal("expected a context error")
	}
	time.Sleep(100 * time.Millisecond)
	if h, _ := p.Health(1); h.State != StateOK {
		t.Fatalf("state = %s after a cancelled call", h.State)
	}
}

func TestToolListChanged(t *testing.T) {
	for _, tc := range []struct {
		name string
		o    fakeOptions
	}{
		{"current protocol", fakeOptions{}},
		{"legacy protocol", fakeOptions{versions: []string{"2025-11-25"}}},
		{"sse", fakeOptions{sse: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFake(t, tc.o)
			changed := make(chan int64, 10)
			p := newTestPool(t, Options{OnChange: func(id int64) { changed <- id }})
			sv := server(7, f)
			if tc.o.sse {
				sv.Transport = store.TransportSSE
			}
			p.Sync([]*store.Server{sv})
			ctx := context.Background()

			if _, err := p.Tools(ctx, 7); err != nil {
				t.Fatal(err)
			}
			<-changed // initial load

			f.server.AddTool(&mcp.Tool{Name: "added", InputSchema: map[string]any{"type": "object"}},
				func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
					return &mcp.CallToolResult{}, nil
				})
			select {
			case id := <-changed:
				if id != 7 {
					t.Fatalf("changed id = %d", id)
				}
			case <-time.After(10 * time.Second):
				t.Fatal("no tools changed notification")
			}
			tools, err := p.Tools(ctx, 7)
			if err != nil {
				t.Fatal(err)
			}
			if got := toolNames(tools); !slices.Equal(got, []string{"added", "echo", "fail"}) {
				t.Fatalf("tools = %v", got)
			}
		})
	}
}

func TestPeriodicRefresh(t *testing.T) {
	f := newFake(t, fakeOptions{versions: []string{"2025-11-25"}})
	p := newTestPool(t, Options{RefreshInterval: 50 * time.Millisecond})
	p.Sync([]*store.Server{server(1, f)})
	if _, err := p.Tools(context.Background(), 1); err != nil {
		t.Fatal(err)
	}
	// Remove a tool without the server telling anyone: only the periodic
	// refresh can notice.
	f.server.RemoveTools("fail")
	waitFor(t, "refresh", func() bool {
		tools, _ := p.Tools(context.Background(), 1)
		return slices.Equal(toolNames(tools), []string{"echo"})
	})
}

func TestDisabledAndOAuthServers(t *testing.T) {
	f := newFake(t, fakeOptions{})
	p := newTestPool(t, Options{})
	disabled := server(1, f)
	disabled.Enabled = false
	oauth := server(2, f)
	oauth.AuthMode = store.AuthOAuth
	p.Sync([]*store.Server{disabled, oauth})
	ctx := context.Background()

	if _, err := p.Tools(ctx, 1); !errors.Is(err, ErrDisabled) {
		t.Fatalf("disabled: err = %v", err)
	}
	if _, err := p.CallTool(ctx, 2, &mcp.CallToolParams{Name: "echo"}); !errors.Is(err, ErrNeedsAuth) {
		t.Fatalf("oauth: err = %v", err)
	}
	if _, err := p.Tools(ctx, 3); !errors.Is(err, ErrUnknownServer) {
		t.Fatalf("unknown: err = %v", err)
	}
	sum := p.Summary()
	if sum[StateDisabled] != 1 || sum[StateNeedsAuth] != 1 {
		t.Fatalf("summary = %v", sum)
	}
}

func TestSync(t *testing.T) {
	a := newFake(t, fakeOptions{})
	b := newFake(t, fakeOptions{})
	p := newTestPool(t, Options{})
	ctx := context.Background()

	sv := server(1, a)
	p.Sync([]*store.Server{sv})
	if _, err := p.Tools(ctx, 1); err != nil {
		t.Fatal(err)
	}

	// Same config with new timestamps: the session is kept.
	same := *sv
	same.UpdatedAt = time.Now()
	p.Sync([]*store.Server{&same})
	if h, _ := p.Health(1); h.State != StateOK {
		t.Fatalf("unchanged config reset the session: %s", h.State)
	}

	// New URL: the old session is closed and the next use reconnects.
	moved := *sv
	moved.URL = b.http.URL
	p.Sync([]*store.Server{&moved})
	if h, _ := p.Health(1); h.State != StateIdle {
		t.Fatalf("changed config: state = %s, want idle", h.State)
	}
	if _, err := p.Tools(ctx, 1); err != nil {
		t.Fatal(err)
	}

	p.Sync(nil)
	if _, err := p.Tools(ctx, 1); !errors.Is(err, ErrUnknownServer) {
		t.Fatalf("removed: err = %v", err)
	}
	if len(p.HealthAll()) != 0 {
		t.Fatal("removed server still reported")
	}
}

func TestCloseIsPromptAndFinal(t *testing.T) {
	f := newFake(t, fakeOptions{sse: true})
	p := New(Options{Logger: quietLogger()})
	sv := server(1, f)
	sv.Transport = store.TransportSSE
	p.Sync([]*store.Server{sv})
	if _, err := p.Tools(context.Background(), 1); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { p.Close(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Close hangs")
	}
	if _, err := p.Tools(context.Background(), 1); !errors.Is(err, ErrClosed) {
		t.Fatalf("after close: err = %v", err)
	}
}

func TestBackoff(t *testing.T) {
	minD, maxD := 100*time.Millisecond, time.Second
	prev := time.Duration(0)
	for failures := 1; failures <= 10; failures++ {
		d := backoff(minD, maxD, failures)
		if d < minD*8/10 || d > maxD {
			t.Fatalf("failures=%d: %s out of bounds", failures, d)
		}
		if failures <= 3 && d < prev/2 {
			t.Fatalf("failures=%d: %s did not grow from %s", failures, d, prev)
		}
		prev = d
	}
	if d := backoff(minD, maxD, 50); d > maxD {
		t.Fatalf("not capped: %s", d)
	}
}

// countingTokens is a TokenProvider that records every use.
type countingTokens struct{ calls atomic.Int32 }

func (c *countingTokens) HasCredentials(int64, string) bool { c.calls.Add(1); return true }
func (c *countingTokens) Token(context.Context, *store.Server, bool) (string, error) {
	c.calls.Add(1)
	return "", errors.New("must not be called")
}

// A static-auth server whose upstream answers 401 with an OAuth challenge
// stays a static server: it is down with a rejected-credentials error, and
// the OAuth machinery is never involved.
func TestStaticServerWithOAuthChallengeStaysStatic(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("WWW-Authenticate", `Bearer resource_metadata="`+"http://"+r.Host+`/.well-known/oauth-protected-resource"`)
		http.Error(w, "unauthorized", http.StatusUnauthorized)
	}))
	t.Cleanup(srv.Close)
	tokens := &countingTokens{}
	p := newTestPool(t, Options{Tokens: tokens})
	sv := &store.Server{ID: 1, Name: "static", URL: srv.URL + "/mcp", Transport: store.TransportStreamableHTTP,
		AuthMode: store.AuthStatic, StaticBearer: "wrong", Enabled: true}
	p.Sync([]*store.Server{sv})

	if _, err := p.Tools(context.Background(), 1); err == nil {
		t.Fatal("expected an error")
	}
	h, _ := p.Health(1)
	if h.State != StateDown || !strings.Contains(h.LastError, "rejected the credentials") {
		t.Fatalf("health = %+v", h)
	}
	if n := tokens.calls.Load(); n != 0 {
		t.Fatalf("the token provider was used %d times", n)
	}
}

// The tool timeout is read per call: editing it must not replace the
// upstream's session.
func TestSameConfigIgnoresTheToolTimeout(t *testing.T) {
	a := &store.Server{ID: 1, Name: "a", URL: "https://a.test/mcp", Transport: store.TransportStreamableHTTP, AuthMode: store.AuthNone, Enabled: true}
	b := *a
	b.ToolTimeout = 30
	if !sameConfig(a, &b) {
		t.Fatal("a tool timeout edit counts as a config change")
	}
	b.URL = "https://b.test/mcp"
	if sameConfig(a, &b) {
		t.Fatal("a URL change is not seen")
	}
}

// nextDelay is how long the supervisor of server id waits before its next
// connect attempt.
func nextDelay(t *testing.T, p *Pool, id int64) time.Duration {
	t.Helper()
	u, err := p.get(id)
	if err != nil {
		t.Fatal(err)
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	return time.Until(u.nextAttempt)
}

// A server whose sessions end right after connecting must be reconnected
// with a growing delay, not after the shortest one every time.
func TestQuickSessionLossBacksOff(t *testing.T) {
	for _, tc := range []struct {
		name        string
		stableAfter time.Duration
		maxLoss     time.Duration
		grows       bool
	}{
		{"sessions end at once", time.Hour, 0, true},
		{"sessions were stable", time.Nanosecond, 0, false},
		{"growth is capped", time.Hour, 60 * time.Millisecond, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFake(t, fakeOptions{})
			p := newTestPool(t, Options{MinBackoff: 50 * time.Millisecond, MaxBackoff: 5 * time.Second, StableAfter: tc.stableAfter, MaxLossBackoff: tc.maxLoss})
			p.Sync([]*store.Server{server(1, f)})
			ctx := context.Background()
			if _, err := p.Tools(ctx, 1); err != nil {
				t.Fatal(err)
			}
			f.failCalls.Store(true) // every call drops the session
			var last time.Duration
			for i := range 4 {
				waitFor(t, "connected", func() bool {
					h, _ := p.Health(1)
					return h.State == StateOK
				})
				if _, err := p.CallTool(ctx, 1, &mcp.CallToolParams{Name: "echo", Arguments: map[string]any{"text": "x"}}); err == nil {
					t.Fatalf("call %d: expected an error", i)
				}
				waitFor(t, "session lost", func() bool {
					h, _ := p.Health(1)
					return h.State != StateOK
				})
				last = nextDelay(t, p, 1)
			}
			// Delays: about 50, 100, 200, 400 ms when growing (minus up to
			// 20% jitter and the time spent polling), at most about 60 ms
			// when capped or when every session was stable.
			if tc.grows && last < 250*time.Millisecond {
				t.Fatalf("fourth delay %v: the backoff did not grow", last)
			}
			if !tc.grows && last > 100*time.Millisecond {
				t.Fatalf("fourth delay %v: want the shortest delay or the cap", last)
			}
		})
	}
}
