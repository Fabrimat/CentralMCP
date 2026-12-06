package upstream

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/http"
	"net/url"
	"sync"
	"sync/atomic"
	"time"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/Fabrimat/CentralMCP/internal/store"
)

// upstream owns the client session to one server. A supervisor goroutine,
// started on first use, makes every state transition: it connects, serves
// refresh requests, notices a lost session and reconnects with backoff.
// Callers only read the state and signal the supervisor.
type upstream struct {
	pool *Pool
	cfg  *store.Server // immutable; a config change replaces the upstream

	ctx    context.Context // cancelled by stop
	cancel context.CancelFunc
	done   chan struct{} // closed when the supervisor exits
	start  sync.Once

	refresh chan struct{}     // size 1: refresh the tool list
	broken  chan brokenReport // size 1: a call found a session dead

	// progress routes the progress notifications of in-flight calls: token
	// (a string this gateway minted) to ProgressFunc.
	progress    sync.Map
	progressSeq atomic.Uint64

	authStatus atomic.Int32 // last 401/403 seen during the current attempt
	needsAuth  atomic.Bool  // the token provider gave up during the current attempt

	mu          sync.Mutex
	state       State
	since       time.Time
	downSince   time.Time
	lastErr     string
	lastErrAt   time.Time
	lastSuccess time.Time
	nextAttempt time.Time
	session     *mcp.ClientSession
	tools       []*mcp.Tool
	catalog     Catalog
	attempt     chan struct{} // closed when the current connect attempt ends
}

func newUpstream(p *Pool, cfg *store.Server) *upstream {
	ctx, cancel := context.WithCancel(context.Background())
	u := &upstream{
		pool:    p,
		cfg:     cfg,
		ctx:     ctx,
		cancel:  cancel,
		done:    make(chan struct{}),
		refresh: make(chan struct{}, 1),
		broken:  make(chan brokenReport, 1),
		since:   time.Now(),
		attempt: make(chan struct{}),
	}
	switch {
	case !cfg.Enabled:
		u.state = StateDisabled
	case cfg.AuthMode == store.AuthOAuth && (p.tokens == nil || !p.tokens.HasCredentials(cfg.ID, cfg.URL)):
		u.state = StateNeedsAuth
	default:
		u.state = StateIdle
	}
	if u.state == StateNeedsAuth {
		u.downSince = u.since
	}
	return u
}

// stop ends the supervisor and closes the session, and waits for both.
func (u *upstream) stop() {
	u.cancel()
	u.start.Do(func() { close(u.done) }) // never started: nothing to wait for
	<-u.done
}

func (u *upstream) health() Health {
	u.mu.Lock()
	defer u.mu.Unlock()
	return Health{
		ServerID:    u.cfg.ID,
		Name:        u.cfg.Name,
		State:       u.state,
		LastError:   u.lastErr,
		LastErrorAt: u.lastErrAt,
		LastSuccess: u.lastSuccess,
		Since:       u.since,
		DownSince:   u.downSince,
		Tools:       len(u.tools),
	}
}

// ensure returns the open session, connecting first if needed. It never
// waits through a backoff: while the server is waiting to reconnect it
// returns the last error at once, so callers can skip it.
func (u *upstream) ensure(ctx context.Context) (*mcp.ClientSession, error) {
	for {
		u.mu.Lock()
		switch {
		case u.ctx.Err() != nil:
			u.mu.Unlock()
			return nil, ErrClosed
		case u.state == StateDisabled:
			u.mu.Unlock()
			return nil, ErrDisabled
		case u.state == StateNeedsAuth:
			u.mu.Unlock()
			return nil, ErrNeedsAuth
		case u.session != nil:
			cs := u.session
			u.mu.Unlock()
			return cs, nil
		case !u.nextAttempt.IsZero() && time.Now().Before(u.nextAttempt):
			err := fmt.Errorf("%w: %s", ErrUnavailable, u.lastErr)
			u.mu.Unlock()
			return nil, err
		}
		attempt := u.attempt
		u.mu.Unlock()

		u.start.Do(func() { go u.run() })

		select {
		case <-attempt:
			// The attempt ended; loop to read its outcome. If it failed,
			// nextAttempt is set and the next iteration returns the error.
		case <-u.ctx.Done():
			return nil, ErrClosed
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

// cachedTools returns the cached tool list.
func (u *upstream) cachedTools() []*mcp.Tool {
	u.mu.Lock()
	defer u.mu.Unlock()
	return append([]*mcp.Tool(nil), u.tools...)
}

// reportCallError tells the supervisor that a call on cs failed. Only
// transport failures count; errors returned by the tool itself or caused by
// the caller's own context do not change health.
func (u *upstream) reportCallError(ctx context.Context, cs *mcp.ClientSession, err error) {
	if errors.Is(context.Cause(ctx), ErrCallTimeout) {
		return // our own timeout: no answer came, so no success either
	}
	if !isTransportError(ctx, err) {
		u.markSuccess()
		return
	}
	u.mu.Lock()
	current := u.session == cs
	u.mu.Unlock()
	if !current {
		return
	}
	select {
	case u.broken <- brokenReport{cs: cs, err: err}:
	default:
	}
}

// brokenReport is a transport failure seen by a call on session cs.
type brokenReport struct {
	cs  *mcp.ClientSession
	err error
}

func (u *upstream) markSuccess() {
	u.mu.Lock()
	u.lastSuccess = time.Now()
	u.mu.Unlock()
}

func isTransportError(ctx context.Context, err error) bool {
	if err == nil {
		return false
	}
	if ctx.Err() != nil && (errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)) {
		return false // the caller gave up
	}
	return !serverAnswered(err)
}

// SDK-local JSON-RPC codes: the client builds these errors itself when a
// request never got an answer (the transport rejected it, or one side is
// closing), so they say nothing about the request's content.
const (
	codeRejectedByTransport = -32005
	codeServerClosing       = -32004
	codeClientClosing       = -32003
)

// serverAnswered reports whether err carries a JSON-RPC error sent by the
// upstream server, as opposed to one the SDK made up locally. The SDK wraps
// a failed HTTP request as "rejected by transport" (sometimes around the
// server's own JSON-RPC error), so the whole error tree is searched.
func serverAnswered(err error) bool {
	if err == nil {
		return false
	}
	if rpcErr, ok := err.(*jsonrpc.Error); ok {
		switch rpcErr.Code {
		case codeRejectedByTransport, codeServerClosing, codeClientClosing:
		default:
			return true
		}
	}
	switch e := err.(type) {
	case interface{ Unwrap() error }:
		return serverAnswered(e.Unwrap())
	case interface{ Unwrap() []error }:
		for _, inner := range e.Unwrap() {
			if serverAnswered(inner) {
				return true
			}
		}
	}
	return false
}

// run is the supervisor loop.
func (u *upstream) run() {
	defer close(u.done)
	failures := 0    // consecutive failed connects
	quickLosses := 0 // consecutive sessions that ended before StableAfter
	forced := false  // one forced token refresh per connect attempt
	for {
		cs, closeSession, err := u.connect()
		if err != nil {
			if u.ctx.Err() != nil {
				return
			}
			if u.cfg.AuthMode == store.AuthOAuth {
				var authErr *errAuth
				switch {
				case u.needsAuth.Load() || errors.Is(err, ErrNeedsAuth):
					u.park(err)
					return
				case errors.As(err, &authErr) && forced:
					// A fresh token was refused too: only a new authorization helps.
					u.park(err)
					return
				case errors.As(err, &authErr):
					if _, rerr := u.pool.tokens.Token(u.ctx, u.cfg, true); rerr != nil {
						if errors.Is(rerr, ErrNeedsAuth) {
							u.park(rerr)
							return
						}
						err = fmt.Errorf("token refresh: %w", rerr)
					} else {
						// Only a refresh that worked counts: after a transient
						// failure the next 401 may refresh again.
						forced = true
						continue // retry at once with the new token
					}
				default:
					forced = false
				}
			}
			failures++
			delay := u.pool.backoff(failures)
			u.setFailed(err, failures, delay)
			if !u.sleep(delay) {
				return
			}
			continue
		}

		failures = 0
		forced = false
		connectedAt := time.Now()
		reason := u.serve(cs)
		// Unpublish before closing, so calls failing during the teardown
		// are not reported against the next session.
		u.mu.Lock()
		u.session = nil
		u.mu.Unlock()
		closeSession()
		if u.ctx.Err() != nil {
			return
		}
		// A session that lived for a while was healthy: reconnect after the
		// shortest delay, then back off as usual if that fails too. Sessions
		// that keep ending soon after connecting double the delay each time,
		// so a server that drops every session right away is not reconnected
		// about once a second forever. That delay is capped well below
		// MaxBackoff: calls fail fast while it runs, and a server that only
		// drops sessions (for example on one failing tool) still answers.
		if time.Since(connectedAt) >= u.pool.opts.StableAfter {
			quickLosses = 0
		} else {
			quickLosses++
		}
		failures = 1
		delay := min(u.pool.backoff(max(failures, quickLosses)), u.pool.opts.MaxLossBackoff)
		u.setLost(reason, delay)
		u.pool.changed(u.cfg.ID) // its tools are no longer available
		if !u.sleep(delay) {
			return
		}
	}
}

func (u *upstream) sleep(d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return true
	case <-u.ctx.Done():
		return false
	}
}

// connect opens a session and loads the tool list. On success the session
// is published and the state is ok.
func (u *upstream) connect() (*mcp.ClientSession, func(), error) {
	endpoint, err := url.Parse(u.cfg.URL)
	if err != nil {
		return nil, nil, fmt.Errorf("invalid url: %w", err)
	}
	u.authStatus.Store(0)
	u.needsAuth.Store(false)
	// auth_mode alone decides what is sent: leftover static credentials of
	// a server switched to another mode are ignored.
	var bearer string
	var headers map[string]string
	if u.cfg.AuthMode == store.AuthStatic {
		bearer, headers = u.cfg.StaticBearer, u.cfg.StaticHeaders
	}
	at := newAuthTransport(u.pool.base, endpoint, bearer, headers,
		func(status int) { u.authStatus.Store(int32(status)) })
	if u.cfg.AuthMode == store.AuthOAuth && u.pool.tokens != nil {
		at.bearerFunc = func(ctx context.Context) (string, error) {
			token, err := u.pool.tokens.Token(ctx, u.cfg, false)
			if errors.Is(err, ErrNeedsAuth) {
				u.needsAuth.Store(true)
			}
			return token, err
		}
	}
	httpClient := &http.Client{
		// No Timeout: it would also cut the long-lived event streams.
		Transport: at,
	}

	if u.cfg.Transport != store.TransportSSE {
		at.streamable = true
		at.streamWait = standaloneStreamWait(u.pool.opts.ConnectTimeout)
		at.onStreamUnanswered = func() {
			u.pool.log.Info("upstream did not answer the optional event stream request; continuing without it",
				"server", u.cfg.Name, "waited", at.streamWait)
		}
	}

	var transport mcp.Transport
	switch u.cfg.Transport {
	case store.TransportSSE:
		transport = &mcp.SSEClientTransport{Endpoint: u.cfg.URL, HTTPClient: httpClient}
	default:
		transport = &mcp.StreamableClientTransport{Endpoint: u.cfg.URL, HTTPClient: httpClient}
	}

	client := mcp.NewClient(u.pool.impl, &mcp.ClientOptions{
		Logger:       u.pool.opts.SDKLogger,
		Capabilities: &mcp.ClientCapabilities{},
		// Only signal: the supervisor does the refresh.
		ToolListChangedHandler:     func(context.Context, *mcp.ToolListChangedRequest) { u.signalRefresh() },
		PromptListChangedHandler:   func(context.Context, *mcp.PromptListChangedRequest) { u.signalRefresh() },
		ResourceListChangedHandler: func(context.Context, *mcp.ResourceListChangedRequest) { u.signalRefresh() },
		ProgressNotificationHandler: func(_ context.Context, req *mcp.ProgressNotificationClientRequest) {
			if req == nil || req.Params == nil {
				return
			}
			if token, ok := req.Params.ProgressToken.(string); ok {
				if v, ok := u.progress.Load(token); ok {
					pc := v.(*progressCall)
					pc.inflight.Add(1)
					defer pc.inflight.Add(-1)
					pc.last.Store(time.Now().UnixNano())
					pc.f(req.Params)
				}
			}
		},
	})

	// The SSE transport ties its event stream to the context given to
	// Connect, so that context must live as long as the session. The
	// connect timeout cancels it only if it fires before Connect returns.
	sessCtx, cancelSess := context.WithCancel(u.ctx)
	timer := time.AfterFunc(u.pool.opts.ConnectTimeout, cancelSess)
	cs, err := client.Connect(sessCtx, transport, nil)
	if !timer.Stop() {
		if cs != nil {
			_ = cs.Close()
		}
		cancelSess()
		// Not classified: a server that rejects the credentials answers at
		// once, so a timeout is never a reason to refresh the token or to
		// ask for a new authorization.
		return nil, nil, fmt.Errorf("connect timed out after %s", u.pool.opts.ConnectTimeout)
	}
	if err != nil {
		cancelSess()
		return nil, nil, u.classify(fmt.Errorf("connect: %w", err))
	}
	closeSession := func() {
		_ = cs.Close()
		cancelSess()
	}

	tools, err := u.listTools(cs)
	if err != nil {
		closeSession()
		return nil, nil, u.classify(fmt.Errorf("tools/list: %w", err))
	}
	u.mu.Lock()
	prev := u.catalog
	u.mu.Unlock()
	catalog, err := u.listCatalog(cs, prev)
	if err != nil {
		closeSession()
		return nil, nil, err
	}

	u.mu.Lock()
	u.session = cs
	u.tools = tools
	u.catalog = catalog
	u.nextAttempt = time.Time{}
	u.lastSuccess = time.Now()
	u.setStateLocked(StateOK)
	close(u.attempt)
	u.attempt = make(chan struct{})
	u.mu.Unlock()
	u.pool.log.Info("upstream connected", "server", u.cfg.Name, "tools", len(tools))
	u.pool.toolsLoaded(u, tools)
	u.pool.changed(u.cfg.ID)
	return cs, closeSession, nil
}

// standaloneStreamWait is how long the GET of the optional standalone event
// stream may wait for its response headers: a third of the connect timeout,
// at most 5 s, so the initialize exchange and the tool list still fit.
func standaloneStreamWait(connect time.Duration) time.Duration {
	return min(5*time.Second, connect/3)
}

// errAuth marks a failure caused by a 401 or 403 answer.
type errAuth struct {
	status int
	err    error
}

func (e *errAuth) Error() string {
	return fmt.Sprintf("upstream rejected the credentials (HTTP %d): %v", e.status, e.err)
}

func (e *errAuth) Unwrap() error { return e.err }

func (u *upstream) classify(err error) error {
	if status := u.authStatus.Load(); status != 0 {
		return &errAuth{status: int(status), err: err}
	}
	return err
}

func (u *upstream) listTools(cs *mcp.ClientSession) ([]*mcp.Tool, error) {
	ctx, cancel := context.WithTimeout(u.ctx, u.pool.opts.ConnectTimeout)
	defer cancel()
	var tools []*mcp.Tool
	for tool, err := range cs.Tools(ctx, nil) {
		if err != nil {
			return nil, err
		}
		tools = append(tools, tool)
	}
	return tools, nil
}

// serve keeps a session until it is lost or the upstream stops, refreshing
// the tool list on list-changed notifications and on a slow timer. It
// returns why the session ended.
func (u *upstream) serve(cs *mcp.ClientSession) error {
	waitCh := make(chan error, 1)
	go func() { waitCh <- cs.Wait() }()

	ticker := time.NewTicker(u.pool.opts.RefreshInterval)
	defer ticker.Stop()
	for {
		select {
		case <-u.ctx.Done():
			return nil
		case err := <-waitCh:
			if err == nil {
				err = errors.New("closed by the server")
			}
			return fmt.Errorf("session ended: %w", err)
		case r := <-u.broken:
			if r.cs != cs {
				continue // stale report about an earlier session
			}
			return fmt.Errorf("call failed: %w", r.err)
		case <-u.refresh:
		case <-ticker.C:
		}
		u.authStatus.Store(0)
		tools, err := u.listTools(cs)
		if err != nil {
			if u.ctx.Err() != nil {
				return nil
			}
			if isTransportError(context.Background(), err) {
				return u.classify(fmt.Errorf("tools/list: %w", err))
			}
			u.pool.log.Warn("upstream tool refresh failed", "server", u.cfg.Name, "err", redactURLs(err.Error()))
			continue
		}
		u.mu.Lock()
		prev := u.catalog
		u.mu.Unlock()
		catalog, err := u.listCatalog(cs, prev)
		if err != nil {
			if u.ctx.Err() != nil {
				return nil
			}
			return err
		}
		u.mu.Lock()
		changed := !sameTools(u.tools, tools) || !sameJSON(u.catalog, catalog)
		u.tools = tools
		u.catalog = catalog
		u.lastSuccess = time.Now()
		u.mu.Unlock()
		if changed {
			u.pool.log.Info("upstream tools changed", "server", u.cfg.Name, "tools", len(tools))
			u.pool.toolsLoaded(u, tools)
			u.pool.changed(u.cfg.ID)
		}
	}
}

func (u *upstream) signalRefresh() {
	select {
	case u.refresh <- struct{}{}:
	default:
	}
}

func sameTools(a, b []*mcp.Tool) bool {
	if len(a) != len(b) {
		return false
	}
	ja, errA := json.Marshal(a)
	jb, errB := json.Marshal(b)
	return errA == nil && errB == nil && string(ja) == string(jb)
}

// setFailed records a failed connect attempt.
func (u *upstream) setFailed(err error, failures int, delay time.Duration) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.recordErrorLocked(err)
	u.nextAttempt = time.Now().Add(delay)
	var authErr *errAuth
	switch {
	case errors.As(err, &authErr):
		// Retrying will not fix wrong credentials quickly; say so plainly.
		u.setStateLocked(StateDown)
	case u.state == StateDegraded && failures < u.pool.opts.DownAfter:
		// Within the grace period after losing a good session.
	default:
		u.setStateLocked(StateDown)
	}
	close(u.attempt)
	u.attempt = make(chan struct{})
	u.pool.log.Warn("upstream connect failed", "server", u.cfg.Name, "state", u.state,
		"retry_in", delay.Round(time.Millisecond), "err", u.lastErr)
}

// park records that the server needs a new authorization and stops the
// supervisor: retrying cannot help until the admin reconnects it, which
// restarts the upstream.
func (u *upstream) park(err error) {
	u.mu.Lock()
	u.session = nil
	u.recordErrorLocked(err)
	u.setStateLocked(StateNeedsAuth)
	close(u.attempt)
	u.attempt = make(chan struct{})
	u.mu.Unlock()
	// Error level: tool calls fail until the server is authorized again or
	// the token manager revives the grant.
	u.pool.log.Error("upstream needs authorization", "server", u.cfg.Name, "err", u.lastErr)
	u.pool.changed(u.cfg.ID)
}

// setLost records that a healthy session ended.
func (u *upstream) setLost(reason error, delay time.Duration) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.session = nil
	u.recordErrorLocked(reason)
	u.nextAttempt = time.Now().Add(delay)
	var authErr *errAuth
	if errors.As(reason, &authErr) {
		u.setStateLocked(StateDown)
	} else {
		u.setStateLocked(StateDegraded)
	}
	u.pool.log.Warn("upstream session lost", "server", u.cfg.Name, "state", u.state, "err", u.lastErr)
}

func (u *upstream) recordErrorLocked(err error) {
	u.lastErr = redactURLs(err.Error())
	u.lastErrAt = time.Now()
	u.pool.emit(Event{Time: u.lastErrAt, ServerID: u.cfg.ID, Name: u.cfg.Name, Kind: EventError, Message: u.lastErr})
}

func (u *upstream) setStateLocked(s State) {
	if u.state == s {
		return
	}
	from := u.state
	u.state = s
	u.since = time.Now()
	switch s {
	case StateDegraded, StateDown, StateNeedsAuth:
		// The outage starts when a working (or never tried) server first
		// goes bad, and lasts through every further bad state.
		if u.downSince.IsZero() {
			u.downSince = u.since
		}
	default:
		u.downSince = time.Time{}
	}
	msg := ""
	if s == StateDegraded || s == StateDown || s == StateNeedsAuth {
		msg = u.lastErr
	}
	u.pool.emit(Event{Time: u.since, ServerID: u.cfg.ID, Name: u.cfg.Name, Kind: EventState, From: from, To: s, Message: msg})
}

// backoff returns the delay before attempt number failures+1: exponential
// from MinBackoff, capped at MaxBackoff, with +-20% jitter.
func backoff(minDelay, maxDelay time.Duration, failures int) time.Duration {
	d := minDelay
	for i := 1; i < failures && d < maxDelay; i++ {
		d *= 2
	}
	if d > maxDelay {
		d = maxDelay
	}
	jitter := time.Duration(rand.Int64N(int64(d)/5+1)) * 2
	d = d - d/5 + jitter
	if d > maxDelay {
		d = maxDelay
	}
	return d
}
