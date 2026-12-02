// Package upstream keeps one MCP client session per configured upstream
// server, injects its static credentials, tracks its health, reconnects with
// capped backoff and caches its tool list.
package upstream

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"reflect"
	"sync"
	"sync/atomic"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/Fabrimat/CentralMCP/internal/store"
)

// Options configures a Pool. Zero values select the defaults.
type Options struct {
	// Logger receives state changes. Defaults to slog.Default().
	Logger *slog.Logger
	// SDKLogger, if set, receives the MCP SDK's own client logs.
	SDKLogger *slog.Logger
	// Transport is the shared base HTTP transport. Defaults to a clone of
	// http.DefaultTransport.
	Transport http.RoundTripper
	// ConnectTimeout bounds connecting plus the first tools/list, and every
	// tool list refresh. Default 15s.
	ConnectTimeout time.Duration
	// RefreshInterval is the slow periodic tool list refresh. Default 10m.
	RefreshInterval time.Duration
	// MinBackoff and MaxBackoff bound the reconnect delay. Defaults 1s and
	// 5m.
	MinBackoff, MaxBackoff time.Duration
	// StableAfter is how long a session must last to count as healthy.
	// Sessions that keep ending sooner double the reconnect delay each time
	// instead of starting again from MinBackoff, up to MaxLossBackoff.
	// Defaults 30s and 30s.
	StableAfter, MaxLossBackoff time.Duration
	// DownAfter is how many consecutive failed reconnects turn a degraded
	// server into down. Default 3.
	DownAfter int
	// LazyConnect opens sessions only on first use. By default every enabled
	// server is connected as soon as it is added or changed, so an outage of
	// a server nobody used yet is noticed too.
	LazyConnect bool
	// Version is reported to upstream servers as the client version.
	Version string
	// Tokens supplies OAuth access tokens for oauth servers. Without it,
	// oauth servers stay in needs_auth.
	Tokens TokenProvider
	// OnChange, if set, is called whenever the tools a server offers may
	// have changed: its list was loaded or changed, its session was lost,
	// or Sync replaced or removed it. It must not block.
	OnChange func(serverID int64)
}

// TokenProvider supplies OAuth access tokens.
type TokenProvider interface {
	// HasCredentials reports whether tokens exist for the server, issued
	// for resource (the server URL).
	HasCredentials(serverID int64, resource string) bool
	// Token returns a valid access token, refreshing it first when it is
	// about to expire or when force is set. It returns an error wrapping
	// ErrNeedsAuth when only a new authorization can help.
	Token(ctx context.Context, sv *store.Server, force bool) (string, error)
}

// Pool owns the upstream sessions. It is safe for concurrent use.
type Pool struct {
	opts   Options
	log    *slog.Logger
	base   http.RoundTripper
	impl   *mcp.Implementation
	tokens TokenProvider

	onChange atomic.Pointer[func(int64)]
	onTools  atomic.Pointer[func(int64, string, []*mcp.Tool)]

	events *eventLog
	subMu  sync.Mutex
	subs   []chan<- Event

	mu     sync.Mutex
	ups    map[int64]*upstream
	policy map[int64]*policy // read per call, replaced by every Sync
	closed bool
}

// policy is what the pool enforces on a server's calls: which tools may be
// called and which keys of the results are redacted. It is kept apart from
// the upstream's config because changing it must not restart the session.
type policy struct {
	// access applies every rule of the server, for callers that name no
	// namespace (the admin test). shared applies the rules of every
	// namespace, for a namespace that has none of its own; byNS has the
	// policy of each namespace that has rules of its own.
	access   *store.Access
	shared   *store.Access
	byNS     map[int64]*store.Access
	redactor *resultRedactor // nil: results are returned as they are
}

// accessFor is the policy for a call: the namespace's own when the context
// names one, every rule otherwise.
func (pol *policy) accessFor(ctx context.Context) *store.Access {
	id, ok := NamespaceFrom(ctx)
	if !ok {
		return pol.access
	}
	if a := pol.byNS[id]; a != nil {
		return a
	}
	return pol.shared
}

type namespaceKey struct{}

// WithNamespace marks a context as a call made through a namespace, so the
// pool applies that namespace's access rules.
func WithNamespace(ctx context.Context, namespaceID int64) context.Context {
	return context.WithValue(ctx, namespaceKey{}, namespaceID)
}

// NamespaceFrom returns the namespace a context was marked with.
func NamespaceFrom(ctx context.Context) (int64, bool) {
	id, ok := ctx.Value(namespaceKey{}).(int64)
	return id, ok
}

func (p *Pool) newPolicy(sv *store.Server) *policy {
	pol := &policy{access: store.NewAccess(sv), shared: store.NewAccessFor(sv, 0), byNS: map[int64]*store.Access{}}
	for _, r := range sv.Rules {
		if r.NamespaceID != 0 && pol.byNS[r.NamespaceID] == nil {
			pol.byNS[r.NamespaceID] = store.NewAccessFor(sv, r.NamespaceID)
		}
	}
	if sv.RedactResults {
		pol.redactor = newResultRedactor(sv.RedactKeys)
		pol.redactor.log, pol.redactor.server = p.log, sv.Name
	}
	return pol
}

// toolPolicy returns the current policy of a server. A server the pool does
// not know has none, and then no call can be made anyway.
func (p *Pool) toolPolicy(serverID int64) *policy {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.policy[serverID]
}

// getWithPolicy returns a server's upstream and its policy from one look at
// the pool. A server without a policy is treated as unknown, so a call can
// never run without the filter and the redaction.
func (p *Pool) getWithPolicy(serverID int64) (*upstream, *policy, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return nil, nil, ErrClosed
	}
	u, ok := p.ups[serverID]
	pol := p.policy[serverID]
	if !ok || pol == nil {
		return nil, nil, ErrUnknownServer
	}
	return u, pol, nil
}

// New returns an empty pool; call Sync to load servers.
func New(opts Options) *Pool {
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	if opts.Transport == nil {
		opts.Transport = http.DefaultTransport.(*http.Transport).Clone()
	}
	if opts.ConnectTimeout <= 0 {
		opts.ConnectTimeout = 15 * time.Second
	}
	if opts.RefreshInterval <= 0 {
		opts.RefreshInterval = 10 * time.Minute
	}
	if opts.MinBackoff <= 0 {
		opts.MinBackoff = time.Second
	}
	if opts.MaxBackoff < opts.MinBackoff {
		opts.MaxBackoff = max(5*time.Minute, opts.MinBackoff)
	}
	if opts.StableAfter <= 0 {
		opts.StableAfter = 30 * time.Second
	}
	if opts.MaxLossBackoff < opts.MinBackoff {
		opts.MaxLossBackoff = max(30*time.Second, opts.MinBackoff)
	}
	if opts.DownAfter <= 0 {
		opts.DownAfter = 3
	}
	if opts.Version == "" {
		opts.Version = "dev"
	}
	return &Pool{
		opts:   opts,
		log:    opts.Logger,
		base:   opts.Transport,
		impl:   &mcp.Implementation{Name: "centralmcp", Version: opts.Version},
		tokens: opts.Tokens,
		ups:    map[int64]*upstream{},
		policy: map[int64]*policy{},
		events: newEventLog(eventLogSize),
	}
}

func (p *Pool) backoff(failures int) time.Duration {
	return backoff(p.opts.MinBackoff, p.opts.MaxBackoff, failures)
}

func (p *Pool) changed(serverID int64) {
	if f := p.onChange.Load(); f != nil {
		(*f)(serverID)
	} else if p.opts.OnChange != nil {
		p.opts.OnChange(serverID)
	}
}

// SetOnChange replaces Options.OnChange. It lets a component created after
// the pool, such as the gateway, subscribe to changes.
func (p *Pool) SetOnChange(f func(serverID int64)) {
	p.onChange.Store(&f)
}

// SetOnTools registers f, called with a server's ID, URL and tool list
// whenever the list was loaded or changed. It runs on the server's
// supervisor, so it must not block.
func (p *Pool) SetOnTools(f func(serverID int64, url string, tools []*mcp.Tool)) {
	p.onTools.Store(&f)
}

func (p *Pool) toolsLoaded(u *upstream, tools []*mcp.Tool) {
	if f := p.onTools.Load(); f != nil {
		(*f)(u.cfg.ID, u.cfg.URL, append([]*mcp.Tool(nil), tools...))
	}
}

// CachedCatalog returns the cached prompts, resources and templates of a
// server whose session is open, without connecting.
func (p *Pool) CachedCatalog(serverID int64) (Catalog, bool) {
	u, err := p.get(serverID)
	if err != nil {
		return Catalog{}, false
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.session == nil || u.state != StateOK {
		return Catalog{}, false
	}
	c := u.catalog
	c.Prompts = append([]*mcp.Prompt(nil), c.Prompts...)
	c.Resources = append([]*mcp.Resource(nil), c.Resources...)
	c.Templates = append([]*mcp.ResourceTemplate(nil), c.Templates...)
	return c, true
}

// GetPrompt gets a prompt from a server, with the same error handling as
// CallTool.
func (p *Pool) GetPrompt(ctx context.Context, serverID int64, params *mcp.GetPromptParams) (*mcp.GetPromptResult, error) {
	if pol := p.toolPolicy(serverID); pol == nil || !pol.accessFor(ctx).PromptExposed(params.Name) {
		if pol == nil {
			return nil, ErrUnknownServer
		}
		return nil, ErrPromptBlocked
	}
	var res *mcp.GetPromptResult
	err := p.do(ctx, serverID, func(cs *mcp.ClientSession) (err error) {
		res, err = cs.GetPrompt(ctx, params)
		return err
	})
	if err == nil {
		if pol := p.toolPolicy(serverID); pol != nil && pol.redactor != nil {
			pol.redactor.prompt(res)
		}
	}
	return res, err
}

// ReadResource reads a resource from a server, with the same error
// handling as CallTool.
func (p *Pool) ReadResource(ctx context.Context, serverID int64, params *mcp.ReadResourceParams) (*mcp.ReadResourceResult, error) {
	if pol := p.toolPolicy(serverID); pol == nil || !pol.accessFor(ctx).ResourceExposed(params.URI) {
		if pol == nil {
			return nil, ErrUnknownServer
		}
		return nil, ErrResourceBlocked
	}
	var res *mcp.ReadResourceResult
	err := p.do(ctx, serverID, func(cs *mcp.ClientSession) (err error) {
		res, err = cs.ReadResource(ctx, params)
		return err
	})
	if err == nil {
		if pol := p.toolPolicy(serverID); pol != nil && pol.redactor != nil {
			pol.redactor.resource(res)
		}
	}
	return res, err
}

// do runs one request on a server's session, never retrying it.
func (p *Pool) do(ctx context.Context, serverID int64, f func(*mcp.ClientSession) error) error {
	u, err := p.get(serverID)
	if err != nil {
		return err
	}
	cs, err := u.ensure(ctx)
	if err != nil {
		return err
	}
	if err := f(cs); err != nil {
		u.reportCallError(ctx, cs, err)
		if isTransportError(ctx, err) {
			return fmt.Errorf("%w: %w", ErrCallFailed, err)
		}
		return err
	}
	u.markSuccess()
	return nil
}

// CachedTools returns the cached tools of a server whose session is open,
// without connecting. ok is false when the server is not healthy.
func (p *Pool) CachedTools(serverID int64) (tools []*mcp.Tool, ok bool) {
	u, err := p.get(serverID)
	if err != nil {
		return nil, false
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.session == nil || u.state != StateOK {
		return nil, false
	}
	return append([]*mcp.Tool(nil), u.tools...), true
}

// Sync makes the pool match servers. Unchanged servers keep their session;
// changed ones are replaced and, unless LazyConnect is set, connected at once; missing ones are closed.
func (p *Pool) Sync(servers []*store.Server) {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return
	}
	var stale, fresh []*upstream
	var removed []*upstream
	var replaced []Event // announced once the old upstreams have stopped
	seen := make(map[int64]bool, len(servers))
	for _, sv := range servers {
		seen[sv.ID] = true
		p.policy[sv.ID] = p.newPolicy(sv)
		if !p.policy[sv.ID].access.Valid() {
			p.log.Warn("invalid tool filter or access rule: every tool of this server is hidden", "server", sv.Name)
		}
		var old *upstream
		if o, ok := p.ups[sv.ID]; ok {
			if sameConfig(o.cfg, sv) {
				continue
			}
			old = o
			stale = append(stale, old)
		}
		u := newUpstream(p, cloneServer(sv))
		p.ups[sv.ID] = u
		fresh = append(fresh, u)
		from, msg := State(""), "added"
		if old != nil {
			from, msg = old.health().State, "configuration changed"
		}
		replaced = append(replaced, Event{ServerID: u.cfg.ID, Name: u.cfg.Name, Kind: EventState, From: from, To: u.state, Message: msg})
	}
	for id, u := range p.ups {
		if !seen[id] {
			stale = append(stale, u)
			removed = append(removed, u)
			delete(p.ups, id)
			delete(p.policy, id)
		}
	}
	p.mu.Unlock()

	for _, u := range stale {
		u.stop()
		p.changed(u.cfg.ID)
	}
	// Only now: a late event of an old supervisor must not come after the
	// replacement's, or it would look like the new upstream's state.
	for _, e := range replaced {
		p.emit(e)
	}
	for _, u := range removed {
		p.emit(Event{ServerID: u.cfg.ID, Name: u.cfg.Name, Kind: EventState, From: u.health().State, To: StateDisabled, Message: "removed"})
	}
	for _, u := range fresh {
		p.preconnect(u)
	}
}

// preconnect starts connecting u now, unless sessions are lazy or u cannot
// connect (disabled, or an oauth server waiting for an authorization).
func (p *Pool) preconnect(u *upstream) {
	if p.opts.LazyConnect {
		return
	}
	u.mu.Lock()
	idle := u.state == StateIdle
	u.mu.Unlock()
	if idle {
		u.start.Do(func() { go u.run() })
	}
}

// Restart closes a server's session and starts it afresh with the same
// configuration, for example after its OAuth credentials changed.
func (p *Pool) Restart(serverID int64) {
	p.mu.Lock()
	old, ok := p.ups[serverID]
	if !ok || p.closed {
		p.mu.Unlock()
		return
	}
	fresh := newUpstream(p, old.cfg)
	// Read before the pool lock is released: from then on another
	// goroutine can get fresh and start its supervisor, which writes state.
	to := fresh.state
	p.ups[serverID] = fresh
	from := old.health().State
	p.mu.Unlock()
	old.stop()
	p.emit(Event{ServerID: serverID, Name: fresh.cfg.Name, Kind: EventState, From: from, To: to, Message: "restarted"})
	p.changed(serverID)
	p.preconnect(fresh)
}

// Close stops every session and waits for the supervisors to exit.
func (p *Pool) Close() {
	p.mu.Lock()
	p.closed = true
	ups := p.ups
	p.ups = map[int64]*upstream{}
	p.mu.Unlock()

	var wg sync.WaitGroup
	for _, u := range ups {
		wg.Go(u.stop)
	}
	wg.Wait()
}

func (p *Pool) get(serverID int64) (*upstream, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return nil, ErrClosed
	}
	u, ok := p.ups[serverID]
	if !ok {
		return nil, ErrUnknownServer
	}
	return u, nil
}

// Tools returns the cached tool list of a server, connecting first if the
// server has no session yet. A server waiting to reconnect fails at once
// with ErrUnavailable.
func (p *Pool) Tools(ctx context.Context, serverID int64) ([]*mcp.Tool, error) {
	u, err := p.get(serverID)
	if err != nil {
		return nil, err
	}
	if _, err := u.ensure(ctx); err != nil {
		return nil, err
	}
	return u.cachedTools(), nil
}

// ProgressFunc receives the progress notifications of one tool call. It
// runs on the connection's receive path: it must not block.
type ProgressFunc func(*mcp.ProgressNotificationParams)

// progressCall is the delivery state of one call's progress notifications.
type progressCall struct {
	f        ProgressFunc
	inflight atomic.Int32 // handler invocations running now
	last     atomic.Int64 // unix nanoseconds of the last arrival or of the result
}

const (
	// progressQuiet is how long after a call's result no notification may
	// arrive, and no handler be running, before the call returns. The SDK
	// runs notification handlers on a goroutine of its own, so a
	// notification the upstream sent before its result can be delivered
	// shortly after the result was read.
	progressQuiet = 10 * time.Millisecond
	// progressDrainMax bounds that wait.
	progressDrainMax = time.Second
)

// drain waits until the call's notifications have been delivered: no
// handler running and none arrived for progressQuiet, at most
// progressDrainMax.
func (pc *progressCall) drain() {
	pc.last.Store(time.Now().UnixNano())
	deadline := time.Now().Add(progressDrainMax)
	for time.Now().Before(deadline) {
		quiet := time.Since(time.Unix(0, pc.last.Load())) >= progressQuiet
		if quiet && pc.inflight.Load() == 0 {
			return
		}
		time.Sleep(time.Millisecond)
	}
}

// CallTool calls a tool on a server. A failed call is never retried: it may
// have run upstream. If the failure means the session is gone, the server
// reconnects in the background.
func (p *Pool) CallTool(ctx context.Context, serverID int64, params *mcp.CallToolParams) (*mcp.CallToolResult, error) {
	return p.CallToolProgress(ctx, serverID, params, nil)
}

// CallToolProgress is CallTool that also reports the progress notifications
// the server sends for this call. The call carries a progress token minted
// here (any token in params is replaced, and params itself is not
// changed), so notifications are told apart from those of other calls.
func (p *Pool) CallToolProgress(ctx context.Context, serverID int64, params *mcp.CallToolParams, onProgress ProgressFunc) (*mcp.CallToolResult, error) {
	u, pol, err := p.getWithPolicy(serverID)
	if err != nil {
		return nil, err
	}
	// The last line of defence of the tool filter: whatever registered the
	// call, a tool the server's configuration hides is never forwarded.
	acc := pol.accessFor(ctx)
	if b := acc.CheckCall(params.Name, params.Arguments); b != nil {
		if b.Rule == nil {
			return nil, ErrToolDisabled
		}
		return nil, &BlockedError{Rule: *b.Rule}
	}
	if pol.redactor != nil && onProgress != nil {
		// The message of a progress notification is upstream text that
		// reaches the client too.
		inner, red := onProgress, pol.redactor
		onProgress = func(n *mcp.ProgressNotificationParams) {
			c := *n
			c.Message = red.pairs(c.Message)
			inner(&c)
		}
	}
	cs, err := u.ensure(ctx)
	if err != nil {
		return nil, err
	}
	if acc.KindActive() {
		// The kind switch needs the tool's annotations, from the list of
		// the session the call goes to. A tool missing from it has none.
		var hints store.ToolHints
		for _, t := range u.cachedTools() {
			if t.Name == params.Name {
				hints = Hints(t)
				break
			}
		}
		if !acc.KindAllows(params.Name, hints) {
			return nil, ErrToolDisabled
		}
	}
	if onProgress != nil {
		token := fmt.Sprintf("cmcp-%d", u.progressSeq.Add(1))
		pc := &progressCall{f: onProgress}
		u.progress.Store(token, pc)
		defer u.progress.Delete(token)
		// Deferred after the Delete above, so it runs before it: once the
		// result is known, the notifications sent before it are delivered.
		defer pc.drain()
		c := *params
		c.Meta = make(mcp.Meta, len(params.Meta)+1)
		for k, v := range params.Meta {
			c.Meta[k] = v
		}
		c.SetProgressToken(token)
		params = &c
	}
	res, err := cs.CallTool(ctx, params)
	if err != nil {
		u.reportCallError(ctx, cs, err)
		if isTransportError(ctx, err) {
			return nil, fmt.Errorf("%w: %w", ErrCallFailed, err)
		}
		return nil, err
	}
	u.markSuccess()
	if pol.redactor != nil {
		pol.redactor.result(res)
	}
	return res, nil
}

// Health returns the health of one server.
func (p *Pool) Health(serverID int64) (Health, bool) {
	u, err := p.get(serverID)
	if err != nil {
		return Health{}, false
	}
	return u.health(), true
}

// HealthAll returns the health of every server, keyed by server ID.
func (p *Pool) HealthAll() map[int64]Health {
	p.mu.Lock()
	ups := make([]*upstream, 0, len(p.ups))
	for _, u := range p.ups {
		ups = append(ups, u)
	}
	p.mu.Unlock()

	out := make(map[int64]Health, len(ups))
	for _, u := range ups {
		h := u.health()
		out[h.ServerID] = h
	}
	return out
}

// Summary counts servers per state.
func (p *Pool) Summary() map[State]int {
	out := map[State]int{}
	for _, h := range p.HealthAll() {
		out[h.State]++
	}
	return out
}

func cloneServer(sv *store.Server) *store.Server {
	c := *sv
	c.Rules = append([]store.Rule(nil), sv.Rules...)
	if sv.StaticHeaders != nil {
		c.StaticHeaders = make(map[string]string, len(sv.StaticHeaders))
		for k, v := range sv.StaticHeaders {
			c.StaticHeaders[k] = v
		}
	}
	return &c
}

// sameConfig reports whether two server configs would open the same
// session. Timestamps do not matter.
func sameConfig(a, b *store.Server) bool {
	ca, cb := *a, *b
	ca.CreatedAt, ca.UpdatedAt = time.Time{}, time.Time{}
	cb.CreatedAt, cb.UpdatedAt = time.Time{}, time.Time{}
	// The tool timeout is read per call; changing it must not restart the
	// session.
	ca.ToolTimeout, cb.ToolTimeout = 0, 0
	// The tool filter and the redaction settings are enforced from the
	// pool's policy, read per call, for the same reason.
	ca.ToolsAllow, cb.ToolsAllow = nil, nil
	ca.ToolsDeny, cb.ToolsDeny = nil, nil
	ca.Rules, cb.Rules = nil, nil
	ca.BlockKind, cb.BlockKind = "", ""
	ca.KindExcept, cb.KindExcept = nil, nil
	ca.RedactResults, cb.RedactResults = false, false
	ca.RedactKeys, cb.RedactKeys = nil, nil
	if len(ca.StaticHeaders) == 0 {
		ca.StaticHeaders = nil
	}
	if len(cb.StaticHeaders) == 0 {
		cb.StaticHeaders = nil
	}
	return reflect.DeepEqual(ca, cb)
}
