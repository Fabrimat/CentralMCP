package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/Fabrimat/CentralMCP/internal/store"
	"github.com/Fabrimat/CentralMCP/internal/upstream"
)

// ToolSeparator joins a server name and a tool name in exposed tool names.
const ToolSeparator = "__"

type member struct {
	id      int64
	name    string
	url     string
	enabled bool
	// toolTimeout is the per-call timeout, 0 for none.
	toolTimeout time.Duration
	// access is the server's tool filter and access rules, over upstream
	// names.
	access *store.Access
}

// exposes reports whether the tool filter and the access rules let the
// upstream tool through. Rules with conditions do not hide a tool; they
// are checked per call.
func (m member) exposes(tool string) bool { return m.access.ToolExposed(tool) }

// offers is exposes plus the kind switch, which needs the tool's
// annotations: it decides what reconcile lists.
func (m member) offers(t *mcp.Tool) bool {
	return m.access.ToolExposed(t.Name) && m.access.KindAllows(t.Name, upstream.Hints(t))
}

// registered is a tool currently exposed on the namespace server.
type registered struct {
	serverID    int64
	fingerprint string
}

// namespace is the MCP server of one namespace.
type namespace struct {
	g       *Gateway
	id      int64
	server  *mcp.Server
	handler http.Handler

	ctx    context.Context
	cancel context.CancelFunc
	dirty  chan struct{} // size 1: tools need reconciling
	done   chan struct{}

	cfgMu   sync.Mutex
	slug    string
	members []member
	keep    bool // keep listing the tools of unavailable members
	lazy    bool // expose search_tools and call_tool instead of every tool
	// instructions is the namespace description, served as the MCP
	// instructions to sessions that initialize from now on.
	instructions string

	// table is the namespace's current tool table, "<server>__<tool>" to
	// entry, kept in lazy mode only (see lazy.go).
	tableMu sync.RWMutex
	table   map[string]toolEntry

	recMu sync.Mutex            // serialises reconcile; guards items and owners
	items map[string]registered // "kind:name" -> registered
	// owners maps each exposed resource URI to its server, so reads of a
	// listed resource go to its owner and never to another member's
	// template that happens to match.
	owners map[string]int64
}

func (g *Gateway) newNamespace(id int64, instructions string) *namespace {
	ctx, cancel := context.WithCancel(context.Background())
	ns := &namespace{
		g:      g,
		id:     id,
		ctx:    ctx,
		cancel: cancel,
		dirty:  make(chan struct{}, 1),
		done:   make(chan struct{}),
		items:  map[string]registered{},
		owners: map[string]int64{},

		instructions: instructions,
	}
	ns.server = mcp.NewServer(&mcp.Implementation{Name: "centralmcp", Version: g.opts.Version},
		&mcp.ServerOptions{
			Instructions: instructions,
			// Advertised explicitly: the tool set starts empty and fills
			// as upstream sessions come up, and clients only subscribe to
			// list changes when the capability is present.
			Capabilities: &mcp.ServerCapabilities{
				Tools:     &mcp.ToolCapabilities{ListChanged: true},
				Prompts:   &mcp.PromptCapabilities{ListChanged: true},
				Resources: &mcp.ResourceCapabilities{ListChanged: true},
			},
		})
	ns.server.AddReceivingMiddleware(ns.warmBeforeList, ns.currentInstructions)
	ns.handler = mcp.NewStreamableHTTPHandler(
		func(*http.Request) *mcp.Server { return ns.server },
		&mcp.StreamableHTTPOptions{SessionTimeout: g.opts.SessionTimeout},
	)
	go ns.worker()
	return ns
}

func (ns *namespace) setConfig(slug string, members []member, keep, lazy bool) {
	ns.cfgMu.Lock()
	ns.slug, ns.members, ns.keep, ns.lazy = slug, members, keep, lazy
	ns.cfgMu.Unlock()
}

// setInstructions changes the instructions for sessions that initialize
// from now on. The SDK reads ServerOptions.Instructions when the server is
// built and offers no way to change it, so currentInstructions replaces the
// text in each initialize answer instead of rebuilding the server (which
// would orphan its open sessions and their tool list updates). Open
// sessions keep the text they were given.
func (ns *namespace) setInstructions(text string) {
	ns.cfgMu.Lock()
	ns.instructions = text
	ns.cfgMu.Unlock()
}

func (ns *namespace) getInstructions() string {
	ns.cfgMu.Lock()
	defer ns.cfgMu.Unlock()
	return ns.instructions
}

// currentInstructions puts the namespace's current description into the
// initialize and discover answers.
func (ns *namespace) currentInstructions(next mcp.MethodHandler) mcp.MethodHandler {
	return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
		res, err := next(ctx, method, req)
		if err != nil {
			return res, err
		}
		switch r := res.(type) {
		case *mcp.InitializeResult:
			r.Instructions = ns.getInstructions()
		case *mcp.DiscoverResult:
			r.Instructions = ns.getInstructions()
		}
		return res, nil
	}
}

func (ns *namespace) config() (slug string, members []member, keep, lazy bool) {
	ns.cfgMu.Lock()
	defer ns.cfgMu.Unlock()
	return ns.slug, ns.members, ns.keep, ns.lazy
}

func (ns *namespace) markDirty() {
	select {
	case ns.dirty <- struct{}{}:
	default:
	}
}

func (ns *namespace) worker() {
	defer close(ns.done)
	for {
		select {
		case <-ns.ctx.Done():
			return
		case <-ns.dirty:
			ns.reconcile()
		}
	}
}

func (ns *namespace) close() {
	ns.cancel()
	<-ns.done
	for ss := range ns.server.Sessions() {
		_ = ss.Close()
	}
}

// warmBeforeList makes tools/list connect the namespace's servers that have
// no session yet, each for at most ListTimeout, so the first list a client
// gets is complete when the upstreams are healthy.
func (ns *namespace) warmBeforeList(next mcp.MethodHandler) mcp.MethodHandler {
	return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
		switch method {
		case "tools/list", "prompts/list", "resources/list", "resources/templates/list":
			ns.warm(ctx)
		case "tools/call":
			start := time.Now()
			if res, server, tool, outcome := ns.unavailableTool(req); res != nil {
				ns.observe(ctx, 0, server, tool, start, outcome)
				return res, nil
			}
		case "resources/read":
			if r, ok := req.(*mcp.ReadResourceRequest); ok && r.Params != nil {
				ns.recMu.Lock()
				owner, listed := ns.owners[r.Params.URI]
				ns.recMu.Unlock()
				if listed {
					return ns.resourceHandler(owner)(ctx, r)
				}
			}
		}
		return next(ctx, method, req)
	}
}

// unavailableTool answers a call to "<server>__<tool>" whose server is a
// member but currently has no tools registered (it is down, disabled or
// not authorized). Clients that ignore list-changed get a clear tool error
// instead of "unknown tool".
func (ns *namespace) unavailableTool(req mcp.Request) (res *mcp.CallToolResult, server, tool string, outcome Outcome) {
	call, ok := req.(*mcp.CallToolRequest)
	if !ok || call.Params == nil {
		return nil, "", "", ""
	}
	name := call.Params.Name
	ns.recMu.Lock()
	_, registeredNow := ns.items["tool:"+name]
	ns.recMu.Unlock()
	if registeredNow {
		return nil, "", "", ""
	}
	return ns.unavailableByName(name)
}

// disabledResult is the tool error for a tool the server's tool filter
// hides. It names the tool the caller asked for and nothing else.
func disabledResult(serverName, tool string) *mcp.CallToolResult {
	return toolError("tool %q of server %q is disabled by the gateway's configuration", tool, serverName)
}

// blockedResult is the tool error for a call an access rule refuses. It
// names the rule, so the caller can tell which action is blocked and stop
// retrying it, and carries no upstream text.
func blockedResult(serverName, tool string, r *store.Rule) *mcp.CallToolResult {
	return toolError("this call to tool %q of server %q is blocked by the gateway's %s; other calls to the tool may still work", tool, serverName, r.Describe())
}

// unavailableByName is the part of unavailableTool that needs no request:
// the tool error for a name of a member server that is not available, or nil,
// with the server, the tool and the outcome to report.
func (ns *namespace) unavailableByName(name string) (res *mcp.CallToolResult, server, tool string, outcome Outcome) {
	serverName, tool, ok := strings.Cut(name, ToolSeparator)
	if !ok {
		return nil, "", "", ""
	}
	_, members, _, _ := ns.config()
	for _, m := range members {
		if m.name != serverName {
			continue
		}
		if !m.exposes(tool) {
			return disabledResult(serverName, tool), serverName, tool, OutcomeDisabled
		}
		reason := "unavailable"
		if h, ok := ns.g.pool.Health(m.id); ok {
			if h.State == upstream.StateOK {
				return nil, "", "", "" // healthy: the tool really does not exist
			}
			reason = string(h.State)
		}
		return &mcp.CallToolResult{
			IsError: true,
			Content: []mcp.Content{&mcp.TextContent{
				Text: fmt.Sprintf("upstream server %q is %s; its tools are not available right now", serverName, reason),
			}},
		}, serverName, tool, OutcomeUnavailable
	}
	return nil, "", "", ""
}

func (ns *namespace) warm(ctx context.Context) {
	_, members, _, _ := ns.config()
	ctx, cancel := context.WithTimeout(ctx, ns.g.opts.ListTimeout)
	defer cancel()
	var wg sync.WaitGroup
	for _, m := range members {
		wg.Go(func() {
			if _, err := ns.g.pool.Tools(ctx, m.id); err != nil {
				ns.g.log.Debug("skipping unavailable server", "server", m.name, "err", err)
			}
		})
	}
	wg.Wait()
	ns.reconcile()
}

// reconcile makes the server's tools, prompts, resources and resource
// templates match the cached lists of the healthy members (and, for a
// namespace that keeps them, the last-known-good tools of unavailable ones). Only
// differences are applied, so a steady state sends no list-changed
// notifications. Tools and prompts are renamed "<server>__<name>";
// resources and templates keep their URIs, and on a clash the member whose
// name sorts first wins.
func (ns *namespace) reconcile() {
	ns.recMu.Lock()
	defer ns.recMu.Unlock()
	if ns.ctx.Err() != nil {
		return
	}

	_, members, keep, lazy := ns.config()
	type want struct {
		kind, name  string
		serverID    int64
		fingerprint string
		add         func() error
	}
	desired := map[string]want{}
	put := func(w want, v any) {
		k := w.kind + ":" + w.name
		if _, taken := desired[k]; taken {
			ns.g.log.Info("skipping duplicate upstream "+w.kind, "name", w.name)
			return
		}
		fp, err := json.Marshal(v)
		if err != nil {
			ns.g.log.Warn("skipping upstream "+w.kind, "name", w.name, "err", err)
			return
		}
		w.fingerprint = digest(string(fp))
		desired[k] = w
	}
	table := map[string]toolEntry{}
	for _, m := range members {
		tools, ok := ns.g.pool.CachedTools(m.id)
		if !ok && keep && m.enabled {
			// Not healthy: keep offering what it last listed, so clients
			// do not silently lose tools. The handler says why a call fails.
			tools, ok = ns.g.cats.tools(m.id, m.url)
		}
		for _, t := range tools {
			if !m.offers(t) {
				continue
			}
			exposed := *t // copy: the pool's values are shared
			exposed.Name = m.name + ToolSeparator + t.Name
			h := ns.callHandler(m.id, t.Name)
			if _, dup := table[exposed.Name]; !dup {
				table[exposed.Name] = toolEntry{server: m.name, tool: &exposed, h: h}
			}
			put(want{kind: "tool", name: exposed.Name, serverID: m.id,
				add: func() error { return addTool(ns.server, &exposed, h) }}, &exposed)
		}
		cat, _ := ns.g.pool.CachedCatalog(m.id)
		for _, pr := range cat.Prompts {
			if !m.access.PromptExposed(pr.Name) {
				continue
			}
			exposed := *pr
			exposed.Name = m.name + ToolSeparator + pr.Name
			h := ns.promptHandler(m.id, pr.Name)
			put(want{kind: "prompt", name: exposed.Name, serverID: m.id,
				add: func() error { return safely(func() { ns.server.AddPrompt(&exposed, h) }) }}, &exposed)
		}
		for _, r := range cat.Resources {
			if !m.access.ResourceExposed(r.URI) {
				continue
			}
			exposed := *r
			h := ns.resourceHandler(m.id)
			put(want{kind: "resource", name: exposed.URI, serverID: m.id,
				add: func() error { return safely(func() { ns.server.AddResource(&exposed, h) }) }}, &exposed)
		}
		for _, tpl := range cat.Templates {
			if !m.access.ResourceExposed(tpl.URITemplate) {
				continue
			}
			// Two members' templates whose literal prefixes (the text
			// before the first expression) overlap could both match one
			// URI: the first member keeps it.
			prefix, _, _ := strings.Cut(tpl.URITemplate, "{")
			clash := ""
			for _, w := range desired {
				if w.kind != "template" || w.serverID == m.id {
					continue
				}
				other, _, _ := strings.Cut(w.name, "{")
				if strings.HasPrefix(prefix, other) || strings.HasPrefix(other, prefix) {
					clash = w.name
					break
				}
			}
			if clash != "" {
				ns.g.log.Info("skipping upstream template that overlaps another member's", "template", tpl.URITemplate, "other", clash)
				continue
			}
			exposed := *tpl
			h := ns.resourceHandler(m.id)
			put(want{kind: "template", name: exposed.URITemplate, serverID: m.id,
				add: func() error { return safely(func() { ns.server.AddResourceTemplate(&exposed, h) }) }}, &exposed)
		}
	}

	// A lazy namespace keeps the full tool table in memory but registers
	// only the two meta tools; the table is set before they can be called.
	if lazy {
		for key, w := range desired {
			if w.kind == "tool" {
				delete(desired, key)
			}
		}
		search, call := metaTools()
		put(want{kind: "tool", name: search.Name,
			add: func() error { return addTool(ns.server, search, ns.searchHandler) }}, search)
		put(want{kind: "tool", name: call.Name,
			add: func() error { return addTool(ns.server, call, ns.callToolHandler) }}, call)
		ns.setTable(table)
	} else {
		ns.setTable(nil)
	}

	remove := func(key string) {
		kind, name, _ := strings.Cut(key, ":")
		switch kind {
		case "tool":
			ns.server.RemoveTools(name)
		case "prompt":
			ns.server.RemovePrompts(name)
		case "resource":
			ns.server.RemoveResources(name)
		case "template":
			ns.server.RemoveResourceTemplates(name)
		}
		delete(ns.items, key)
	}
	for key := range ns.items {
		if _, ok := desired[key]; !ok {
			remove(key)
		}
	}
	clear(ns.owners)
	for key, w := range desired {
		if w.kind == "resource" {
			ns.owners[w.name] = w.serverID
		}
		if cur, ok := ns.items[key]; ok && cur.fingerprint == w.fingerprint && cur.serverID == w.serverID {
			continue
		}
		if err := w.add(); err != nil {
			ns.g.log.Warn("skipping invalid upstream "+w.kind, "name", w.name, "err", err)
			if _, ok := ns.items[key]; ok {
				remove(key)
			}
			continue
		}
		ns.items[key] = registered{serverID: w.serverID, fingerprint: w.fingerprint}
	}
}

// safely turns an SDK panic on malformed upstream data into an error.
func safely(f func()) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("%v", r)
		}
	}()
	f()
	return nil
}

// promptHandler forwards prompts/get to the upstream prompt.
func (ns *namespace) promptHandler(serverID int64, name string) mcp.PromptHandler {
	return func(ctx context.Context, req *mcp.GetPromptRequest) (*mcp.GetPromptResult, error) {
		res, err := ns.g.pool.GetPrompt(upstream.WithNamespace(ctx, ns.id), serverID, &mcp.GetPromptParams{Name: name, Arguments: req.Params.Arguments})
		return res, upstreamError(ctx, err)
	}
}

// resourceHandler forwards resources/read, for a resource or a template,
// to the server that listed it.
func (ns *namespace) resourceHandler(serverID int64) mcp.ResourceHandler {
	return func(ctx context.Context, req *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
		res, err := ns.g.pool.ReadResource(upstream.WithNamespace(ctx, ns.id), serverID, &mcp.ReadResourceParams{URI: req.Params.URI})
		return res, upstreamError(ctx, err)
	}
}

// upstreamError turns a forwarding error into what the client gets: the
// upstream's own JSON-RPC error (code and redacted message), or an internal
// error saying the upstream is unavailable.
func upstreamError(ctx context.Context, err error) error {
	if err == nil {
		return nil
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	switch {
	case errors.Is(err, upstream.ErrPromptBlocked):
		return &jsonrpc.Error{Code: jsonrpc.CodeInvalidParams, Message: "this prompt is blocked by the gateway's configuration"}
	case errors.Is(err, upstream.ErrResourceBlocked):
		return &jsonrpc.Error{Code: jsonrpc.CodeInvalidParams, Message: "this resource is blocked by the gateway's configuration"}
	}
	var rpcErr *jsonrpc.Error
	if !unreachable(err) && errors.As(err, &rpcErr) {
		return &jsonrpc.Error{Code: rpcErr.Code, Message: upstream.RedactURLs(rpcErr.Message)}
	}
	return &jsonrpc.Error{Code: jsonrpc.CodeInternalError, Message: "upstream server unavailable: " + upstream.RedactURLs(err.Error())}
}

// addTool registers a tool, turning the SDK's panics on malformed schemas
// into an error: upstream data must not crash the gateway.
func addTool(s *mcp.Server, t *mcp.Tool, h mcp.ToolHandler) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("%v", r)
		}
	}()
	s.AddTool(t, h)
	return nil
}

// callHandler forwards a call to the upstream tool, without retrying. Every
// call through it is reported once to Options.OnCall.
func (ns *namespace) callHandler(serverID int64, toolName string) mcp.ToolHandler {
	h := ns.forward(serverID, toolName)
	return func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		start := time.Now()
		res, outcome, err := h(ctx, req)
		if ns.g.opts.OnCall != nil {
			name := ""
			if m, ok := ns.member(serverID); ok {
				name = m.name
			}
			ns.observe(ctx, serverID, name, toolName, start, outcome)
		}
		return res, err
	}
}

// forward is callHandler without the reporting: it returns the outcome of
// the call along with its answer.
func (ns *namespace) forward(serverID int64, toolName string) func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, Outcome, error) {
	return func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, Outcome, error) {
		// A tool kept from the last-known-good list of a server that is
		// having an outage: say so, without calling the pool. A healthy or
		// not yet connected server gets the call as usual, so the same
		// registration serves both and flapping causes no list changes.
		if _, _, keep, _ := ns.config(); keep {
			if h, ok := ns.g.pool.Health(serverID); ok && inOutage(h.State) {
				return outageResult(h), OutcomeUnavailable, nil
			}
		}
		// A registration that outlived a filter change: check the filter
		// as it is now, not as it was when the tool was registered.
		if m, ok := ns.member(serverID); ok && !m.exposes(toolName) {
			return disabledResult(m.name, toolName), OutcomeDisabled, nil
		}
		params := &mcp.CallToolParams{Name: toolName}
		if len(req.Params.Arguments) > 0 {
			params.Arguments = json.RawMessage(req.Params.Arguments)
		}
		res, timedOut, err := ns.callUpstream(ctx, req, serverID, params)
		if err == nil {
			return res, resultOutcome(res), nil
		}
		if timedOut != nil {
			return timedOut, OutcomeTimeout, nil
		}
		if ctx.Err() != nil {
			return nil, OutcomeCanceled, ctx.Err()
		}
		if errors.Is(err, upstream.ErrToolDisabled) {
			name, _ := ns.member(serverID)
			return disabledResult(name.name, toolName), OutcomeDisabled, nil
		}
		var blocked *upstream.BlockedError
		if errors.As(err, &blocked) {
			name, _ := ns.member(serverID)
			return blockedResult(name.name, toolName, &blocked.Rule), OutcomeBlocked, nil
		}
		var rpcErr *jsonrpc.Error
		if !unreachable(err) && errors.As(err, &rpcErr) {
			// The upstream's own JSON-RPC error: pass its code and message
			// on, rebuilt so no SDK or transport detail leaks with it.
			return nil, OutcomeError, &jsonrpc.Error{Code: rpcErr.Code, Message: upstream.RedactURLs(rpcErr.Message)}
		}
		// The upstream is unreachable: answer as a tool error so the model
		// sees why, without leaking URLs. The call is not retried.
		return &mcp.CallToolResult{
			IsError: true,
			Content: []mcp.Content{&mcp.TextContent{
				Text: "upstream server unavailable: " + upstream.RedactURLs(err.Error()),
			}},
		}, OutcomeUnavailable, nil
	}
}

// member returns the current configuration of a member server.
func (ns *namespace) member(serverID int64) (member, bool) {
	_, members, _, _ := ns.config()
	for _, m := range members {
		if m.id == serverID {
			return m, true
		}
	}
	return member{}, false
}

// callUpstream makes one tool call on the pool. It applies the server's
// tool timeout, read now rather than when the tool was registered so an
// edit takes effect at once: the time starts again at every progress
// notification the upstream sends for this call. When the client asked for
// progress (its request has a progress token), the notifications are
// relayed to it under its own token. On a timeout it returns the tool error
// to answer with; the call is not retried. A result that arrived always wins
// over a timeout that fired at the same moment.
func (ns *namespace) callUpstream(ctx context.Context, req *mcp.CallToolRequest, serverID int64, params *mcp.CallToolParams) (res, timedOut *mcp.CallToolResult, err error) {
	// The pool applies this namespace's access rules.
	ctx = upstream.WithNamespace(ctx, ns.id)
	m, _ := ns.member(serverID)
	timeout := m.toolTimeout
	var clientToken any
	if req.Params != nil {
		clientToken = req.Params.GetProgressToken()
	}
	relay := clientToken != nil && req.Session != nil
	if timeout <= 0 && !relay {
		res, err = ns.g.pool.CallTool(ctx, serverID, params)
		return res, nil, err
	}

	cctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	var fired atomic.Bool
	var timer *time.Timer
	if timeout > 0 {
		timer = time.AfterFunc(timeout, func() {
			fired.Store(true)
			cancel(upstream.ErrCallTimeout)
		})
		defer timer.Stop()
	}

	// Notifications are sent to the client in order from a goroutine of
	// their own, so a slow client cannot stall the upstream connection.
	// Progress is lossy by nature: when the queue is full one is dropped.
	// The queue channel is never closed (the SDK may still call onProgress
	// from its own goroutine after the call returned); the relay stops on
	// done instead, after sending what is queued, and later notifications
	// are dropped.
	var queue chan *mcp.ProgressNotificationParams
	var relayed sync.WaitGroup
	done := make(chan struct{})
	if relay {
		queue = make(chan *mcp.ProgressNotificationParams, 32)
		send := func(p *mcp.ProgressNotificationParams) {
			out := *p
			out.ProgressToken = clientToken
			out.Meta = nil
			if err := req.Session.NotifyProgress(ctx, &out); err != nil {
				ns.g.log.Debug("could not relay a progress notification", "err", err)
			}
		}
		relayed.Go(func() {
			for {
				select {
				case p := <-queue:
					send(p)
				case <-done:
					for {
						select {
						case p := <-queue:
							send(p)
						default:
							return
						}
					}
				}
			}
		})
	}
	onProgress := func(p *mcp.ProgressNotificationParams) {
		if timer != nil {
			timer.Reset(timeout)
		}
		if queue == nil {
			return
		}
		select {
		case <-done:
			return
		default:
		}
		select {
		case queue <- p:
		default:
		}
	}
	res, err = ns.g.pool.CallToolProgress(cctx, serverID, params, onProgress)
	// Notifications for a call must not follow its result: send what is
	// queued, then answer.
	close(done)
	relayed.Wait()
	if err == nil {
		return res, nil, nil
	}
	if fired.Load() && ctx.Err() == nil {
		secs := int(timeout / time.Second)
		return nil, toolError("upstream server %s did not answer within %d s", m.name, secs), err
	}
	return nil, nil, err
}

// unreachable reports whether a call failed because the upstream could not
// be reached, as opposed to the upstream answering with an error.
func unreachable(err error) bool {
	for _, target := range []error{
		upstream.ErrCallFailed, upstream.ErrUnavailable, upstream.ErrDisabled,
		upstream.ErrNeedsAuth, upstream.ErrClosed, upstream.ErrUnknownServer,
	} {
		if errors.Is(err, target) {
			return true
		}
	}
	return false
}

func inOutage(s upstream.State) bool {
	return s == upstream.StateDegraded || s == upstream.StateDown || s == upstream.StateNeedsAuth
}

// outageResult is the tool error for a call to a server in an outage. The
// error text is already redacted by the pool.
func outageResult(h upstream.Health) *mcp.CallToolResult {
	text := fmt.Sprintf("upstream server %s is %s since %s", h.Name, h.State, h.OutageSince().UTC().Format(time.RFC3339))
	if h.LastError != "" {
		msg := upstream.RedactURLs(h.LastError)
		if r := []rune(msg); len(r) > 300 {
			msg = string(r[:300]) + "..."
		}
		text += ": " + msg
	}
	return &mcp.CallToolResult{IsError: true, Content: []mcp.Content{&mcp.TextContent{Text: text}}}
}
