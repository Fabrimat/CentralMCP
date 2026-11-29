package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/Fabrimat/CentralMCP/internal/upstream"
)

// ToolSeparator joins a server name and a tool name in exposed tool names.
const ToolSeparator = "__"

type member struct {
	id   int64
	name string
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

	recMu sync.Mutex // serialises reconcile; guards tools
	tools map[string]registered
}

func (g *Gateway) newNamespace(id int64) *namespace {
	ctx, cancel := context.WithCancel(context.Background())
	ns := &namespace{
		g:      g,
		id:     id,
		ctx:    ctx,
		cancel: cancel,
		dirty:  make(chan struct{}, 1),
		done:   make(chan struct{}),
		tools:  map[string]registered{},
	}
	ns.server = mcp.NewServer(&mcp.Implementation{Name: "centralmcp", Version: g.opts.Version},
		&mcp.ServerOptions{
			// Advertised explicitly: the tool set starts empty because
			// upstream sessions are lazy, and clients only subscribe to
			// list changes when the capability is present.
			Capabilities: &mcp.ServerCapabilities{Tools: &mcp.ToolCapabilities{ListChanged: true}},
		})
	ns.server.AddReceivingMiddleware(ns.warmBeforeList)
	ns.handler = mcp.NewStreamableHTTPHandler(
		func(*http.Request) *mcp.Server { return ns.server },
		&mcp.StreamableHTTPOptions{SessionTimeout: g.opts.SessionTimeout},
	)
	go ns.worker()
	return ns
}

func (ns *namespace) setConfig(slug string, members []member) {
	ns.cfgMu.Lock()
	ns.slug, ns.members = slug, members
	ns.cfgMu.Unlock()
}

func (ns *namespace) config() (string, []member) {
	ns.cfgMu.Lock()
	defer ns.cfgMu.Unlock()
	return ns.slug, ns.members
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
		case "tools/list":
			ns.warm(ctx)
		case "tools/call":
			if res := ns.unavailableTool(req); res != nil {
				return res, nil
			}
		}
		return next(ctx, method, req)
	}
}

// unavailableTool answers a call to "<server>__<tool>" whose server is a
// member but currently has no tools registered (it is down, disabled or
// not authorized). Clients that ignore list-changed get a clear tool error
// instead of "unknown tool".
func (ns *namespace) unavailableTool(req mcp.Request) *mcp.CallToolResult {
	call, ok := req.(*mcp.CallToolRequest)
	if !ok || call.Params == nil {
		return nil
	}
	name := call.Params.Name
	ns.recMu.Lock()
	_, registeredNow := ns.tools[name]
	ns.recMu.Unlock()
	if registeredNow {
		return nil
	}
	serverName, _, ok := strings.Cut(name, ToolSeparator)
	if !ok {
		return nil
	}
	_, members := ns.config()
	for _, m := range members {
		if m.name != serverName {
			continue
		}
		reason := "unavailable"
		if h, ok := ns.g.pool.Health(m.id); ok {
			if h.State == upstream.StateOK {
				return nil // healthy: the tool really does not exist
			}
			reason = string(h.State)
		}
		return &mcp.CallToolResult{
			IsError: true,
			Content: []mcp.Content{&mcp.TextContent{
				Text: fmt.Sprintf("upstream server %q is %s; its tools are not available right now", serverName, reason),
			}},
		}
	}
	return nil
}

func (ns *namespace) warm(ctx context.Context) {
	_, members := ns.config()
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

// reconcile makes the server's tools match the cached tools of the healthy
// members. Only differences are applied, so a steady state sends no
// list-changed notifications.
func (ns *namespace) reconcile() {
	ns.recMu.Lock()
	defer ns.recMu.Unlock()
	if ns.ctx.Err() != nil {
		return
	}

	_, members := ns.config()
	type want struct {
		tool        *mcp.Tool
		serverID    int64
		origName    string
		fingerprint string
	}
	desired := map[string]want{}
	for _, m := range members {
		tools, ok := ns.g.pool.CachedTools(m.id)
		if !ok {
			continue
		}
		for _, t := range tools {
			exposed := *t // copy: the pool's tools are shared
			exposed.Name = m.name + ToolSeparator + t.Name
			fp, err := json.Marshal(&exposed)
			if err != nil {
				ns.g.log.Warn("skipping tool", "tool", exposed.Name, "err", err)
				continue
			}
			desired[exposed.Name] = want{&exposed, m.id, t.Name, string(fp)}
		}
	}

	var stale []string
	for name := range ns.tools {
		if _, ok := desired[name]; !ok {
			stale = append(stale, name)
		}
	}
	if len(stale) > 0 {
		ns.server.RemoveTools(stale...)
		for _, name := range stale {
			delete(ns.tools, name)
		}
	}
	for name, w := range desired {
		if cur, ok := ns.tools[name]; ok && cur.fingerprint == w.fingerprint && cur.serverID == w.serverID {
			continue
		}
		if err := addTool(ns.server, w.tool, ns.callHandler(w.serverID, w.origName)); err != nil {
			ns.g.log.Warn("skipping invalid upstream tool", "tool", name, "err", err)
			if _, ok := ns.tools[name]; ok {
				ns.server.RemoveTools(name)
				delete(ns.tools, name)
			}
			continue
		}
		ns.tools[name] = registered{serverID: w.serverID, fingerprint: w.fingerprint}
	}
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

// callHandler forwards a call to the upstream tool, without retrying.
func (ns *namespace) callHandler(serverID int64, toolName string) mcp.ToolHandler {
	return func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		params := &mcp.CallToolParams{Name: toolName}
		if len(req.Params.Arguments) > 0 {
			params.Arguments = json.RawMessage(req.Params.Arguments)
		}
		res, err := ns.g.pool.CallTool(ctx, serverID, params)
		if err == nil {
			return res, nil
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		var rpcErr *jsonrpc.Error
		if !unreachable(err) && errors.As(err, &rpcErr) {
			// The upstream's own JSON-RPC error: pass its code and message
			// on, rebuilt so no SDK or transport detail leaks with it.
			return nil, &jsonrpc.Error{Code: rpcErr.Code, Message: upstream.RedactURLs(rpcErr.Message)}
		}
		// The upstream is unreachable: answer as a tool error so the model
		// sees why, without leaking URLs. The call is not retried.
		return &mcp.CallToolResult{
			IsError: true,
			Content: []mcp.Content{&mcp.TextContent{
				Text: "upstream server unavailable: " + upstream.RedactURLs(err.Error()),
			}},
		}, nil
	}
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
