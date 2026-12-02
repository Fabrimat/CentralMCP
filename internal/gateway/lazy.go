package gateway

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// Names of the two tools a lazy namespace exposes. They contain no "__", so
// they can never clash with a mirrored "<server>__<tool>" name.
const (
	searchToolName = "search_tools"
	callToolName   = "call_tool"
)

const (
	defaultSearchLimit = 20
	maxSearchLimit     = 100
)

// toolEntry is a tool of the namespace's current tool table: the tool as it
// would be exposed, and the handler that forwards a call to its upstream.
type toolEntry struct {
	server string
	tool   *mcp.Tool
	h      mcp.ToolHandler
}

// warmIfCold connects the enabled members that have no cached tools yet, so
// a search or call right after connecting sees them. Members that are
// already cached are not touched, and the wait is bounded by ListTimeout.
func (ns *namespace) warmIfCold(ctx context.Context) {
	_, members, _, _ := ns.config()
	for _, m := range members {
		if _, ok := ns.g.pool.CachedTools(m.id); !ok && m.enabled {
			ns.warm(ctx)
			return
		}
	}
}

func (ns *namespace) setTable(t map[string]toolEntry) {
	ns.tableMu.Lock()
	ns.table = t
	ns.tableMu.Unlock()
}

func (ns *namespace) lookup(name string) (toolEntry, bool) {
	ns.tableMu.RLock()
	defer ns.tableMu.RUnlock()
	e, ok := ns.table[name]
	return e, ok
}

func (ns *namespace) snapshot() []toolEntry {
	ns.tableMu.RLock()
	defer ns.tableMu.RUnlock()
	out := make([]toolEntry, 0, len(ns.table))
	for _, e := range ns.table {
		out = append(out, e)
	}
	return out
}

func metaTools() (search, call *mcp.Tool) {
	search = &mcp.Tool{
		Name:        searchToolName,
		Description: "Search the tools available here by name, description or server name. Returns each match with its description and input schema; run a match with call_tool.",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"query": map[string]any{"type": "string", "description": "Words to look for, case-insensitive. Every word must match. Empty lists all tools."},
				"limit": map[string]any{"type": "integer", "minimum": 1, "maximum": maxSearchLimit, "description": "Maximum number of results (default 20, at most 100)."},
			},
			"required": []string{"query"},
		},
	}
	call = &mcp.Tool{
		Name:        callToolName,
		Description: "Call a tool found with search_tools, by its exact name.",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"name":      map[string]any{"type": "string", "description": "Exact tool name, as returned by search_tools."},
				"arguments": map[string]any{"type": "object", "description": "Arguments of the tool, following its input schema."},
			},
			"required": []string{"name"},
		},
	}
	return search, call
}

func toolError(format string, args ...any) *mcp.CallToolResult {
	return &mcp.CallToolResult{IsError: true, Content: []mcp.Content{&mcp.TextContent{Text: fmt.Sprintf(format, args...)}}}
}

// searchHandler answers search_tools from this namespace's tool table.
func (ns *namespace) searchHandler(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	var in struct {
		Query string `json:"query"`
		Limit int    `json:"limit"`
	}
	if len(req.Params.Arguments) > 0 {
		if err := json.Unmarshal(req.Params.Arguments, &in); err != nil {
			return toolError("invalid arguments: %v", err), nil
		}
	}
	ns.warmIfCold(ctx)
	limit := in.Limit
	switch {
	case limit <= 0:
		limit = defaultSearchLimit
	case limit > maxSearchLimit:
		limit = maxSearchLimit
	}
	terms := strings.Fields(strings.ToLower(in.Query))

	var found []toolEntry
	for _, e := range ns.snapshot() {
		hay := strings.ToLower(e.tool.Name + "\n" + e.tool.Description + "\n" + e.server)
		if all(terms, func(term string) bool { return strings.Contains(hay, term) }) {
			found = append(found, e)
		}
	}
	slices.SortFunc(found, func(a, b toolEntry) int { return cmp.Compare(a.tool.Name, b.tool.Name) })
	total := len(found)
	if len(found) > limit {
		found = found[:limit]
	}

	type match struct {
		Name        string `json:"name"`
		Description string `json:"description"`
		InputSchema any    `json:"inputSchema"`
	}
	out := struct {
		Tools []match `json:"tools"`
		Total int     `json:"total"`
	}{Tools: make([]match, 0, len(found)), Total: total}
	for _, e := range found {
		out.Tools = append(out.Tools, match{Name: e.tool.Name, Description: e.tool.Description, InputSchema: e.tool.InputSchema})
	}
	text, err := json.Marshal(out)
	if err != nil {
		return toolError("cannot encode the result: %v", err), nil
	}
	return &mcp.CallToolResult{
		Content:           []mcp.Content{&mcp.TextContent{Text: string(text)}},
		StructuredContent: out,
	}, nil
}

func all(terms []string, f func(string) bool) bool {
	for _, t := range terms {
		if !f(t) {
			return false
		}
	}
	return true
}

// callToolHandler runs call_tool. The name is resolved only through this
// namespace's own tool table, the one reconcile builds from its members, and
// the call goes through the entry's handler: the name is never split to
// reach a server directly, which would bypass the namespace's membership.
func (ns *namespace) callToolHandler(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	var in struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
	}
	if len(req.Params.Arguments) > 0 {
		if err := json.Unmarshal(req.Params.Arguments, &in); err != nil {
			return toolError("invalid arguments: %v", err), nil
		}
	}
	if len(in.Arguments) > 0 && string(in.Arguments) != "null" && !strings.HasPrefix(strings.TrimSpace(string(in.Arguments)), "{") {
		return toolError("arguments must be an object"), nil
	}
	ns.warmIfCold(ctx)
	entry, ok := ns.lookup(in.Name)
	if !ok {
		start := time.Now()
		if res, server, tool, outcome := ns.unavailableByName(in.Name); res != nil {
			ns.observe(ctx, 0, server, tool, start, outcome)
			return res, nil
		}
		return toolError("tool %q is not in this namespace; use %s to list the tools available", in.Name, searchToolName), nil
	}
	// The client's progress token (in the meta of the call_tool request)
	// goes along, so the real call's progress reaches it.
	params := &mcp.CallToolParamsRaw{Name: in.Name, Meta: req.Params.Meta}
	if len(in.Arguments) > 0 && string(in.Arguments) != "null" {
		params.Arguments = in.Arguments
	}
	return entry.h(ctx, &mcp.CallToolRequest{Session: req.Session, Params: params})
}
