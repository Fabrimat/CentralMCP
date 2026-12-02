package control

import (
	"context"
	"encoding/json"
	"errors"
	"sort"
	"strings"
	"unicode"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/Fabrimat/CentralMCP/internal/store"
	"github.com/Fabrimat/CentralMCP/internal/upstream"
)

// RuleInput is a new access rule.
type RuleInput struct {
	Target     store.RuleTarget
	Pattern    string
	Conditions []store.Condition
	Note       string
}

// ListRules returns a server's access rules.
func (s *Service) ListRules(ctx context.Context, serverID int64) ([]store.Rule, error) {
	if _, err := s.Store.GetServer(ctx, serverID); err != nil {
		return nil, fromStore(err)
	}
	rules, err := s.Store.ListRules(ctx, serverID)
	if err != nil {
		return nil, fromStore(err)
	}
	return rules, nil
}

// AddRule stores a new access rule for a server and applies it.
func (s *Service) AddRule(ctx context.Context, serverID int64, in RuleInput) (*store.Rule, error) {
	if _, err := s.Store.GetServer(ctx, serverID); err != nil {
		return nil, fromStore(err)
	}
	if in.Target == "" {
		in.Target = store.RuleTool
	}
	r := &store.Rule{ServerID: serverID, Target: in.Target, Pattern: strings.TrimSpace(in.Pattern),
		Conditions: in.Conditions, Note: strings.TrimSpace(in.Note)}
	if err := s.Store.CreateRule(ctx, r); err != nil {
		return nil, fromStore(err)
	}
	s.log().Info("access rule added", "server_id", serverID, "rule", r.Describe())
	return r, s.reload(ctx)
}

// RemoveRule removes one access rule of a server and applies the change.
func (s *Service) RemoveRule(ctx context.Context, serverID, ruleID int64) error {
	r, err := s.Store.GetRule(ctx, ruleID)
	if err != nil {
		return fromStore(err)
	}
	if r.ServerID != serverID {
		return fromStore(store.ErrNotFound)
	}
	if err := s.Store.DeleteRule(ctx, ruleID); err != nil {
		return fromStore(err)
	}
	s.log().Info("access rule removed", "server_id", serverID, "rule", r.Describe())
	return s.reload(ctx)
}

// ToolPattern is the rule pattern that blocks one tool by name. Characters
// a pattern cannot hold (whitespace, control characters, brackets and
// backslashes) become '?', so the pattern may cover a little more than the
// one tool, never less.
func ToolPattern(name string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) || unicode.IsControl(r) || r == '[' || r == ']' || r == '\\' {
			return '?'
		}
		return r
	}, name)
}

// SetToolBlocked blocks one tool of a server by name, with a rule without
// conditions, or lifts such rules for that name. Lifting removes only the
// rules made for exactly this tool: patterns covering more tools, and the
// server's tool filter, stay as they are.
func (s *Service) SetToolBlocked(ctx context.Context, serverID int64, tool string, blocked bool) error {
	if strings.TrimSpace(tool) == "" {
		return invalidf("tool name is required")
	}
	pattern := ToolPattern(tool)
	rules, err := s.ListRules(ctx, serverID)
	if err != nil {
		return err
	}
	var exact []store.Rule
	for _, r := range rules {
		if r.Target == store.RuleTool && r.Whole() && r.Pattern == pattern {
			exact = append(exact, r)
		}
	}
	if blocked {
		if len(exact) > 0 {
			return nil
		}
		_, err := s.AddRule(ctx, serverID, RuleInput{Target: store.RuleTool, Pattern: pattern})
		return err
	}
	for _, r := range exact {
		if err := s.RemoveRule(ctx, serverID, r.ID); err != nil {
			return err
		}
	}
	return nil
}

// ToolStatus is one tool of a server as the admin sees it: whether callers
// get it and, if not, why.
type ToolStatus struct {
	Name        string
	Description string
	// Exposed: listed and callable, possibly with some calls refused by
	// rules with conditions (Rules).
	Exposed bool
	// BlockedByRule: a rule made for exactly this tool hides it, so the
	// per-tool switch can lift it.
	BlockedByRule bool
	// Reason says what hides the tool when it is not exposed.
	Reason string
	// Rules are the rules with conditions that cover the tool.
	Rules []store.Rule
	// ReadOnly and Destructive are the tool's annotations as the upstream
	// gives them; nil when it does not say.
	ReadOnly, Destructive *bool
}

type cachedTools interface {
	CachedTools(serverID int64) ([]*mcp.Tool, bool)
}

type catalogs interface {
	GetServerCatalog(ctx context.Context, serverID int64) (*store.ServerCatalog, error)
}

// ServerTools returns every tool the server offers, the hidden ones
// included, from its live list or, when it is not connected, its
// last-known-good list. live is false for the stored list; ok is false when
// neither is available.
func (s *Service) ServerTools(ctx context.Context, serverID int64) (tools []ToolStatus, live, ok bool, err error) {
	sv, err := s.Store.GetServer(ctx, serverID)
	if err != nil {
		return nil, false, false, fromStore(err)
	}
	var list []*mcp.Tool
	if c, has := s.Upstreams.(cachedTools); has {
		list, live = c.CachedTools(serverID)
	}
	if !live {
		if c, has := s.Store.(catalogs); has {
			cat, err := c.GetServerCatalog(ctx, serverID)
			if err != nil && !errors.Is(err, store.ErrNotFound) {
				return nil, false, false, fromStore(err)
			}
			if err == nil && cat.URL == sv.URL {
				if json.Unmarshal([]byte(cat.ToolsJSON), &list) != nil {
					list = nil
				}
			}
		}
	}
	if list == nil && !live {
		return nil, false, false, nil
	}
	acc := store.NewAccess(sv)
	for _, t := range list {
		if t == nil {
			continue
		}
		hints := upstream.Hints(t)
		st := ToolStatus{Name: t.Name, Description: t.Description, Rules: acc.ToolRules(t.Name),
			Exposed: acc.ToolExposed(t.Name) && acc.KindAllows(t.Name, hints)}
		if a := t.Annotations; a != nil {
			ro := a.ReadOnlyHint
			st.ReadOnly = &ro
			st.Destructive = a.DestructiveHint
		}
		pattern := ToolPattern(t.Name)
		for _, r := range sv.Rules {
			if r.Target == store.RuleTool && r.Whole() && r.Pattern == pattern {
				st.BlockedByRule = true
			}
		}
		if !st.Exposed {
			st.Reason = hiddenReason(sv, acc, t.Name, st.BlockedByRule)
			if acc.ToolExposed(t.Name) {
				st.Reason = kindReason(sv.BlockKind, hints)
			}
		}
		tools = append(tools, st)
	}
	sort.Slice(tools, func(i, j int) bool { return tools[i].Name < tools[j].Name })
	return tools, live, true, nil
}

func kindReason(k store.BlockKind, h store.ToolHints) string {
	what := "it is not marked read-only"
	if !h.Known {
		what = "it has no annotations"
	} else if k == store.BlockDestructive {
		what = "it is not marked read-only or non-destructive"
	}
	return "hidden by the kind switch: " + what
}

func hiddenReason(sv *store.Server, acc *store.Access, name string, exact bool) string {
	switch {
	case !acc.Valid():
		return "the tool filter or an access rule is invalid, so every tool is hidden"
	case exact:
		return "blocked"
	case !store.ToolAllowed(sv.ToolsAllow, sv.ToolsDeny, name):
		return "hidden by the tool filter (allowed or denied patterns)"
	}
	return "blocked by a rule pattern"
}
