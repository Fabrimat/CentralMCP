package control

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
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
	// NamespaceID limits the rule to one namespace; 0 is every namespace.
	NamespaceID int64
	// Locked stores the rule locked, which only a person can do.
	Locked bool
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
	sv, err := s.Store.GetServer(ctx, serverID)
	if err != nil {
		return nil, fromStore(err)
	}
	if err := s.guardPermission(ctx, "adding a rule to "+sv.Name); err != nil {
		return nil, err
	}
	if in.Locked {
		if err := s.needHuman("adding a locked rule to "+sv.Name, "Locks are set by hand."); err != nil {
			return nil, err
		}
	}
	if in.Target == "" {
		in.Target = store.RuleTool
	}
	if in.NamespaceID != 0 {
		if _, err := s.Store.GetNamespace(ctx, in.NamespaceID); err != nil {
			return nil, fromStore(err)
		}
	}
	r := &store.Rule{ServerID: serverID, Target: in.Target, Pattern: strings.TrimSpace(in.Pattern),
		Conditions: in.Conditions, Note: strings.TrimSpace(in.Note), NamespaceID: in.NamespaceID, Locked: in.Locked}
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
	if r.Locked && !s.Human {
		return s.refuse(fmt.Sprintf("removing rule %d", ruleID), "The rule is locked.")
	}
	if err := s.guardPermission(ctx, fmt.Sprintf("removing rule %d", ruleID)); err != nil {
		return err
	}
	if err := s.Store.DeleteRule(ctx, ruleID); err != nil {
		return lockedErr(err)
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

// SetToolBlocked blocks one tool of a server by name, see SetBlocked.
func (s *Service) SetToolBlocked(ctx context.Context, serverID int64, tool string, blocked bool) error {
	return s.SetBlocked(ctx, serverID, store.RuleTool, tool, blocked)
}

// SetBlocked blocks one tool, prompt or resource of a server by its name
// (a resource by its URI), with a rule without conditions, or lifts such
// rules for that name. Lifting removes only the rules made for exactly this
// name: patterns covering more, and the server's tool filter, stay.
func (s *Service) SetBlocked(ctx context.Context, serverID int64, target store.RuleTarget, name string, blocked bool) error {
	if strings.TrimSpace(name) == "" {
		return invalidf("a name is required")
	}
	if !target.Valid() {
		return invalidf("unknown rule target")
	}
	pattern := ToolPattern(name)
	rules, err := s.ListRules(ctx, serverID)
	if err != nil {
		return err
	}
	var exact []store.Rule
	for _, r := range rules {
		if r.Target == target && r.Whole() && r.Pattern == pattern && r.NamespaceID == 0 {
			exact = append(exact, r)
		}
	}
	if blocked {
		if len(exact) > 0 {
			return nil
		}
		_, err := s.AddRule(ctx, serverID, RuleInput{Target: target, Pattern: pattern})
		return err
	}
	for _, r := range exact {
		if err := s.RemoveRule(ctx, serverID, r.ID); err != nil {
			return err
		}
	}
	return nil
}

// ItemStatus is one prompt, resource or resource template of a server as
// the admin sees it.
type ItemStatus struct {
	Target  store.RuleTarget
	Kind    string // prompt, resource or template
	Name    string // the prompt name, the resource URI or the URI template
	Exposed bool
	// BlockedByRule: a rule made for exactly this name hides it.
	BlockedByRule bool
}

type cachedCatalog interface {
	CachedCatalog(serverID int64) (upstream.Catalog, bool)
}

// ServerItems returns the prompts, resources and resource templates of a
// connected server, the blocked ones included. ok is false when the server
// is not connected: unlike tools, they have no stored list.
func (s *Service) ServerItems(ctx context.Context, serverID int64) (items []ItemStatus, ok bool, err error) {
	sv, err := s.Store.GetServer(ctx, serverID)
	if err != nil {
		return nil, false, fromStore(err)
	}
	c, has := s.Upstreams.(cachedCatalog)
	if !has {
		return nil, false, nil
	}
	cat, ok := c.CachedCatalog(serverID)
	if !ok {
		return nil, false, nil
	}
	// The status in every namespace: rules scoped to one namespace are
	// listed with the rules, not reflected here.
	acc := store.NewAccessFor(sv, 0)
	exact := func(target store.RuleTarget, name string) bool {
		p := ToolPattern(name)
		for _, r := range sv.Rules {
			if r.Target == target && r.Whole() && r.Pattern == p && r.NamespaceID == 0 {
				return true
			}
		}
		return false
	}
	for _, p := range cat.Prompts {
		items = append(items, ItemStatus{Target: store.RulePrompt, Kind: "prompt", Name: p.Name,
			Exposed: acc.PromptExposed(p.Name), BlockedByRule: exact(store.RulePrompt, p.Name)})
	}
	for _, r := range cat.Resources {
		items = append(items, ItemStatus{Target: store.RuleResource, Kind: "resource", Name: r.URI,
			Exposed: acc.ResourceExposed(r.URI), BlockedByRule: exact(store.RuleResource, r.URI)})
	}
	for _, t := range cat.Templates {
		items = append(items, ItemStatus{Target: store.RuleResource, Kind: "template", Name: t.URITemplate,
			Exposed: acc.ResourceExposed(t.URITemplate), BlockedByRule: exact(store.RuleResource, t.URITemplate)})
	}
	return items, true, nil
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
	// The status in every namespace: rules scoped to one namespace are
	// listed with the rules, not reflected here.
	acc := store.NewAccessFor(sv, 0)
	every := store.NewAccess(sv)
	for _, t := range list {
		if t == nil {
			continue
		}
		hints := upstream.Hints(t)
		st := ToolStatus{Name: t.Name, Description: t.Description, Rules: every.ToolRules(t.Name),
			Exposed: acc.ToolExposed(t.Name) && acc.KindAllows(t.Name, hints)}
		if a := t.Annotations; a != nil {
			ro := a.ReadOnlyHint
			st.ReadOnly = &ro
			st.Destructive = a.DestructiveHint
		}
		pattern := ToolPattern(t.Name)
		for _, r := range sv.Rules {
			if r.Target == store.RuleTool && r.Whole() && r.Pattern == pattern && r.NamespaceID == 0 {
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
