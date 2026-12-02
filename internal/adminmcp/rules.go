package adminmcp

import (
	"context"
	"fmt"

	"github.com/Fabrimat/CentralMCP/internal/control"
	"github.com/Fabrimat/CentralMCP/internal/store"
)

type conditionInfo struct {
	Path   string   `json:"path" jsonschema:"the argument: keys joined by '.', e.g. operator or body.type; arrays on the way are looked into element by element"`
	NotIn  bool     `json:"not_in,omitempty" jsonschema:"false: the condition holds when the argument matches one of values. true: it holds when the argument is missing or matches none of them (an only-these-values list)"`
	Values []string `json:"values" jsonschema:"globs (* and ?) compared without regard to case or surrounding whitespace"`
}

type ruleInfo struct {
	ID         int64           `json:"id"`
	Target     string          `json:"target" jsonschema:"tool, resource or prompt"`
	Pattern    string          `json:"pattern" jsonschema:"glob over upstream tool or prompt names, or resource URIs"`
	Conditions []conditionInfo `json:"conditions,omitempty" jsonschema:"all must hold for a call to be refused; none: the tool is blocked and hidden"`
	Note       string          `json:"note,omitempty"`
	Namespace  string          `json:"namespace,omitempty" jsonschema:"the namespace (key profile) the rule applies in; empty: every namespace"`
	Locked     bool            `json:"locked,omitempty" jsonschema:"only a person in the admin UI can unlock, change or remove it; this endpoint is refused"`
	Corrupt    bool            `json:"corrupt,omitempty" jsonschema:"the stored rule is unreadable: every tool of the server is hidden until it is removed"`
}

func (h *Handler) toRuleInfo(ctx context.Context, r store.Rule) ruleInfo {
	out := ruleInfo{ID: r.ID, Target: string(r.Target), Pattern: r.Pattern, Note: r.Note, Corrupt: r.Corrupt(), Locked: r.Locked}
	if r.NamespaceID != 0 {
		out.Namespace = fmt.Sprintf("#%d", r.NamespaceID)
		if ns, err := h.svc.Store.GetNamespace(ctx, r.NamespaceID); err == nil {
			out.Namespace = ns.Slug
		}
	}
	for _, c := range r.Conditions {
		out.Conditions = append(out.Conditions, conditionInfo{Path: c.Path, NotIn: c.NotIn, Values: nonNil(c.Values)})
	}
	return out
}

type serverNameIn struct {
	Server string `json:"server" jsonschema:"the server name"`
}

type rulesOut struct {
	Rules []ruleInfo `json:"rules"`
	// HumanOnly: every permission change through this endpoint is refused.
	HumanOnly bool `json:"permissions_human_only" jsonschema:"true: permissions can be changed only by a person in the admin UI, and every change here is refused"`
}

type addRuleIn struct {
	Server     string          `json:"server" jsonschema:"the server name"`
	Target     string          `json:"target,omitempty" jsonschema:"tool (default), resource or prompt"`
	Tool       string          `json:"tool" jsonschema:"glob over upstream tool or prompt names (without the server prefix), e.g. clickup_execute_operator or delete_*, or over resource URIs (templates match by their URI template)"`
	Conditions []conditionInfo `json:"conditions,omitempty" jsonschema:"argument conditions, all of which must hold for a call to be refused. Omit to block the tool outright, which also hides it"`
	Note       string          `json:"note,omitempty" jsonschema:"why the rule exists"`
	Namespace  string          `json:"namespace,omitempty" jsonschema:"slug of the namespace (key profile) the rule applies in; omit for every namespace"`
}

type removeRuleIn struct {
	Server string `json:"server" jsonschema:"the server name"`
	ID     int64  `json:"id" jsonschema:"the rule id from list_rules"`
}

type setToolBlockedIn struct {
	Server  string `json:"server" jsonschema:"the server name"`
	Tool    string `json:"tool" jsonschema:"the exact upstream tool name, without the server prefix"`
	Blocked bool   `json:"blocked" jsonschema:"true blocks and hides the tool; false removes the rules made for exactly this tool (patterns and the tool filter stay)"`
}

func (h *Handler) registerRuleTools() {
	tool(h, "list_rules",
		"List a server's access rules (locked ones can be changed only by a person in the admin UI): tools, prompts and resources blocked outright, and tool calls refused when their arguments match (for example one operation of a tool that runs many).",
		true, func(ctx context.Context, in serverNameIn) (rulesOut, string, error) {
			sv, err := h.svc.ServerByName(ctx, in.Server)
			if err != nil {
				return rulesOut{}, "", err
			}
			rules, err := h.svc.ListRules(ctx, sv.ID)
			if err != nil {
				return rulesOut{}, "", err
			}
			out := rulesOut{Rules: []ruleInfo{}, HumanOnly: h.svc.HumanOnly(ctx)}
			for _, r := range rules {
				out.Rules = append(out.Rules, h.toRuleInfo(ctx, r))
			}
			return out, fmt.Sprintf("%d rules.", len(out.Rules)), nil
		})

	tool(h, "add_rule",
		"Add an access rule to a server. target is tool (default), resource (URI glob; templates match by their URI template) or prompt. Without conditions the matching items are blocked and hidden. With conditions, a call to a matching tool is refused when every condition holds on its arguments; the tool stays listed. Example: tool clickup_execute_operator, conditions [{path: operator, values: [delete, delete_many]}].",
		false, func(ctx context.Context, in addRuleIn) (ruleInfo, string, error) {
			sv, err := h.svc.ServerByName(ctx, in.Server)
			if err != nil {
				return ruleInfo{}, "", err
			}
			target := store.RuleTarget(in.Target)
			if target == "" {
				target = store.RuleTool
			}
			ri := control.RuleInput{Target: target, Pattern: in.Tool, Note: in.Note}
			if in.Namespace != "" {
				ns, err := h.svc.NamespaceBySlug(ctx, in.Namespace)
				if err != nil {
					return ruleInfo{}, "", err
				}
				ri.NamespaceID = ns.ID
			}
			for _, c := range in.Conditions {
				ri.Conditions = append(ri.Conditions, store.Condition{Path: c.Path, NotIn: c.NotIn, Values: c.Values})
			}
			r, err := h.svc.AddRule(ctx, sv.ID, ri)
			if r == nil {
				return ruleInfo{}, "", err
			}
			if err != nil {
				return h.toRuleInfo(ctx, *r), "", err
			}
			return h.toRuleInfo(ctx, *r), fmt.Sprintf("Added %s.", r.Describe()), nil
		})

	tool(h, "remove_rule",
		"Remove one access rule of a server by id.",
		false, func(ctx context.Context, in removeRuleIn) (ack, string, error) {
			sv, err := h.svc.ServerByName(ctx, in.Server)
			if err != nil {
				return ack{}, "", err
			}
			if err := h.svc.RemoveRule(ctx, sv.ID, in.ID); err != nil {
				return ack{}, "", err
			}
			return ack{OK: true, Message: "Removed."}, fmt.Sprintf("Removed rule %d.", in.ID), nil
		})

	tool(h, "set_tool_blocked",
		"Block or unblock one tool of a server by its exact upstream name.",
		false, func(ctx context.Context, in setToolBlockedIn) (ack, string, error) {
			sv, err := h.svc.ServerByName(ctx, in.Server)
			if err != nil {
				return ack{}, "", err
			}
			if err := h.svc.SetToolBlocked(ctx, sv.ID, in.Tool, in.Blocked); err != nil {
				return ack{}, "", err
			}
			state := "unblocked"
			if in.Blocked {
				state = "blocked"
			}
			return ack{OK: true, Message: state}, fmt.Sprintf("%s is %s.", in.Tool, state), nil
		})
}
