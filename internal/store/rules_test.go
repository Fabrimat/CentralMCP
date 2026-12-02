package store

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func decode(t *testing.T, s string) any {
	t.Helper()
	v, err := DecodeArguments(json.RawMessage(s))
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestConditionHolds(t *testing.T) {
	for _, tc := range []struct {
		name string
		c    Condition
		args string
		want bool
	}{
		{"in: match", Condition{Path: "operator", Values: []string{"delete"}}, `{"operator":"delete"}`, true},
		{"in: case and space", Condition{Path: "operator", Values: []string{"Delete"}}, `{"operator":"  DELETE "}`, true},
		{"in: other value", Condition{Path: "operator", Values: []string{"delete"}}, `{"operator":"get"}`, false},
		{"in: glob", Condition{Path: "operator", Values: []string{"delete*"}}, `{"operator":"delete_many"}`, true},
		{"in: missing", Condition{Path: "operator", Values: []string{"delete"}}, `{}`, false},
		{"in: null is missing", Condition{Path: "operator", Values: []string{"delete"}}, `{"operator":null}`, false},
		{"in: nested", Condition{Path: "body.type", Values: []string{"x"}}, `{"body":{"type":"x"}}`, true},
		{"in: array of objects", Condition{Path: "ops.method", Values: []string{"delete"}}, `{"ops":[{"method":"get"},{"method":"DELETE"}]}`, true},
		{"in: array of values", Condition{Path: "ids", Values: []string{"7"}}, `{"ids":[1,7]}`, true},
		{"in: number", Condition{Path: "n", Values: []string{"1.50"}}, `{"n":1.50}`, true},
		{"in: bool", Condition{Path: "force", Values: []string{"true"}}, `{"force":true}`, true},
		{"in: object cannot be compared", Condition{Path: "body", Values: []string{"x"}}, `{"body":{"a":1}}`, true},
		{"in: nested array cannot be compared", Condition{Path: "m", Values: []string{"x"}}, `{"m":[[1]]}`, true},
		{"in: scalar where the path goes on", Condition{Path: "a.b", Values: []string{"x"}}, `{"a":"x"}`, false},
		{"not in: listed", Condition{Path: "operator", NotIn: true, Values: []string{"get", "list"}}, `{"operator":"get"}`, false},
		{"not in: other", Condition{Path: "operator", NotIn: true, Values: []string{"get", "list"}}, `{"operator":"delete"}`, true},
		{"not in: missing", Condition{Path: "operator", NotIn: true, Values: []string{"get"}}, `{}`, true},
		{"not in: one bad element", Condition{Path: "ops.method", NotIn: true, Values: []string{"get"}}, `{"ops":[{"method":"get"},{"method":"put"}]}`, true},
		{"not in: all good", Condition{Path: "ops.method", NotIn: true, Values: []string{"get"}}, `{"ops":[{"method":"get"},{"method":"GET"}]}`, false},
		{"not in: object", Condition{Path: "operator", NotIn: true, Values: []string{"get"}}, `{"operator":{"x":1}}`, true},
		{"in: key case differs", Condition{Path: "operator", Values: []string{"delete"}}, `{"Operator":"delete"}`, true},
		{"in: two keys differ by case", Condition{Path: "operator", Values: []string{"delete"}}, `{"operator":"get","OPERATOR":"delete"}`, true},
		{"not in: only a case variant", Condition{Path: "operator", NotIn: true, Values: []string{"get"}}, `{"Operator":"get"}`, true},
		{"in: huge number", Condition{Path: "n", Values: []string{"1"}}, `{"n":1` + strings.Repeat("0", 100) + `}`, true},
		{"not in: huge exponent", Condition{Path: "n", NotIn: true, Values: []string{"1"}}, `{"n":1e999999999}`, true},
		{"not in: two keys differ by case", Condition{Path: "operator", NotIn: true, Values: []string{"get"}}, `{"operator":"get","Operator":"put"}`, true},
		{"in: number spelled otherwise", Condition{Path: "n", Values: []string{"1.5"}}, `{"n":15e-1}`, true},
		{"in: integer spelled otherwise", Condition{Path: "id", Values: []string{"7"}}, `{"id":7.0}`, true},
		{"not in: number spelled otherwise", Condition{Path: "id", NotIn: true, Values: []string{"7"}}, `{"id":70e-1}`, false},
		{"not in: empty array", Condition{Path: "ids", NotIn: true, Values: []string{"1"}}, `{"ids":[]}`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.c.validate(); err != nil {
				t.Fatal(err)
			}
			if got := tc.c.holds(decode(t, tc.args)); got != tc.want {
				t.Fatalf("holds = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestAccessCheckCall(t *testing.T) {
	sv := &Server{ToolsDeny: []string{"get_me"}, Rules: []Rule{
		{ID: 1, Target: RuleTool, Pattern: "delete_*"},
		{ID: 2, Target: RuleTool, Pattern: "clickup_execute_operator", Conditions: []Condition{
			{Path: "model", Values: []string{"automation"}}, {Path: "operator", Values: []string{"delete", "delete_many"}}}},
		{ID: 3, Target: RuleTool, Pattern: "run", Conditions: []Condition{{Path: "action", NotIn: true, Values: []string{"read"}}}},
	}}
	a := NewAccess(sv)
	for _, tc := range []struct {
		tool, args string
		want       int64 // 0 allowed, -1 hidden, else the rule
	}{
		{"get_me", `{}`, -1},
		{"delete_task", `{}`, -1},
		{"list_tasks", `{}`, 0},
		{"clickup_execute_operator", `{"model":"automation","operator":"delete"}`, 2},
		{"clickup_execute_operator", `{"model":"task","operator":"delete"}`, 0},
		{"clickup_execute_operator", `{"model":"automation","operator":"get"}`, 0},
		{"run", `{"action":"read"}`, 0},
		{"run", `{"action":"write"}`, 3},
		{"run", `{}`, 3},
		{"run", `not json`, 3},
		{"run", `{"action":"read","action":"write"}`, 3},
		{"run", `{"x":{"a":1,"a":2},"action":"read"}`, 3},
		{"run", `{"x":[{"a":1},{"a":2}],"action":"read"}`, 0},
	} {
		var args any = json.RawMessage(tc.args)
		b := a.CheckCall(tc.tool, args)
		got := int64(0)
		if b != nil {
			got = -1
			if b.Rule != nil {
				got = b.Rule.ID
			}
		}
		if got != tc.want {
			t.Errorf("%s %s = %d, want %d", tc.tool, tc.args, got, tc.want)
		}
	}
	if !a.ToolExposed("clickup_execute_operator") || a.ToolExposed("delete_x") {
		t.Fatal("rules with conditions must not hide a tool; whole rules must")
	}
	// Maps work as well as raw JSON.
	if b := a.CheckCall("run", map[string]any{"action": "write"}); b == nil || b.Rule.ID != 3 {
		t.Fatalf("map arguments: %+v", b)
	}
}

func TestAccessFailsClosed(t *testing.T) {
	for name, sv := range map[string]*Server{
		"bad rule pattern": {Rules: []Rule{{Target: RuleTool, Pattern: "a b"}}},
		"bad condition":    {Rules: []Rule{{Target: RuleTool, Pattern: "x", Conditions: []Condition{{Path: "", Values: []string{"a"}}}}}},
		"unknown target":   {Rules: []Rule{{Target: "nope", Pattern: "x"}}},
		"corrupt row":      {Rules: []Rule{{Target: RuleTool, Pattern: "x", corrupt: true}}},
		"bad filter":       {ToolsDeny: []string{CorruptToolPattern}},
	} {
		a := NewAccess(sv)
		if a.Valid() || a.ToolExposed("anything") || a.CheckCall("anything", nil) == nil {
			t.Errorf("%s: the policy did not fail closed", name)
		}
	}
	var zero *Access
	if zero.ToolExposed("x") {
		t.Fatal("a nil policy allows")
	}
}

func TestParseConditions(t *testing.T) {
	got, err := ParseConditions("model in automation\n\n  operator not in get , list,  \n")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].String() != "model in automation" || got[1].String() != "operator not in get, list" || !got[1].NotIn {
		t.Fatalf("got %+v", got)
	}
	for _, bad := range []string{"model", "model is x", "model in", "a..b in x", "model in [x]"} {
		if _, err := ParseConditions(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestRulesStoredAndRemovedWithTheServer(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	sv := &Server{Name: "tt", URL: "https://t.test/mcp", Transport: TransportStreamableHTTP, AuthMode: AuthNone, Enabled: true}
	if err := s.CreateServer(ctx, sv); err != nil {
		t.Fatal(err)
	}
	r := &Rule{ServerID: sv.ID, Target: RuleTool, Pattern: "x", Conditions: []Condition{{Path: "a", Values: []string{"b"}}}, Note: "why"}
	if err := s.CreateRule(ctx, r); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateRule(ctx, &Rule{ServerID: sv.ID, Target: RuleTool, Pattern: "a b"}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("invalid rule: %v", err)
	}
	if err := s.CreateRule(ctx, &Rule{ServerID: 999, Target: RuleTool, Pattern: "x"}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("rule of a missing server: %v", err)
	}
	got, err := s.GetServer(ctx, sv.ID)
	if err != nil || len(got.Rules) != 1 || got.Rules[0].Describe() != "rule 1 (tool x when a in b)" || got.Rules[0].Note != "why" {
		t.Fatalf("rules = %+v, %v", got.Rules, err)
	}
	list, _ := s.ListServers(ctx)
	if len(list) != 1 || len(list[0].Rules) != 1 {
		t.Fatalf("list = %+v", list)
	}
	// No cascade: a plain delete of the row is refused while rules exist.
	if _, err := s.db.ExecContext(ctx, "DELETE FROM servers WHERE id = ?", sv.ID); err == nil {
		t.Fatal("the server row was deleted under its rules")
	}
	if err := s.DeleteServer(ctx, sv.ID); err != nil {
		t.Fatal(err)
	}
	var n int
	_ = s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM access_rules").Scan(&n)
	if n != 0 {
		t.Fatalf("%d rules left", n)
	}
}

func TestCorruptStoredRuleFailsClosed(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	sv := &Server{Name: "tt", URL: "https://t.test/mcp", Transport: TransportStreamableHTTP, AuthMode: AuthNone, Enabled: true}
	if err := s.CreateServer(ctx, sv); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.ExecContext(ctx, "INSERT INTO access_rules (server_id, target, pattern, conditions, created_at) VALUES (?, 'tool', 'x', '{oops', 0)", sv.ID); err != nil {
		t.Fatal(err)
	}
	got, err := s.GetServer(ctx, sv.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !got.Rules[0].Corrupt() || NewAccess(got).ToolExposed("other") {
		t.Fatal("a corrupt rule did not hide every tool")
	}
	if !strings.Contains(got.Rules[0].Describe(), "rule") {
		t.Fatal("describe")
	}
}

func TestKindAllows(t *testing.T) {
	f, tr := false, true
	ro := ToolHints{Known: true, ReadOnly: true}
	safe := ToolHints{Known: true, Destructive: &f}
	destr := ToolHints{Known: true, Destructive: &tr}
	plain := ToolHints{Known: true} // destructive by default per the spec
	none := ToolHints{}
	for _, tc := range []struct {
		kind BlockKind
		h    ToolHints
		want bool
	}{
		{BlockNone, none, true},
		{BlockWrite, ro, true}, {BlockWrite, safe, false}, {BlockWrite, destr, false}, {BlockWrite, plain, false}, {BlockWrite, none, false},
		{BlockDestructive, ro, true}, {BlockDestructive, safe, true}, {BlockDestructive, destr, false}, {BlockDestructive, plain, false}, {BlockDestructive, none, false},
	} {
		a := NewAccess(&Server{BlockKind: tc.kind})
		if got := a.KindAllows("t", tc.h); got != tc.want {
			t.Errorf("%q %+v = %v, want %v", tc.kind, tc.h, got, tc.want)
		}
	}
	a := NewAccess(&Server{BlockKind: BlockWrite, KindExcept: []string{"create_*"}})
	if !a.KindAllows("create_task", none) || a.KindAllows("delete_task", none) {
		t.Fatal("kind exceptions")
	}
	if NewAccess(&Server{BlockKind: "bogus"}).Valid() || NewAccess(&Server{KindExcept: []string{CorruptToolPattern}}).Valid() {
		t.Fatal("an invalid kind setting did not fail closed")
	}
}

func TestPromptAndResourceRules(t *testing.T) {
	a := NewAccess(&Server{Rules: []Rule{{Target: RulePrompt, Pattern: "secret_*"}, {Target: RuleResource, Pattern: "file:///private/*"}}})
	if a.PromptExposed("secret_x") || !a.PromptExposed("greet") || a.ResourceExposed("file:///private/a") || !a.ResourceExposed("file:///pub") {
		t.Fatal("prompt and resource rules")
	}
	if !a.ToolExposed("secret_x") {
		t.Fatal("a prompt rule hid a tool")
	}
	for _, bad := range []Rule{
		{Target: RuleResource, Pattern: "x", Conditions: []Condition{{Path: "a", Values: []string{"b"}}}},
		{Target: RuleResource, Pattern: strings.Repeat("a", MaxResourcePatternLen+1)},
		{Target: RulePrompt, Pattern: "a b"},
	} {
		if bad.Validate() == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
	if (&Rule{Target: RuleResource, Pattern: "https://x.test/" + strings.Repeat("a", 300)}).Validate() != nil {
		t.Fatal("a long URI pattern was refused")
	}
	if NewAccess(&Server{Rules: []Rule{{Target: RuleTool, Pattern: "x", corrupt: true}}}).ResourceExposed("y") {
		t.Fatal("a corrupt rule did not hide resources")
	}
}

func TestResourceRuleSpellings(t *testing.T) {
	a := NewAccess(&Server{Rules: []Rule{{Target: RuleResource, Pattern: "file:///private/*"}, {Target: RuleResource, Pattern: "notes://host/secret"}}})
	for _, uri := range []string{
		"file:///private/a", "FILE:///private/a", "file:///pub/../private/a", "file:///./private/a",
		"file:///%70rivate/a", "file:///private%2Fa", "file:///pub/%2e%2e/private/a", "notes://HOST/secret",
		"notes://host/x/../secret", "file:///priv%00ate/a", "%zz",
		"file:/private/a", "file:private/a", "file://localhost/private/a", "file://LOCALHOST/private/a",
		"file:///private\\a", "file:%2Fprivate/a",
		"/private/a", "private/a", "file://evil/private/a", "file://localhost:1/private/a", "notes://u@host/secret",
	} {
		if a.ResourceExposed(uri) {
			t.Errorf("%s is exposed", uri)
		}
	}
	for _, uri := range []string{"file:///pub/a", "notes://host/other", "file:///private"} {
		if !a.ResourceExposed(uri) {
			t.Errorf("%s is blocked", uri)
		}
	}
	// Without resource rules, odd URIs are left to the upstream.
	if !NewAccess(&Server{}).ResourceExposed("%zz") {
		t.Fatal("a server without resource rules refused a URI")
	}
	if got, ok := CanonicalURI("Notes://Host/a/./b/../c?x=1"); !ok || got != "notes://host/a/c?x=1" {
		t.Fatalf("canonical = %q %v", got, ok)
	}
	if got, ok := CanonicalURI("urn:x:%41"); ok {
		t.Fatalf("an opaque URI with an escape was accepted: %q", got)
	}
	o := NewAccess(&Server{Rules: []Rule{{Target: RuleResource, Pattern: "urn:secret:*"}}})
	if o.ResourceExposed("URN:secret:a") || o.ResourceExposed("urn:secret%3Aa") || !o.ResourceExposed("urn:public:a") {
		t.Fatal("opaque URIs")
	}
	for _, bad := range []string{"FILE:///x", "file:/x", "file://host/x", "notes://Host/x", "file:///a/../b", "file:///a%20b"} {
		if (&Rule{Target: RuleResource, Pattern: bad}).Validate() == nil {
			t.Errorf("pattern %q accepted", bad)
		}
	}
	for _, good := range []string{"file:///x/*", "notes://host/*", "*secret*", "urn:a:*"} {
		if err := (&Rule{Target: RuleResource, Pattern: good}).Validate(); err != nil {
			t.Errorf("pattern %q refused: %v", good, err)
		}
	}
}

func TestNamespaceScopedRules(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	sv := &Server{Name: "tt", URL: "https://t.test/mcp", Transport: TransportStreamableHTTP, AuthMode: AuthNone, Enabled: true}
	if err := s.CreateServer(ctx, sv); err != nil {
		t.Fatal(err)
	}
	ns := &Namespace{Slug: "bots", Name: "bots"}
	if err := s.CreateNamespace(ctx, ns); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateRule(ctx, &Rule{ServerID: sv.ID, NamespaceID: ns.ID, Target: RuleTool, Pattern: "get_me"}); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateRule(ctx, &Rule{ServerID: sv.ID, NamespaceID: 999, Target: RuleTool, Pattern: "x"}); err == nil {
		t.Fatal("a rule for a missing namespace was stored")
	}
	got, _ := s.GetServer(ctx, sv.ID)
	if len(got.Rules) != 1 || got.Rules[0].NamespaceID != ns.ID {
		t.Fatalf("rules = %+v", got.Rules)
	}
	if NewAccessFor(got, ns.ID).ToolExposed("get_me") || !NewAccessFor(got, ns.ID+1).ToolExposed("get_me") ||
		!NewAccessFor(got, 0).ToolExposed("get_me") || NewAccess(got).ToolExposed("get_me") {
		t.Fatal("scoping")
	}
	if err := s.DeleteNamespace(ctx, ns.ID); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.GetServer(ctx, sv.ID); len(got.Rules) != 0 {
		t.Fatalf("the namespace's rules outlived it: %+v", got.Rules)
	}
}
