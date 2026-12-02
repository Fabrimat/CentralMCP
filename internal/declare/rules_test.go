package declare

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/Fabrimat/CentralMCP/internal/store"
)

// seedRules gives gh a kind switch, an argument rule for the dev namespace,
// a prompt rule and a locked rule.
func seedRules(t *testing.T, st *store.Store) {
	t.Helper()
	ctx := context.Background()
	gh, _ := st.GetServerByName(ctx, "gh")
	dev, _ := st.GetNamespaceBySlug(ctx, "dev")
	gh.BlockKind, gh.KindExcept = store.BlockDestructive, []string{"create_*"}
	if err := st.UpdateServer(ctx, gh); err != nil {
		t.Fatal(err)
	}
	for _, r := range []*store.Rule{
		{ServerID: gh.ID, Target: store.RuleTool, Pattern: "execute_operator", NamespaceID: dev.ID, Note: "no deletes",
			Conditions: []store.Condition{{Path: "operator", Values: []string{"delete", "delete_many"}}}},
		{ServerID: gh.ID, Target: store.RulePrompt, Pattern: "secret_*"},
		{ServerID: gh.ID, Target: store.RuleTool, Pattern: "get_me", Locked: true},
	} {
		if err := st.CreateRule(ctx, r); err != nil {
			t.Fatal(err)
		}
	}
}

func TestExportHasRulesAndLocks(t *testing.T) {
	st := newStore(t)
	seed(t, st)
	seedRules(t, st)
	ctx := context.Background()
	if err := st.SetHumanOnly(ctx, true); err != nil {
		t.Fatal(err)
	}
	gh, _ := st.GetServerByName(ctx, "gh")
	if err := st.SetKindLocked(ctx, gh.ID, true); err != nil {
		t.Fatal(err)
	}
	text, _ := exportJSON(t, st)
	for _, want := range []string{`"permissions_human_only": true`, `"block_kind": "destructive"`, `"kind_except": [`, `"kind_locked": true`,
		`"namespace": "dev"`, `"path": "operator"`, `"note": "no deletes"`, `"target": "prompt"`, `"locked": true`} {
		if !strings.Contains(text, want) {
			t.Errorf("export misses %s:\n%s", want, text)
		}
	}
	// Applying the export to the same store changes nothing and skips nothing.
	rep, err := Apply(ctx, st, parse(t, text), ApplyOptions{Getenv: env(nil)})
	if err != nil || rep.Changes != 0 {
		t.Fatalf("%v, %d changes\n%s", err, rep.Changes, strings.Join(rep.Lines, "\n"))
	}
}

// On another store, everything but the locks is applied; locked rules,
// lock states and the human-only setting are reported as skipped.
func TestApplyRulesToANewStore(t *testing.T) {
	a := newStore(t)
	seed(t, a)
	seedRules(t, a)
	ctx := context.Background()
	if err := a.SetHumanOnly(ctx, true); err != nil {
		t.Fatal(err)
	}
	text, vars := exportJSON(t, a)

	b := newStore(t)
	rep, err := Apply(ctx, b, parse(t, text), ApplyOptions{Getenv: env(vars)})
	if !errors.Is(err, ErrSkipped) {
		t.Fatalf("err = %v\n%s", err, strings.Join(rep.Lines, "\n"))
	}
	lines := strings.Join(rep.Skipped, "\n")
	if !strings.Contains(lines, "adding rule tool get_me") || !strings.Contains(lines, "permissions_human_only") || len(rep.Skipped) != 2 {
		t.Fatalf("skipped:\n%s", lines)
	}
	gh, _ := b.GetServerByName(ctx, "gh")
	if gh.BlockKind != store.BlockDestructive || len(gh.KindExcept) != 1 || len(gh.Rules) != 2 {
		t.Fatalf("gh = %+v", gh)
	}
	dev, _ := b.GetNamespaceBySlug(ctx, "dev")
	scoped := false
	for _, r := range gh.Rules {
		scoped = scoped || (r.NamespaceID == dev.ID && r.Note == "no deletes" && len(r.Conditions) == 1)
	}
	if !scoped {
		t.Fatalf("the namespace rule was not applied: %+v", gh.Rules)
	}
	if on, _ := b.HumanOnly(ctx); on {
		t.Fatal("apply switched human-only on")
	}
}

// Rules not in the file are removed, except locked ones; a list without
// a rule that is locked is reported, not silently accepted.
func TestApplyRemovesRulesButNotLockedOnes(t *testing.T) {
	st := newStore(t)
	seed(t, st)
	seedRules(t, st)
	ctx := context.Background()
	f := parse(t, `{"version": 1, "servers": [{"name": "gh", "rules": [{"target": "tool", "pattern": "list_*"}]}], "namespaces": []}`)
	rep, err := Apply(ctx, st, f, ApplyOptions{DryRun: true})
	if err != nil {
		t.Fatal(err)
	}
	plan := strings.Join(rep.Lines, "\n")
	if !strings.Contains(plan, "is locked and will not be removed (SKIPPED on apply)") || !strings.Contains(plan, "server gh: add rule tool list_*") {
		t.Fatalf("plan:\n%s", plan)
	}
	rep, err = Apply(ctx, st, f, ApplyOptions{})
	if !errors.Is(err, ErrSkipped) || !strings.Contains(strings.Join(rep.Skipped, "\n"), "removing rule") {
		t.Fatalf("%v\n%s", err, strings.Join(rep.Lines, "\n"))
	}
	gh, _ := st.GetServerByName(ctx, "gh")
	var pats []string
	for _, r := range gh.Rules {
		pats = append(pats, r.Pattern)
	}
	if strings.Join(pats, ",") != "get_me,list_*" {
		t.Fatalf("rules = %v", pats)
	}
}

func TestApplyRefusesBadRules(t *testing.T) {
	st := newStore(t)
	seed(t, st)
	ctx := context.Background()
	for _, rules := range []string{
		`[{"target": "tool", "pattern": "a b"}]`,
		`[{"target": "nope", "pattern": "x"}]`,
		`[{"target": "tool", "pattern": "x", "namespace": "ghost"}]`,
		`[{"target": "tool", "pattern": "x"}, {"target": "tool", "pattern": "x"}]`,
		`[{"target": "prompt", "pattern": "x", "conditions": [{"path": "a", "values": ["b"]}]}]`,
	} {
		f := parse(t, `{"version": 1, "servers": [{"name": "gh", "rules": `+rules+`}], "namespaces": []}`)
		if _, err := Apply(ctx, st, f, ApplyOptions{}); err == nil || !strings.Contains(err.Error(), "nothing was written") {
			t.Errorf("%s: %v", rules, err)
		}
	}
	if gh, _ := st.GetServerByName(ctx, "gh"); len(gh.Rules) != 0 {
		t.Fatalf("written: %+v", gh.Rules)
	}
}

// A file that disagrees with a stored lock, or edits the note of a locked
// rule, is reported as skipped, never accepted silently.
func TestApplyReportsLockMismatches(t *testing.T) {
	st := newStore(t)
	seed(t, st)
	seedRules(t, st)
	ctx := context.Background()
	text, vars := exportJSON(t, st)
	// get_me is locked in the store: the file says unlocked, with a note.
	text = strings.Replace(text, `"pattern": "get_me",
          "locked": true`, `"pattern": "get_me",
          "note": "edited",
          "locked": false`, 1)
	if !strings.Contains(text, `"note": "edited"`) {
		t.Fatalf("the test did not edit the file:\n%s", text)
	}
	rep, err := Apply(ctx, st, parse(t, text), ApplyOptions{Getenv: env(vars)})
	if !errors.Is(err, ErrSkipped) {
		t.Fatalf("err = %v\n%s", err, strings.Join(rep.Lines, "\n"))
	}
	got := strings.Join(rep.Skipped, "\n")
	if !strings.Contains(got, "setting locked=false") || !strings.Contains(got, "changing the note of locked") {
		t.Fatalf("skipped:\n%s", got)
	}
	gh, _ := st.GetServerByName(ctx, "gh")
	for _, r := range gh.Rules {
		if r.Pattern == "get_me" && (!r.Locked || r.Note != "") {
			t.Fatalf("the locked rule changed: %+v", r)
		}
	}
	// A hand-written file without "locked" has no opinion on it.
	f := parse(t, `{"version": 1, "servers": [{"name": "gh", "rules": [
		{"target": "tool", "pattern": "get_me"}]}], "namespaces": []}`)
	rep, err = Apply(ctx, st, f, ApplyOptions{})
	for _, l := range rep.Skipped {
		if strings.Contains(l, "setting locked") {
			t.Fatalf("an absent locked field was read as false: %s", l)
		}
	}
	_ = err
}
