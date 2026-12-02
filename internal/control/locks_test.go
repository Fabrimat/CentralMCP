package control

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"testing"

	"github.com/Fabrimat/CentralMCP/internal/store"
)

// lockEnv is one store seen by a person (human) and by automation (bot,
// as the admin MCP endpoint or config apply see it), with a server cu that
// has a locked rule and a namespace bots.
type lockEnv struct {
	human, bot *Service
	logs       *bytes.Buffer
	sv         *store.Server
	locked     *store.Rule
	ns         *store.Namespace
}

func newLockEnv(t *testing.T) *lockEnv {
	t.Helper()
	s, _, _ := newService(t)
	logs := &bytes.Buffer{}
	bot := *s
	bot.Actor = "admin MCP"
	bot.Log = slog.New(slog.NewTextHandler(logs, nil))
	human := *s
	human.Human = true
	ctx := context.Background()
	static := store.AuthStatic
	sv, err := human.CreateServer(ctx, ServerInput{Name: ptr("cu"), URL: ptr("https://cu.test/mcp"),
		Transport: ptr(store.TransportStreamableHTTP), AuthMode: &static, StaticBearer: "b0", Enabled: ptr(true)})
	if err != nil {
		t.Fatal(err)
	}
	r, err := human.AddRule(ctx, sv.ID, RuleInput{Pattern: "execute_operator", Locked: true,
		Conditions: []store.Condition{{Path: "operator", Values: []string{"delete"}}}})
	if err != nil {
		t.Fatal(err)
	}
	ns, err := human.CreateNamespace(ctx, NamespaceInput{Slug: ptr("bots"), Name: ptr("Bots"), Servers: &[]int64{sv.ID}})
	if err != nil {
		t.Fatal(err)
	}
	return &lockEnv{human: &human, bot: &bot, logs: logs, sv: sv, locked: r, ns: ns}
}

// refused checks that err is the locked refusal and that it was logged.
func (e *lockEnv) refused(t *testing.T, what string, err error) {
	t.Helper()
	if !Is(err, KindForbidden) {
		t.Fatalf("%s: err = %v, want a refusal", what, err)
	}
	if !strings.Contains(err.Error(), "admin UI") {
		t.Fatalf("%s: message %q does not say where it can be done", what, err.Error())
	}
	if !strings.Contains(e.logs.String(), "permission change refused") || !strings.Contains(e.logs.String(), "caller=\"admin MCP\"") {
		t.Fatalf("%s: refusal not logged: %s", what, e.logs.String())
	}
	e.logs.Reset()
}

func (e *lockEnv) rules(t *testing.T) []store.Rule {
	t.Helper()
	rs, err := e.human.ListRules(context.Background(), e.sv.ID)
	if err != nil {
		t.Fatal(err)
	}
	return rs
}

// Every way around a locked rule that automation could try, one by one.
func TestLockedRuleBypasses(t *testing.T) {
	ctx := context.Background()
	e := newLockEnv(t)
	id := e.sv.ID
	none := store.AuthNone

	// Remove, unlock, or lift it with the per-tool switch.
	e.refused(t, "remove", e.bot.RemoveRule(ctx, id, e.locked.ID))
	e.refused(t, "unlock", e.bot.SetRuleLocked(ctx, id, e.locked.ID, false))
	if err := e.bot.SetToolBlocked(ctx, id, "execute_operator", false); err != nil {
		t.Fatalf("unblocking a tool that only a rule with conditions covers: %v", err)
	}
	// Lock state: automation cannot lock either, nor add a locked rule.
	if _, err := e.bot.AddRule(ctx, id, RuleInput{Pattern: "x", Locked: true}); !Is(err, KindForbidden) {
		t.Fatalf("adding a locked rule: %v", err)
	}
	e.logs.Reset()
	// Delete the server and re-create it under the same name.
	e.refused(t, "delete server", e.bot.DeleteServer(ctx, id))
	// Point it elsewhere, or change how it connects.
	e.refused(t, "url", second(e.bot.UpdateServer(ctx, id, ServerInput{URL: ptr("https://cu.test/other-toolset/mcp")})))
	e.refused(t, "transport", second(e.bot.UpdateServer(ctx, id, ServerInput{Transport: ptr(store.TransportSSE)})))
	e.refused(t, "auth mode", second(e.bot.UpdateServer(ctx, id, ServerInput{AuthMode: &none})))
	e.refused(t, "headers", second(e.bot.UpdateServer(ctx, id, ServerInput{StaticHeaders: map[string]string{"X-Toolsets": "all"}})))
	e.refused(t, "oauth scopes", second(e.bot.UpdateServer(ctx, id, ServerInput{OAuthScopes: ptr("admin")})))
	e.refused(t, "oauth params", second(e.bot.UpdateServer(ctx, id, ServerInput{OAuthAuthorizeParams: map[string]string{"prompt": "consent"}})))
	// A second server for the same upstream, under any spelling of the URL.
	for _, u := range []string{"https://cu.test/mcp", "HTTPS://CU.TEST/mcp/", "https://cu.test./mcp", "https://cu.test:443/%6Dcp", "https://cu.test:0443/mcp", "https://cu.test/other?x=1"} {
		_, err := e.bot.CreateServer(ctx, ServerInput{Name: ptr("cu2"), URL: ptr(u), Transport: ptr(store.TransportStreamableHTTP),
			AuthMode: &none, Enabled: ptr(true)})
		e.refused(t, "twin "+u, err)
	}
	// Or move another server onto that upstream.
	other, err := e.bot.CreateServer(ctx, ServerInput{Name: ptr("other"), URL: ptr("https://other.test/mcp"),
		Transport: ptr(store.TransportStreamableHTTP), AuthMode: &none, Enabled: ptr(true)})
	if err != nil {
		t.Fatal(err)
	}
	e.refused(t, "move twin", second(e.bot.UpdateServer(ctx, other.ID, ServerInput{URL: ptr("https://cu.test/mcp")})))

	// What stays allowed: rename (rules follow the id), disable, rotate
	// the token, other fields, new unlocked rules, unlocked rules removed.
	if _, _, err := e.bot.UpdateServer(ctx, id, ServerInput{Name: ptr("clickup"), Enabled: ptr(false), ToolTimeout: ptr(30), StaticBearer: "b1"}); err != nil {
		t.Fatalf("rename and disable: %v", err)
	}
	r, err := e.bot.AddRule(ctx, id, RuleInput{Pattern: "get_me"})
	if err != nil {
		t.Fatal(err)
	}
	if err := e.bot.RemoveRule(ctx, id, r.ID); err != nil {
		t.Fatal(err)
	}
	rs := e.rules(t)
	if len(rs) != 1 || rs[0].ID != e.locked.ID || !rs[0].Locked {
		t.Fatalf("rules after the attempts = %+v", rs)
	}
}

// A person can do all of it, in the admin UI's order: unlock, then remove.
func TestHumanChangesLockedRules(t *testing.T) {
	ctx := context.Background()
	e := newLockEnv(t)
	if err := e.human.RemoveRule(ctx, e.sv.ID, e.locked.ID); !Is(err, KindForbidden) || !strings.Contains(err.Error(), "unlock it") {
		t.Fatalf("removing a locked rule without unlocking: %v", err)
	}
	if err := e.human.SetRuleLocked(ctx, e.sv.ID, e.locked.ID, false); err != nil {
		t.Fatal(err)
	}
	if err := e.human.RemoveRule(ctx, e.sv.ID, e.locked.ID); err != nil {
		t.Fatal(err)
	}
	// A server with locks can be deleted by a person, its rules with it.
	if _, err := e.human.AddRule(ctx, e.sv.ID, RuleInput{Pattern: "x", Locked: true}); err != nil {
		t.Fatal(err)
	}
	if err := e.human.DeleteServer(ctx, e.sv.ID); err != nil {
		t.Fatal(err)
	}
}

// Rules scoped to one namespace: automation cannot widen who escapes them.
func TestScopedLockGuardsProfiles(t *testing.T) {
	ctx := context.Background()
	e := newLockEnv(t)
	if _, err := e.human.AddRule(ctx, e.sv.ID, RuleInput{Pattern: "get_me", NamespaceID: e.ns.ID, Locked: true}); err != nil {
		t.Fatal(err)
	}
	other, err := e.bot.CreateNamespace(ctx, NamespaceInput{Slug: ptr("other"), Name: ptr("Other")})
	if err != nil {
		t.Fatalf("an empty namespace: %v", err)
	}
	_, _, err = e.bot.CreateAPIKey(ctx, other.ID, "k")
	e.refused(t, "mint a key", err)
	e.refused(t, "map an identity", e.bot.AddNamespaceIdentity(ctx, other.ID, "tag:bot"))
	e.refused(t, "add a member", errOf(e.bot.UpdateNamespace(ctx, other.ID, NamespaceInput{Servers: &[]int64{e.sv.ID}})))
	_, err = e.bot.CreateNamespace(ctx, NamespaceInput{Slug: ptr("x"), Name: ptr("X"), Servers: &[]int64{e.sv.ID}})
	e.refused(t, "a namespace with members", err)
	e.refused(t, "delete the scoped namespace", e.bot.DeleteNamespace(ctx, e.ns.ID))
	// Taking access away stays allowed.
	if _, err := e.bot.UpdateNamespace(ctx, e.ns.ID, NamespaceInput{Servers: &[]int64{}}); err != nil {
		t.Fatalf("removing members: %v", err)
	}
	// Without scoped locks, keys can be minted again.
	if err := e.human.SetRuleLocked(ctx, e.sv.ID, e.rules(t)[1].ID, false); err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.bot.CreateAPIKey(ctx, other.ID, "k"); err != nil {
		t.Fatalf("key after unlocking: %v", err)
	}
}

// The kind switch can be locked like a rule.
func TestKindLock(t *testing.T) {
	ctx := context.Background()
	e := newLockEnv(t)
	if _, _, err := e.human.UpdateServer(ctx, e.sv.ID, ServerInput{BlockKind: ptr(store.BlockWrite)}); err != nil {
		t.Fatal(err)
	}
	e.refused(t, "lock by automation", e.bot.SetKindLocked(ctx, e.sv.ID, true))
	if err := e.human.SetKindLocked(ctx, e.sv.ID, true); err != nil {
		t.Fatal(err)
	}
	e.refused(t, "switch off", second(e.bot.UpdateServer(ctx, e.sv.ID, ServerInput{BlockKind: ptr(store.BlockNone)})))
	e.refused(t, "add an exception", second(e.bot.UpdateServer(ctx, e.sv.ID, ServerInput{KindExcept: []string{"*"}})))
	sv, _ := e.human.Store.GetServer(ctx, e.sv.ID)
	if sv.BlockKind != store.BlockWrite || !sv.KindLocked || len(sv.KindExcept) != 0 {
		t.Fatalf("server = %+v", sv)
	}
	// An unrelated edit keeps the lock: UpdateServer never writes it.
	if _, _, err := e.human.UpdateServer(ctx, e.sv.ID, ServerInput{ToolTimeout: ptr(5)}); err != nil {
		t.Fatal(err)
	}
	if sv, _ := e.human.Store.GetServer(ctx, e.sv.ID); !sv.KindLocked {
		t.Fatal("an edit dropped the kind lock")
	}
}

// With "permissions are human-only", automation changes no permission at
// all, and cannot switch the setting off.
func TestHumanOnlySetting(t *testing.T) {
	ctx := context.Background()
	e := newLockEnv(t)
	e.refused(t, "switch on by automation", e.bot.SetHumanOnly(ctx, true))
	if err := e.human.SetHumanOnly(ctx, true); err != nil {
		t.Fatal(err)
	}
	id := e.sv.ID
	none := store.AuthNone
	_, err := e.bot.AddRule(ctx, id, RuleInput{Pattern: "y"})
	e.refused(t, "add rule", err)
	e.refused(t, "tool filter", second(e.bot.UpdateServer(ctx, id, ServerInput{ToolsAllow: []string{"*"}})))
	e.refused(t, "kind", second(e.bot.UpdateServer(ctx, id, ServerInput{BlockKind: ptr(store.BlockWrite)})))
	_, err = e.bot.CreateServer(ctx, ServerInput{Name: ptr("new"), URL: ptr("https://new.test/mcp"), Transport: ptr(store.TransportStreamableHTTP), AuthMode: &none, Enabled: ptr(true)})
	e.refused(t, "create server", err)
	_, err = e.bot.CreateNamespace(ctx, NamespaceInput{Slug: ptr("n2"), Name: ptr("N2")})
	e.refused(t, "create namespace", err)
	_, _, err = e.bot.CreateAPIKey(ctx, e.ns.ID, "k")
	e.refused(t, "api key", err)
	e.refused(t, "identity", e.bot.AddNamespaceIdentity(ctx, e.ns.ID, "tag:x"))
	e.refused(t, "delete namespace", e.bot.DeleteNamespace(ctx, e.ns.ID))
	e.refused(t, "switch off by automation", e.bot.SetHumanOnly(ctx, false))
	// Not permissions: still allowed.
	if _, _, err := e.bot.UpdateServer(ctx, id, ServerInput{Enabled: ptr(false), ToolTimeout: ptr(9)}); err != nil {
		t.Fatalf("plain edit: %v", err)
	}
	if err := e.human.SetHumanOnly(ctx, false); err != nil {
		t.Fatal(err)
	}
	if _, err := e.bot.AddRule(ctx, id, RuleInput{Pattern: "y"}); err != nil {
		t.Fatalf("after switching off: %v", err)
	}
}

// A setting that cannot be read counts as human-only.
func TestHumanOnlyFailsClosed(t *testing.T) {
	e := newLockEnv(t)
	bad := *e.bot
	bad.Store = brokenSettings{e.bot.Store}
	if _, err := bad.AddRule(context.Background(), e.sv.ID, RuleInput{Pattern: "z"}); !Is(err, KindForbidden) {
		t.Fatalf("err = %v", err)
	}
}

type brokenSettings struct{ Store }

func (brokenSettings) HumanOnly(context.Context) (bool, error) {
	return false, errString("disk I/O error")
}

type errString string

func (e errString) Error() string { return string(e) }

func second[A, B any](_ A, _ B, err error) error { return err }

func errOf[A any](_ A, err error) error { return err }

func TestSameUpstream(t *testing.T) {
	for _, c := range [][2]string{
		{"https://[::ffff:10.0.0.1]/x", "https://10.0.0.1:443/y"},
		{"http://[2001:DB8::0:1]:080/", "http://[2001:db8::1]/"},
		{"https://Host.test.:8443/a", "https://host.test:08443/b"},
	} {
		if SameUpstream(c[0]) != SameUpstream(c[1]) {
			t.Errorf("%s and %s differ: %q %q", c[0], c[1], SameUpstream(c[0]), SameUpstream(c[1]))
		}
	}
	if SameUpstream("https://a.test/") == SameUpstream("https://b.test/") || SameUpstream("https://a.test:8443/") == SameUpstream("https://a.test/") {
		t.Fatal("different hosts or ports match")
	}
}
