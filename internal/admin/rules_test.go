package admin

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/Fabrimat/CentralMCP/internal/store"
)

// The server page lists every tool with a per-tool switch, and takes rules
// with argument conditions.
func TestToolSwitchAndRulesForm(t *testing.T) {
	e := newEnv(t)
	e.login()
	ctx := context.Background()
	sv := &store.Server{Name: "cu", URL: "https://cu.test/mcp", Transport: store.TransportStreamableHTTP, AuthMode: store.AuthNone, Enabled: true}
	if err := e.store().CreateServer(ctx, sv); err != nil {
		t.Fatal(err)
	}
	if err := e.store().PutServerCatalog(ctx, &store.ServerCatalog{ServerID: sv.ID, URL: sv.URL,
		ToolsJSON: `[{"name":"get_me"},{"name":"execute_operator","annotations":{"readOnlyHint":true}}]`}); err != nil {
		t.Fatal(err)
	}
	path := "/admin/servers/" + itoa(sv.ID)
	_, body := e.get(path)
	if strings.Count(body, `<button type="submit" class="danger">Block</button>`) != 2 || !strings.Contains(body, "read-only") {
		t.Fatalf("tool switches missing: %s", body)
	}

	resp, _ := e.post(path+"/tools/block", url.Values{"tool": {"get_me"}, "blocked": {"1"}})
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("block: %d", resp.StatusCode)
	}
	got, _ := e.store().GetServer(ctx, sv.ID)
	if len(got.Rules) != 1 || got.Rules[0].Pattern != "get_me" || !got.Rules[0].Whole() {
		t.Fatalf("rules = %+v", got.Rules)
	}
	_, body = e.get(path)
	if !strings.Contains(body, "Unblock") || !strings.Contains(body, "1 hidden") {
		t.Fatalf("blocked tool not shown: %s", body)
	}
	e.post(path+"/tools/block", url.Values{"tool": {"get_me"}, "blocked": {"0"}})
	if got, _ := e.store().GetServer(ctx, sv.ID); len(got.Rules) != 0 {
		t.Fatalf("unblock left %+v", got.Rules)
	}

	e.post(path+"/rules", url.Values{"pattern": {"execute_operator"}, "conditions": {"model in automation\r\noperator in delete, delete_many"}, "note": {"no deletes"}})
	got, _ = e.store().GetServer(ctx, sv.ID)
	if len(got.Rules) != 1 || got.Rules[0].Describe() != "rule 2 (tool execute_operator when model in automation and operator in delete, delete_many)" {
		t.Fatalf("rules = %+v", got.Rules)
	}
	_, body = e.get(path)
	if !strings.Contains(body, "some calls blocked") || !strings.Contains(body, "no deletes") {
		t.Fatalf("rule not shown: %s", body)
	}
	// A malformed condition is refused with a message, nothing is stored.
	resp, body = e.post(path+"/rules", url.Values{"pattern": {"x"}, "conditions": {"operator is delete"}})
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(body, "write &lt;argument&gt; in &lt;values&gt;") {
		t.Fatalf("bad rule: %d", resp.StatusCode)
	}
	e.post(path+"/rules/"+itoa(got.Rules[0].ID)+"/delete", url.Values{})
	if got, _ := e.store().GetServer(ctx, sv.ID); len(got.Rules) != 0 {
		t.Fatalf("delete left %+v", got.Rules)
	}
}

func TestKindSwitchForm(t *testing.T) {
	e := newEnv(t)
	e.login()
	ctx := context.Background()
	base := url.Values{"name": {"k"}, "url": {"https://k.test/mcp"}, "transport": {"streamable_http"}, "auth_mode": {"none"}, "enabled": {"on"},
		"tools_allow": {""}, "tools_deny": {""}, "redact_results": {"on"}, "block_kind": {"write"}, "kind_except": {"create_*\r\n"}}
	e.post("/admin/servers", base)
	sv, err := e.store().GetServerByName(ctx, "k")
	if err != nil || sv.BlockKind != store.BlockWrite || len(sv.KindExcept) != 1 || sv.KindExcept[0] != "create_*" {
		t.Fatalf("stored %+v %v", sv, err)
	}
	if err := e.store().PutServerCatalog(ctx, &store.ServerCatalog{ServerID: sv.ID, URL: sv.URL,
		ToolsJSON: `[{"name":"get_x","annotations":{"readOnlyHint":true}},{"name":"drop_x"},{"name":"create_x"}]`}); err != nil {
		t.Fatal(err)
	}
	_, body := e.get("/admin/servers/" + itoa(sv.ID))
	if !strings.Contains(body, `<option value="write" selected>`) || !strings.Contains(body, "hidden by the kind switch: it has no annotations") ||
		!strings.Contains(body, "3 tools, 1 hidden") {
		t.Fatalf("page: %s", body)
	}
	resp, _ := e.post("/admin/servers/"+itoa(sv.ID), func() url.Values {
		v := url.Values{}
		for k, s := range base {
			v[k] = s
		}
		v["block_kind"] = []string{"bogus"}
		return v
	}())
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("bogus kind: %d", resp.StatusCode)
	}
}

func TestPromptAndResourceRulesForm(t *testing.T) {
	e := newEnv(t)
	e.login()
	ctx := context.Background()
	sv := &store.Server{Name: "r", URL: "https://r.test/mcp", Transport: store.TransportStreamableHTTP, AuthMode: store.AuthNone, Enabled: true}
	if err := e.store().CreateServer(ctx, sv); err != nil {
		t.Fatal(err)
	}
	path := "/admin/servers/" + itoa(sv.ID)
	_, body := e.get(path)
	if !strings.Contains(body, `<option value="resource">`) || !strings.Contains(body, "Prompts and resources are listed while the server is connected") {
		t.Fatalf("page: %s", body)
	}
	e.post(path+"/rules", url.Values{"target": {"resource"}, "pattern": {"file:///private/*"}})
	e.post(path+"/tools/block", url.Values{"target": {"prompt"}, "tool": {"secret"}, "blocked": {"1"}})
	got, _ := e.store().GetServer(ctx, sv.ID)
	if len(got.Rules) != 2 || got.Rules[0].Target != store.RuleResource || got.Rules[1].Target != store.RulePrompt {
		t.Fatalf("rules = %+v", got.Rules)
	}
	resp, _ := e.post(path+"/rules", url.Values{"target": {"prompt"}, "pattern": {"x"}, "conditions": {"a in b"}})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("conditions on a prompt rule: %d", resp.StatusCode)
	}
}

func TestRuleScopeForm(t *testing.T) {
	e := newEnv(t)
	e.login()
	ctx := context.Background()
	sv := &store.Server{Name: "s", URL: "https://s.test/mcp", Transport: store.TransportStreamableHTTP, AuthMode: store.AuthNone, Enabled: true}
	if err := e.store().CreateServer(ctx, sv); err != nil {
		t.Fatal(err)
	}
	ns := &store.Namespace{Slug: "bots", Name: "Bots"}
	if err := e.store().CreateNamespace(ctx, ns); err != nil {
		t.Fatal(err)
	}
	path := "/admin/servers/" + itoa(sv.ID)
	_, body := e.get(path)
	if !strings.Contains(body, `<option value="`+itoa(ns.ID)+`">bots</option>`) {
		t.Fatalf("no namespace choice: %s", body)
	}
	e.post(path+"/rules", url.Values{"pattern": {"get_me"}, "namespace": {itoa(ns.ID)}})
	got, _ := e.store().GetServer(ctx, sv.ID)
	if len(got.Rules) != 1 || got.Rules[0].NamespaceID != ns.ID {
		t.Fatalf("rules = %+v", got.Rules)
	}
	_, body = e.get(path)
	if !strings.Contains(body, "<td>bots</td>") {
		t.Fatalf("scope not shown: %s", body)
	}
	resp, _ := e.post(path+"/rules", url.Values{"pattern": {"x"}, "namespace": {"999"}})
	if resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusSeeOther {
		if g, _ := e.store().GetServer(ctx, sv.ID); len(g.Rules) != 1 {
			t.Fatalf("a rule for a missing namespace was stored: %+v", g.Rules)
		}
	}
}

// The UI is where locks are set and lifted.
func TestLocksInTheUI(t *testing.T) {
	e := newEnv(t)
	e.login()
	ctx := context.Background()
	sv := &store.Server{Name: "l", URL: "https://l.test/mcp", Transport: store.TransportStreamableHTTP, AuthMode: store.AuthNone, Enabled: true}
	if err := e.store().CreateServer(ctx, sv); err != nil {
		t.Fatal(err)
	}
	path := "/admin/servers/" + itoa(sv.ID)
	e.post(path+"/rules", url.Values{"pattern": {"delete_*"}, "locked": {"on"}})
	got, _ := e.store().GetServer(ctx, sv.ID)
	if len(got.Rules) != 1 || !got.Rules[0].Locked {
		t.Fatalf("rules = %+v", got.Rules)
	}
	rid := itoa(got.Rules[0].ID)
	_, body := e.get(path)
	if !strings.Contains(body, `<span class="badge state-down">locked</span>`) || strings.Contains(body, path+"/rules/"+rid+"/delete") {
		t.Fatalf("a locked rule offers Remove: %s", body)
	}
	// Removing without unlocking is refused, even here.
	resp, _ := e.post(path+"/rules/"+rid+"/delete", url.Values{})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("remove locked: %d", resp.StatusCode)
	}
	e.post(path+"/rules/"+rid+"/lock", url.Values{"locked": {"0"}})
	e.post(path+"/rules/"+rid+"/delete", url.Values{})
	if got, _ := e.store().GetServer(ctx, sv.ID); len(got.Rules) != 0 {
		t.Fatalf("rules = %+v", got.Rules)
	}
	e.post(path+"/kind-lock", url.Values{"locked": {"1"}})
	if got, _ := e.store().GetServer(ctx, sv.ID); !got.KindLocked {
		t.Fatal("kind lock not set")
	}

	_, body = e.get("/admin/settings")
	if !strings.Contains(body, "Make permissions human-only") {
		t.Fatalf("settings: %s", body)
	}
	e.post("/admin/settings/human-only", url.Values{"on": {"1"}})
	if on, _ := e.store().HumanOnly(ctx); !on {
		t.Fatal("human-only not set")
	}
	// The person can still change permissions.
	resp, _ = e.post(path+"/rules", url.Values{"pattern": {"x"}})
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("human change refused: %d", resp.StatusCode)
	}
	_, body = e.get("/admin/settings")
	if !strings.Contains(body, "Allow automation again") {
		t.Fatalf("settings after: %s", body)
	}
}

func TestOAuthAllowPrivateCheckbox(t *testing.T) {
	e := newEnv(t)
	e.login()
	base := url.Values{"name": {"lan"}, "url": {"https://auth.lan/mcp"}, "transport": {"streamable_http"}, "auth_mode": {"oauth"}, "enabled": {"on"},
		"oauth_client_id": {""}, "oauth_allow_private": {"on"}}
	e.post("/admin/servers", base)
	sv, err := e.store().GetServerByName(context.Background(), "lan")
	if err != nil || !sv.OAuthAllowPrivate {
		t.Fatalf("stored %+v %v", sv, err)
	}
	_, body := e.get("/admin/servers/" + itoa(sv.ID))
	if !strings.Contains(body, `name="oauth_allow_private" checked`) {
		t.Fatal("checkbox not shown checked")
	}
	base.Del("oauth_allow_private")
	e.post("/admin/servers/"+itoa(sv.ID), base)
	if sv, _ := e.store().GetServerByName(context.Background(), "lan"); sv.OAuthAllowPrivate {
		t.Fatal("unticking did not switch it off")
	}
}
