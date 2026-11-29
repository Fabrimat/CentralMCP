package admin

import (
	"context"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
)

func TestAdminKeysPage(t *testing.T) {
	e := newEnv(t)
	e.adm.opts.AdminMCP = true
	e.login()
	ctx := context.Background()

	_, body := e.get("/admin/settings")
	if !strings.Contains(body, "https://mcp.example.test/admin/mcp") || !strings.Contains(body, "The endpoint is on.") ||
		!strings.Contains(body, "No admin keys yet.") {
		t.Fatalf("settings page: %s", body)
	}

	resp, body := e.post("/admin/settings/keys", url.Values{"key_name": {"automation"}})
	m := regexp.MustCompile(`value="(cmcpa_[A-Za-z0-9_-]+)"`).FindStringSubmatch(body)
	if resp.StatusCode != http.StatusOK || m == nil || !strings.Contains(body, "automation") {
		t.Fatalf("create: %d %s", resp.StatusCode, body)
	}
	plain := m[1]
	if _, err := e.st.LookupAdminKey(ctx, plain); err != nil {
		t.Fatalf("stored key not found: %v", err)
	}
	// Shown once.
	if _, again := e.get("/admin/settings"); strings.Contains(again, plain) {
		t.Fatal("key shown again")
	}
	if resp, _ := e.post("/admin/settings/keys", url.Values{"key_name": {" "}}); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("blank name: %d", resp.StatusCode)
	}

	// Creating and revoking need no gateway reload.
	keys, _ := e.st.ListAdminKeys(ctx)
	e.post("/admin/settings/keys/"+itoa(keys[0].ID)+"/delete", nil)
	if _, err := e.st.LookupAdminKey(ctx, plain); err == nil {
		t.Fatal("revoked key still valid")
	}
	if resp, _ := e.post("/admin/settings/keys/"+itoa(keys[0].ID)+"/delete", nil); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("second revoke: %d", resp.StatusCode)
	}
	if n := e.reloads.n.Load(); n != 0 {
		t.Fatalf("admin key changes caused %d reloads", n)
	}
}

func TestWebHostChangeAsksForTheSecretsAgain(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.post("/admin/servers", url.Values{"name": {"s"}, "url": {"https://a.test/mcp"}, "transport": {"sse"},
		"auth_mode": {"static"}, "enabled": {"on"}, "static_bearer": {markerBearer}})
	sv, _ := e.st.GetServerByName(context.Background(), "s")
	path := "/admin/servers/" + itoa(sv.ID)
	form := func(u string, extra url.Values) url.Values {
		v := url.Values{"name": {"s"}, "url": {u}, "transport": {"sse"}, "auth_mode": {"static"}, "enabled": {"on"}}
		for k, x := range extra {
			v[k] = x
		}
		return v
	}
	resp, body := e.post(path, form("https://b.test/mcp", nil))
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(body, "another host") {
		t.Fatalf("host change: %d", resp.StatusCode)
	}
	if got, _ := e.st.GetServer(context.Background(), sv.ID); got.URL != "https://a.test/mcp" || got.StaticBearer != markerBearer {
		t.Fatalf("refused move changed the row: %+v", got)
	}
	e.post(path, form("https://a.test/other", nil))
	e.post(path, form("https://b.test/mcp", url.Values{"static_bearer": {"fresh"}}))
	if got, _ := e.st.GetServer(context.Background(), sv.ID); got.URL != "https://b.test/mcp" || got.StaticBearer != "fresh" {
		t.Fatalf("after retyping: %+v", got)
	}
}
