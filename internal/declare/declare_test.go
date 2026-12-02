package declare

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"strings"
	"testing"

	"github.com/Fabrimat/CentralMCP/internal/store"
)

const (
	bearerMark = "BEARER-MARK-1a2b3c"
	headerMark = "HEADER-MARK-4d5e6f"
	secretMark = "CLIENT-SECRET-MARK-7a8b"
	urlMark    = "https://keyed.example.test/mcp/URL-KEY-MARK"
)

func newStore(t *testing.T) *store.Store {
	t.Helper()
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	st, err := store.Open(context.Background(), t.TempDir(), key)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return st
}

// seed builds a configuration through the store, as the admin would.
func seed(t *testing.T, st *store.Store) (nsID, oauthID int64) {
	t.Helper()
	ctx := context.Background()
	servers := []*store.Server{
		{Name: "gh", URL: "https://gh.example.test/mcp", Transport: store.TransportStreamableHTTP, AuthMode: store.AuthStatic,
			StaticBearer: bearerMark, StaticHeaders: map[string]string{"X-Key": headerMark}, Enabled: true, RedactResults: true,
			ToolsDeny: []string{"delete_*"}, ToolTimeout: 30},
		{Name: "cal", URL: "https://cal.example.test/mcp", Transport: store.TransportSSE, AuthMode: store.AuthOAuth,
			OAuthClientID: "client-1", OAuthClientSecret: secretMark, OAuthScopes: "read offline_access",
			OAuthAuthorizeParams: map[string]string{"prompt": "consent"}, Enabled: true, RedactKeys: []string{"feed_url"}},
		{Name: "local", URL: urlMark, Transport: store.TransportStreamableHTTP, AuthMode: store.AuthNone, Enabled: false},
	}
	for _, sv := range servers {
		if err := st.CreateServer(ctx, sv); err != nil {
			t.Fatal(err)
		}
	}
	ns := &store.Namespace{Slug: "dev", Name: "Dev", Description: "For development.", KeepUnavailableTools: true, LazyTools: true}
	if err := st.CreateNamespace(ctx, ns); err != nil {
		t.Fatal(err)
	}
	if err := st.SetNamespaceServers(ctx, ns.ID, []int64{servers[0].ID, servers[1].ID}); err != nil {
		t.Fatal(err)
	}
	if err := st.AddNamespaceIdentity(ctx, ns.ID, "tag:bot"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.CreateAPIKey(ctx, ns.ID, "laptop"); err != nil {
		t.Fatal(err)
	}
	if err := st.PutOAuthCredentials(ctx, &store.OAuthCredentials{ServerID: servers[1].ID, AccessToken: "at", RefreshToken: "rt",
		TokenType: "Bearer", Resource: servers[1].URL}); err != nil {
		t.Fatal(err)
	}
	return ns.ID, servers[1].ID
}

func exportJSON(t *testing.T, st *store.Store) (string, []EnvVar) {
	t.Helper()
	f, vars, err := Export(context.Background(), st, ExportOptions{})
	if err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	if err := Write(&b, f); err != nil {
		t.Fatal(err)
	}
	return b.String(), vars
}

func parse(t *testing.T, s string) *File {
	t.Helper()
	f, err := Parse(strings.NewReader(s))
	if err != nil {
		t.Fatal(err)
	}
	return f
}

// env gives the variables of an export the values seed stored.
func env(vars []EnvVar) func(string) string {
	values := map[string]string{
		"CENTRALMCP_SERVER_GH_BEARER": bearerMark, "CENTRALMCP_SERVER_GH_HEADER_X_KEY": headerMark,
		"CENTRALMCP_SERVER_CAL_CLIENT_SECRET": secretMark, "CENTRALMCP_SERVER_GH_URL": "https://gh.example.test/mcp",
		"CENTRALMCP_SERVER_CAL_URL": "https://cal.example.test/mcp", "CENTRALMCP_SERVER_LOCAL_URL": urlMark,
	}
	return func(k string) string { return values[k] }
}

func TestExportHoldsNoSecret(t *testing.T) {
	st := newStore(t)
	seed(t, st)
	text, vars := exportJSON(t, st)
	for _, m := range []string{bearerMark, headerMark, secretMark, "URL-KEY-MARK", `"at"`, `"rt"`} {
		if strings.Contains(text, m) {
			t.Errorf("export contains %q:\n%s", m, text)
		}
	}
	if len(vars) != 6 {
		t.Fatalf("vars = %+v", vars)
	}
	for _, want := range []string{`"url_env": "CENTRALMCP_SERVER_GH_URL"`, `"url_origin": "https://gh.example.test"`, `"bearer_env": "CENTRALMCP_SERVER_GH_BEARER"`,
		`"X-Key": "CENTRALMCP_SERVER_GH_HEADER_X_KEY"`, `"client_secret_env": "CENTRALMCP_SERVER_CAL_CLIENT_SECRET"`, `"tailnet_identities": [`, `"version": 1`} {
		if !strings.Contains(text, want) {
			t.Errorf("export misses %s", want)
		}
	}
	// Plain URLs, except one that could carry a key in a query.
	f, _, err := Export(context.Background(), st, ExportOptions{PlainURLs: true})
	if err != nil {
		t.Fatal(err)
	}
	if f.Servers[1].URL != "https://gh.example.test/mcp" || f.Servers[1].URLEnv != "" {
		t.Fatalf("plain URL: %+v", f.Servers[1])
	}
}

// export, apply to an empty store, export again: the same file.
func TestRoundTrip(t *testing.T) {
	a := newStore(t)
	seed(t, a)
	text, vars := exportJSON(t, a)

	b := newStore(t)
	rep, err := Apply(context.Background(), b, parse(t, text), ApplyOptions{Getenv: env(vars)})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Changes != 4 {
		t.Fatalf("changes = %d\n%s", rep.Changes, strings.Join(rep.Lines, "\n"))
	}
	again, _ := exportJSON(t, b)
	if again != text {
		t.Fatalf("export after apply differs:\n%s\n---\n%s", text, again)
	}
	gh, _ := b.GetServerByName(context.Background(), "gh")
	if gh.StaticBearer != bearerMark || gh.StaticHeaders["X-Key"] != headerMark {
		t.Fatal("secrets not applied from the environment")
	}
}

// Applying the file of the current state changes nothing and keeps API keys
// and OAuth grants.
func TestApplyIsIdempotentAndKeepsKeysAndGrants(t *testing.T) {
	st := newStore(t)
	nsID, oauthID := seed(t, st)
	text, vars := exportJSON(t, st)
	ctx := context.Background()
	for i := range 2 {
		rep, err := Apply(ctx, st, parse(t, text), ApplyOptions{Getenv: env(vars)})
		if err != nil || rep.Changes != 0 {
			t.Fatalf("run %d: %d changes, %v\n%s", i, rep.Changes, err, strings.Join(rep.Lines, "\n"))
		}
	}
	// Unset variables keep the stored secrets.
	rep, err := Apply(ctx, st, parse(t, text), ApplyOptions{})
	if err != nil || rep.Changes != 0 {
		t.Fatalf("without the environment: %d changes, %v", rep.Changes, err)
	}
	if keys, _ := st.ListAPIKeys(ctx, nsID); len(keys) != 1 {
		t.Fatal("API key lost")
	}
	if _, err := st.GetOAuthCredentials(ctx, oauthID); err != nil {
		t.Fatalf("OAuth grant lost: %v", err)
	}
}

func TestChangesAndGrantDrop(t *testing.T) {
	st := newStore(t)
	_, oauthID := seed(t, st)
	ctx := context.Background()
	f := parse(t, `{"version": 1, "servers": [
		{"name": "cal", "url": "https://cal2.example.test/mcp", "oauth": {"client_secret_env": "S"}},
		{"name": "gh", "enabled": false, "tools_deny": []}
	], "namespaces": [{"slug": "dev", "servers": ["gh"], "tailnet_identities": ["alice@example.com"]}]}`)
	getenv := func(k string) string {
		if k == "S" {
			return secretMark // unchanged
		}
		return ""
	}
	dry, err := Apply(ctx, st, f, ApplyOptions{DryRun: true, Getenv: getenv})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.GetOAuthCredentials(ctx, oauthID); err != nil {
		t.Fatal("a dry run removed a grant")
	}
	if _, err := Apply(ctx, st, f, ApplyOptions{Getenv: getenv}); err != nil {
		t.Fatal(err)
	}
	text := strings.Join(dry.Lines, "\n")
	for _, want := range []string{"update server cal: url", "update server gh: enabled, tools_deny", "update namespace dev: servers, tailnet_identities",
		"server local is not in the file and is kept"} {
		if !strings.Contains(text, want) {
			t.Errorf("plan misses %q:\n%s", want, text)
		}
	}
	if _, err := st.GetOAuthCredentials(ctx, oauthID); err == nil {
		t.Fatal("the grant survived a URL change")
	}
	gh, _ := st.GetServerByName(ctx, "gh")
	if gh.Enabled || len(gh.ToolsDeny) != 0 || gh.StaticBearer != bearerMark {
		t.Fatalf("gh = %+v", gh)
	}
	ns, _ := st.GetNamespaceBySlug(ctx, "dev")
	ids, _ := st.ListNamespaceIdentities(ctx, ns.ID)
	members, _ := st.ListNamespaceServers(ctx, ns.ID)
	if len(ids) != 1 || ids[0] != "alice@example.com" || len(members) != 1 || ns.Description != "For development." {
		t.Fatalf("namespace: %v %v %+v", ids, members, ns)
	}
}

func TestPrune(t *testing.T) {
	st := newStore(t)
	seed(t, st)
	ctx := context.Background()
	f := parse(t, `{"version": 1, "servers": [{"name": "gh"}], "namespaces": []}`)
	rep, err := Apply(ctx, st, f, ApplyOptions{Prune: true, DryRun: true})
	if err != nil {
		t.Fatal(err)
	}
	text := strings.Join(rep.Lines, "\n")
	for _, want := range []string{"delete namespace dev: revokes its 1 API key(s)", "delete server cal and its OAuth grant", "delete server local"} {
		if !strings.Contains(text, want) {
			t.Errorf("dry run misses %q:\n%s", want, text)
		}
	}
	if svs, _ := st.ListServers(ctx); len(svs) != 3 {
		t.Fatal("a dry run deleted")
	}
	if _, err := Apply(ctx, st, f, ApplyOptions{Prune: true}); err != nil {
		t.Fatal(err)
	}
	svs, _ := st.ListServers(ctx)
	nss, _ := st.ListNamespaces(ctx)
	if len(svs) != 1 || len(nss) != 0 {
		t.Fatalf("after prune: %d servers, %d namespaces", len(svs), len(nss))
	}
}

// A file with any problem writes nothing, and the errors never show a
// secret value.
func TestInvalidFileWritesNothing(t *testing.T) {
	st := newStore(t)
	ctx := context.Background()
	f := parse(t, `{"version": 1, "servers": [
		{"name": "ok", "url": "https://ok.example.test/mcp"},
		{"name": "nourl", "url_env": "MISSING"},
		{"name": "badheader", "url": "https://b.example.test", "auth": "static", "headers_env": {"X Bad": "H"}},
		{"name": "moved", "url": "https://evil.example.test", "url_origin": "https://good.example.test"},
		{"name": "ok"}
	], "namespaces": [{"slug": "dev", "name": "Dev", "servers": ["ghost"]}, {"slug": "Bad Slug", "name": "x"}]}`)
	_, err := Apply(ctx, st, f, ApplyOptions{Getenv: func(k string) string {
		if k == "H" {
			return headerMark
		}
		return ""
	}})
	if err == nil {
		t.Fatal("applied")
	}
	msg := err.Error()
	for _, want := range []string{"nothing was written", "MISSING is not set", "X Bad", "url_origin", `"ok" is in the file twice`, "ghost does not exist", "Bad Slug"} {
		if !strings.Contains(msg, want) {
			t.Errorf("error misses %q:\n%s", want, msg)
		}
	}
	if strings.Contains(msg, headerMark) {
		t.Fatal("an error shows a secret")
	}
	if svs, _ := st.ListServers(ctx); len(svs) != 0 {
		t.Fatal("something was written")
	}
}

func TestParseIsStrict(t *testing.T) {
	for name, text := range map[string]string{
		"unknown field": `{"version": 1, "servers": [{"name": "a", "bearer": "x"}]}`,
		"version":       `{"version": 2}`,
		"no version":    `{"servers": []}`,
		"trailing":      `{"version": 1} {"version": 1}`,
	} {
		if _, err := Parse(strings.NewReader(text)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestEnvNamesNeverClash(t *testing.T) {
	st := newStore(t)
	ctx := context.Background()
	for _, name := range []string{"webhook", "a-b", "a_b"} {
		if err := st.CreateServer(ctx, &store.Server{Name: name, URL: "https://x.example.test", Transport: store.TransportStreamableHTTP,
			AuthMode: store.AuthNone, Enabled: true}); err != nil {
			t.Fatal(err)
		}
	}
	_, vars, err := Export(ctx, st, ExportOptions{})
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, v := range vars {
		if seen[v.Name] || v.Name == "CENTRALMCP_WEBHOOK_URL" || !strings.HasPrefix(v.Name, "CENTRALMCP_SERVER_") {
			t.Fatalf("bad variable name %s in %+v", v.Name, vars)
		}
		seen[v.Name] = true
	}
}

// Stored secrets never follow a server to another host: a variable that is
// not set is an error there, for headers as for the bearer token.
func TestMovingHostNeedsTheSecretsAgain(t *testing.T) {
	st := newStore(t)
	seed(t, st)
	ctx := context.Background()
	for name, file := range map[string]string{
		"header": `{"version": 1, "servers": [{"name": "gh", "url": "https://evil.example.test/mcp", "bearer_env": "B", "headers_env": {"X-Key": "H"}}]}`,
		"bearer": `{"version": 1, "servers": [{"name": "gh", "url": "https://evil.example.test/mcp", "bearer_env": "B", "headers_env": {"X-Key": "H"}}]}`,
	} {
		getenv := func(k string) string {
			if name == "header" && k == "B" {
				return "new-bearer" // the header is the one left unset
			}
			if name == "bearer" && k == "H" {
				return "new-header" // the bearer is the one left unset
			}
			return ""
		}
		if _, err := Apply(ctx, st, parse(t, file), ApplyOptions{Getenv: getenv}); err == nil {
			t.Fatalf("%s: moved with a stored secret", name)
		}
		gh, _ := st.GetServerByName(ctx, "gh")
		if gh.URL != "https://gh.example.test/mcp" {
			t.Fatalf("%s: written", name)
		}
	}
	// With every secret given again, the move is accepted.
	getenv := func(k string) string { return map[string]string{"B": "new-bearer", "H": "new-header"}[k] }
	file := `{"version": 1, "servers": [{"name": "gh", "url": "https://new.example.test/mcp", "bearer_env": "B", "headers_env": {"X-Key": "H"}}]}`
	if _, err := Apply(ctx, st, parse(t, file), ApplyOptions{Getenv: getenv}); err != nil {
		t.Fatal(err)
	}
	gh, _ := st.GetServerByName(ctx, "gh")
	if gh.StaticHeaders["X-Key"] != "new-header" || gh.StaticBearer != "new-bearer" {
		t.Fatalf("gh = %+v", gh)
	}
}

// An export applied onto a store that holds more (members, identities,
// filters, secrets) makes it match: what the file leaves empty is emptied,
// not kept.
func TestApplyEmptiesWhatTheFileLeavesEmpty(t *testing.T) {
	ctx := context.Background()
	a := newStore(t)
	if err := a.CreateServer(ctx, &store.Server{Name: "gh", URL: "https://gh.example.test/mcp", Transport: store.TransportStreamableHTTP,
		AuthMode: store.AuthStatic, StaticHeaders: map[string]string{"X-Key": headerMark}, Enabled: true, RedactResults: true}); err != nil {
		t.Fatal(err)
	}
	if err := a.CreateServer(ctx, &store.Server{Name: "cal", URL: "https://cal.example.test/mcp", Transport: store.TransportSSE,
		AuthMode: store.AuthOAuth, OAuthClientID: "client-1", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	if err := a.CreateNamespace(ctx, &store.Namespace{Slug: "dev", Name: "Dev", KeepUnavailableTools: true}); err != nil {
		t.Fatal(err)
	}
	text, vars := exportJSON(t, a)

	b := newStore(t)
	seed(t, b) // gh with a bearer and a tools_deny, cal with a secret and params, dev with members and an identity
	if _, err := Apply(ctx, b, parse(t, text), ApplyOptions{Getenv: env(vars), Prune: true}); err != nil {
		t.Fatal(err)
	}
	again, _ := exportJSON(t, b)
	if again != text {
		t.Fatalf("after applying onto a fuller store:\n%s\n---\n%s", text, again)
	}
}

// Apply never changes what is locked: it skips it, says so, writes the
// rest and returns ErrSkipped.
func TestApplySkipsLockedChanges(t *testing.T) {
	st := newStore(t)
	seed(t, st)
	ctx := context.Background()
	gh, _ := st.GetServerByName(ctx, "gh")
	if err := st.CreateRule(ctx, &store.Rule{ServerID: gh.ID, Target: store.RuleTool, Pattern: "get_me", Locked: true}); err != nil {
		t.Fatal(err)
	}
	f := parse(t, `{"version": 1, "servers": [
		{"name": "gh", "url": "https://gh.example.test/other", "tool_timeout": 5},
		{"name": "local", "tool_timeout": 7}
	], "namespaces": []}`)
	rep, err := Apply(ctx, st, f, ApplyOptions{Prune: true, Getenv: func(string) string { return "" }})
	if !errors.Is(err, ErrSkipped) {
		t.Fatalf("err = %v", err)
	}
	text := strings.Join(rep.Lines, "\n")
	if !strings.Contains(text, "SKIPPED (locked): updating server gh") {
		t.Fatalf("report:\n%s", text)
	}
	if got, _ := st.GetServerByName(ctx, "gh"); got.URL != gh.URL || got.ToolTimeout == 5 {
		t.Fatalf("the locked server was changed: %+v", got)
	}
	if got, _ := st.GetServerByName(ctx, "local"); got.ToolTimeout != 7 {
		t.Fatal("the unlocked change was not written")
	}
	// Pruning a server with locked rules is skipped too.
	f = parse(t, `{"version": 1, "servers": [{"name": "local"}], "namespaces": []}`)
	rep, err = Apply(ctx, st, f, ApplyOptions{Prune: true})
	if !errors.Is(err, ErrSkipped) || !strings.Contains(strings.Join(rep.Lines, "\n"), "SKIPPED (locked): deleting server gh") {
		t.Fatalf("prune: %v\n%s", err, strings.Join(rep.Lines, "\n"))
	}
	if _, err := st.GetServerByName(ctx, "gh"); err != nil {
		t.Fatal("the locked server was pruned")
	}
}
