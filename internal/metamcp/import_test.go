package metamcp

import (
	"context"
	"crypto/rand"
	"errors"
	"strings"
	"testing"

	"github.com/Fabrimat/CentralMCP/internal/store"
)

const dbExport = `{
  "mcp_servers": [
    {"uuid": "s1", "name": "github", "type": "STREAMABLE_HTTP", "url": "https://gh.example/mcp", "bearer_token": "BEARER-MARK", "headers": {}, "env": {}},
    {"uuid": "s2", "name": "linear__v2", "type": "SSE", "url": "https://linear.example/sse", "bearer_token": null, "headers": {"X-Key": "HEADER-MARK", "Host": "evil"}},
    {"uuid": "s3", "name": "notion", "type": "STREAMABLE_HTTP", "url": "https://notion.example/mcp", "bearer_token": null, "headers": {}},
    {"uuid": "s4", "name": "local-files", "type": "STDIO", "url": null, "command": "npx", "headers": {}},
    {"uuid": "s5", "name": "public", "type": "STREAMABLE_HTTP", "url": "https://public.example/mcp", "bearer_token": "", "headers": {}},
    {"uuid": "s6", "name": "broken", "type": "STREAMABLE_HTTP", "url": "not a url", "headers": {}}
  ],
  "namespaces": [
    {"uuid": "n1", "name": "Work Stuff"},
    {"uuid": "n2", "name": "existing"}
  ],
  "namespace_server_mappings": [
    {"namespace_uuid": "n1", "mcp_server_uuid": "s1", "status": "ACTIVE"},
    {"namespace_uuid": "n1", "mcp_server_uuid": "s2", "status": "ACTIVE"},
    {"namespace_uuid": "n1", "mcp_server_uuid": "s3", "status": "ACTIVE"},
    {"namespace_uuid": "n1", "mcp_server_uuid": "s5", "status": "INACTIVE"},
    {"namespace_uuid": "n1", "mcp_server_uuid": "s4", "status": "ACTIVE"}
  ],
  "oauth_sessions": [
    {"mcp_server_uuid": "s3", "has_tokens": true, "tokens": {"access_token": "OAUTH-TOKEN-MARK"}},
    {"mcp_server_uuid": "s5", "has_tokens": false}
  ]
}`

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

func TestImportDatabaseExport(t *testing.T) {
	st := newStore(t)
	ctx := context.Background()
	if err := st.CreateNamespace(ctx, &store.Namespace{Slug: "existing", Name: "Existing"}); err != nil {
		t.Fatal(err)
	}
	e, err := Parse(strings.NewReader(dbExport))
	if err != nil {
		t.Fatal(err)
	}

	// A dry run writes nothing.
	rep, err := Import(ctx, st, e, true)
	if err != nil {
		t.Fatal(err)
	}
	if svs, _ := st.ListServers(ctx); len(svs) != 0 {
		t.Fatal("dry run wrote servers")
	}
	dry := strings.Join(rep.Lines, "\n")

	rep, err = Import(ctx, st, e, false)
	if err != nil {
		t.Fatal(err)
	}
	report := strings.Join(rep.Lines, "\n")
	if report != dry {
		t.Fatalf("dry run and import differ:\n%s\n---\n%s", dry, report)
	}
	for _, m := range []string{"BEARER-MARK", "HEADER-MARK", "OAUTH-TOKEN-MARK"} {
		if strings.Contains(report, m) {
			t.Fatalf("report shows a secret: %s", report)
		}
	}

	get := func(name string) *store.Server {
		t.Helper()
		svs, _ := st.ListServers(ctx)
		for _, sv := range svs {
			if sv.Name == name {
				return sv
			}
		}
		t.Fatalf("server %q not imported:\n%s", name, report)
		return nil
	}
	gh := get("github")
	if gh.AuthMode != store.AuthStatic || gh.StaticBearer != "BEARER-MARK" || gh.Transport != store.TransportStreamableHTTP {
		t.Fatalf("github = %+v", gh)
	}
	lin := get("linear_v2") // "__" is the tool separator
	if lin.AuthMode != store.AuthStatic || lin.StaticHeaders["X-Key"] != "HEADER-MARK" || lin.StaticHeaders["Host"] != "" || lin.Transport != store.TransportSSE {
		t.Fatalf("linear = %+v", lin)
	}
	notion := get("notion")
	if notion.AuthMode != store.AuthOAuth {
		t.Fatalf("notion = %+v", notion)
	}
	if _, err := st.GetOAuthCredentials(ctx, notion.ID); err == nil {
		t.Fatal("oauth tokens were imported")
	}
	// An unfinished OAuth attempt does not make a server oauth.
	if pub := get("public"); pub.AuthMode != store.AuthNone {
		t.Fatalf("public = %+v", pub)
	}
	if !strings.Contains(report, "unfinished OAuth attempt") {
		t.Errorf("report does not mention the unfinished attempt:\n%s", report)
	}
	for _, want := range []string{"STDIO servers are not supported", `skip server "broken"`, "connect it in the admin UI",
		`keep namespace "existing"`, "inactive mapping", "dropped reserved headers Host"} {
		if !strings.Contains(report, want) {
			t.Errorf("report lacks %q:\n%s", want, report)
		}
	}
	if len(rep.OAuth) != 1 || rep.OAuth[0] != "notion" {
		t.Fatalf("oauth list = %v", rep.OAuth)
	}

	ns, err := st.GetNamespaceBySlug(ctx, "work-stuff")
	if err != nil {
		t.Fatal(err)
	}
	members, _ := st.ListNamespaceServers(ctx, ns.ID)
	var names []string
	for _, m := range members {
		names = append(names, m.Name)
	}
	if strings.Join(names, ",") != "github,linear_v2,notion" {
		t.Fatalf("members = %v", names)
	}

	// Importing again keeps what exists.
	rep, err = Import(ctx, st, e, false)
	if err != nil {
		t.Fatal(err)
	}
	if svs, _ := st.ListServers(ctx); len(svs) != 4 {
		t.Fatalf("second import created duplicates: %d servers", len(svs))
	}
}

func TestImportServerList(t *testing.T) {
	st := newStore(t)
	e, err := Parse(strings.NewReader(`{"mcpServers": {
		"docs": {"type": "streamable_http", "url": "https://docs.example/mcp"},
		"tool": {"command": "uvx", "args": ["x"]}
	}}`))
	if err != nil {
		t.Fatal(err)
	}
	rep, err := Import(context.Background(), st, e, false)
	if err != nil {
		t.Fatal(err)
	}
	svs, _ := st.ListServers(context.Background())
	if len(svs) != 1 || svs[0].Name != "docs" || svs[0].AuthMode != store.AuthNone {
		t.Fatalf("servers = %+v\n%v", svs, rep.Lines)
	}
}

func TestParseRejectsOtherFiles(t *testing.T) {
	for _, in := range []string{`{}`, `[]`, `not json`} {
		if _, err := Parse(strings.NewReader(in)); err == nil {
			t.Errorf("Parse(%q) accepted", in)
		}
	}
}

func TestNames(t *testing.T) {
	for in, want := range map[string]string{
		"github": "github", "a__b": "a_b", "-x-": "x", "a b.c": "a-b-c", "": "server", "__": "server",
	} {
		if got := serverName(in); got != want {
			t.Errorf("serverName(%q) = %q, want %q", in, got, want)
		}
	}
	for in, want := range map[string]string{"Work Stuff": "work-stuff", "ÄÖ": "namespace", "a--b": "a-b"} {
		if got := slug(in); got != want {
			t.Errorf("slug(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestImportNamespaceDescriptions(t *testing.T) {
	st := newStore(t)
	ctx := context.Background()
	long := strings.Repeat("é", store.MaxDescriptionChars+10)
	e, err := Parse(strings.NewReader(`{"mcp_servers": [{"uuid": "s", "name": "x", "type": "STREAMABLE_HTTP", "url": "https://x.example/mcp", "headers": {}}], "namespaces": [
		{"uuid": "a", "name": "With", "description": "  Notes tools.  "},
		{"uuid": "b", "name": "Null", "description": null},
		{"uuid": "c", "name": "Missing"},
		{"uuid": "d", "name": "Long", "description": "` + long + `"}
	], "namespace_server_mappings": []}`))
	if err != nil {
		t.Fatal(err)
	}
	rep, err := Import(ctx, st, e, false)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]int{"with": len("Notes tools."), "null": 0, "missing": 0, "long": store.MaxDescriptionChars}
	for slug, n := range want {
		ns, err := st.GetNamespaceBySlug(ctx, slug)
		if err != nil {
			t.Fatalf("namespace %s: %v", slug, err)
		}
		if got := len([]rune(ns.Description)); got != n {
			t.Errorf("%s: description has %d characters, want %d", slug, got, n)
		}
	}
	if !strings.Contains(strings.Join(rep.Lines, "\n"), "description cut") {
		t.Fatalf("no note about the cut: %v", rep.Lines)
	}
}

// An imported header must pass the admin's checks; a server with one that
// does not is skipped and reported, not stored to fail every connect.
func TestImportRejectsInvalidHeaders(t *testing.T) {
	st := newStore(t)
	e, err := Parse(strings.NewReader(`{"mcpServers": {
		"spaced": {"type": "streamable_http", "url": "https://a.example/mcp", "headers": {"X Key": "v"}},
		"newline": {"type": "streamable_http", "url": "https://b.example/mcp", "headers": {"X-Key": "VALUE-MARK\nInjected: 1"}},
		"good": {"type": "streamable_http", "url": "https://c.example/mcp", "headers": {"X-Key": "v", "Accept": "text/plain"}}
	}}`))
	if err != nil {
		t.Fatal(err)
	}
	rep, err := Import(context.Background(), st, e, false)
	if err != nil {
		t.Fatal(err)
	}
	svs, _ := st.ListServers(context.Background())
	if len(svs) != 1 || svs[0].Name != "good" || svs[0].StaticHeaders["X-Key"] != "v" || svs[0].StaticHeaders["Accept"] != "" {
		t.Fatalf("servers = %+v\n%v", svs, rep.Lines)
	}
	text := strings.Join(rep.Lines, "\n")
	for _, want := range []string{
		`skip server "spaced": The header name "X Key" is not valid.`,
		`skip server "newline": Headers cannot contain line breaks or control characters.`,
		"dropped reserved headers Accept",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("report misses %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "VALUE-MARK") {
		t.Fatalf("a header value reached the report:\n%s", text)
	}
}

func TestImportRespectsLocks(t *testing.T) {
	st := newStore(t)
	ctx := context.Background()
	sv := &store.Server{Name: "docs", URL: "https://docs.example/mcp", Transport: store.TransportStreamableHTTP, AuthMode: store.AuthNone, Enabled: true}
	if err := st.CreateServer(ctx, sv); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateRule(ctx, &store.Rule{ServerID: sv.ID, Target: store.RuleTool, Pattern: "x", Locked: true}); err != nil {
		t.Fatal(err)
	}
	e, err := Parse(strings.NewReader(`{"mcpServers": {"docs2": {"type": "streamable_http", "url": "https://DOCS.example/mcp/"}}}`))
	if err != nil {
		t.Fatal(err)
	}
	rep, err := Import(ctx, st, e, false)
	if err != nil || !strings.Contains(strings.Join(rep.Lines, "\n"), "reaches the same upstream and has locked rules") {
		t.Fatalf("twin: %v %v", err, rep)
	}
	if svs, _ := st.ListServers(ctx); len(svs) != 1 {
		t.Fatal("the twin was imported")
	}
	if err := st.SetHumanOnly(ctx, true); err != nil {
		t.Fatal(err)
	}
	if _, err := Import(ctx, st, e, true); !errors.Is(err, ErrHumanOnly) {
		t.Fatalf("human-only: %v", err)
	}
}
