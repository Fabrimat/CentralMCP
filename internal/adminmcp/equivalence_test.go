package adminmcp

import (
	"context"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Fabrimat/CentralMCP/internal/store"
)

// webClient drives the web admin of the test environment.
type webClient struct {
	t    *testing.T
	base string
	c    *http.Client
}

var csrfRE = regexp.MustCompile(`name="csrf" value="([^"]+)"`)

func newWebClient(t *testing.T, base string) *webClient {
	jar, _ := cookiejar.New(nil)
	w := &webClient{t: t, base: base, c: &http.Client{Jar: jar}}
	resp, err := w.c.PostForm(base+"/admin/login", url.Values{"password": {"correct horse"}})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return w
}

func (w *webClient) post(path string, form url.Values) (int, string) {
	w.t.Helper()
	resp, err := w.c.Get(w.base + "/admin/servers")
	if err != nil {
		w.t.Fatal(err)
	}
	page, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	m := csrfRE.FindStringSubmatch(string(page))
	if m == nil {
		w.t.Fatalf("no csrf token: %s", page)
	}
	form.Set("csrf", m[1])
	resp, err = w.c.PostForm(w.base+path, form)
	if err != nil {
		w.t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body)
}

// normalised is what must be equal between two servers changed the same way:
// everything stored except identity and times.
func normalised(sv *store.Server) store.Server {
	c := *sv
	c.ID, c.Name = 0, ""
	c.CreatedAt, c.UpdatedAt = time.Time{}, time.Time{}
	return c
}

// TestWebAndMCPProduceTheSameStoredResult applies the same sequence of
// changes to one server through the web form and to another through the MCP
// tools, and compares what is stored, the OAuth disconnects and the reloads
// after every step.
func TestWebAndMCPProduceTheSameStoredResult(t *testing.T) {
	e := newEnv(t)
	cs := e.connect(e.key)
	web := newWebClient(t, e.srv.URL)
	ctx := context.Background()

	type step struct {
		name string
		web  url.Values
		mcp  map[string]any
		tool string
		// wantDisconnects is the number of OAuth disconnects of the step.
		wantDisconnects int32
	}
	form := func(extra url.Values) url.Values {
		v := url.Values{"name": {"w"}, "url": {"https://a.test/mcp"}, "transport": {"streamable_http"}, "enabled": {"on"}}
		for k, vals := range extra {
			v[k] = vals
		}
		return v
	}
	steps := []step{
		{name: "create static", tool: "create_server",
			web: form(url.Values{"auth_mode": {"static"}, "static_bearer": {markerBearer}, "static_headers": {"X-Key: " + markerHeader}}),
			mcp: map[string]any{"url": "https://a.test/mcp", "auth_mode": "static", "static_bearer": markerBearer, "static_headers": map[string]any{"X-Key": markerHeader}}},
		{name: "url change keeps secrets", tool: "update_server",
			web: form(url.Values{"url": {"https://a.test/other"}, "auth_mode": {"static"}}),
			mcp: map[string]any{"url": "https://a.test/other"}},
		{name: "clear bearer", tool: "update_server",
			web: form(url.Values{"url": {"https://a.test/other"}, "auth_mode": {"static"}, "clear_bearer": {"on"}}),
			mcp: map[string]any{"clear_static_bearer": true}},
		{name: "replace headers", tool: "update_server",
			web: form(url.Values{"url": {"https://a.test/other"}, "auth_mode": {"static"}, "static_headers": {"X-New: v2"}}),
			mcp: map[string]any{"static_headers": map[string]any{"X-New": "v2"}}},
		{name: "to oauth drops static secrets", tool: "update_server",
			web: form(url.Values{"url": {"https://a.test/other"}, "transport": {"sse"}, "auth_mode": {"oauth"}, "oauth_client_id": {"cid"},
				"oauth_client_secret": {markerSecret}, "oauth_scopes": {"read"}, "oauth_authorize_params": {"prompt=consent"}}),
			mcp: map[string]any{"transport": "sse", "auth_mode": "oauth", "oauth_client_id": "cid", "oauth_client_secret": markerSecret,
				"oauth_scopes": "read", "oauth_authorize_params": map[string]any{"prompt": "consent"}}},
		{name: "scopes and redirect keep tokens", tool: "update_server",
			web: form(url.Values{"url": {"https://a.test/other"}, "transport": {"sse"}, "auth_mode": {"oauth"}, "oauth_client_id": {"cid"},
				"oauth_scopes": {"write"}, "oauth_redirect_uri": {"http://127.0.0.1:9/cb"}, "oauth_authorize_params": {"prompt=login"}}),
			mcp: map[string]any{"oauth_scopes": "write", "oauth_redirect_uri": "http://127.0.0.1:9/cb", "oauth_authorize_params": map[string]any{"prompt": "login"}}},
		{name: "client secret change drops tokens", tool: "update_server", wantDisconnects: 1,
			web: form(url.Values{"url": {"https://a.test/other"}, "transport": {"sse"}, "auth_mode": {"oauth"}, "oauth_client_id": {"cid"},
				"oauth_client_secret": {"other"}, "oauth_scopes": {"write"}, "oauth_redirect_uri": {"http://127.0.0.1:9/cb"}, "oauth_authorize_params": {"prompt=login"}}),
			mcp: map[string]any{"oauth_client_secret": "other"}},
		{name: "host change needs the secret again", tool: "update_server", wantDisconnects: 1,
			web: form(url.Values{"url": {"https://c.test/mcp"}, "transport": {"sse"}, "auth_mode": {"oauth"}, "oauth_client_id": {"cid"},
				"oauth_client_secret": {"again"}, "oauth_scopes": {"write"}, "oauth_redirect_uri": {"http://127.0.0.1:9/cb"}, "oauth_authorize_params": {"prompt=login"}}),
			mcp: map[string]any{"url": "https://c.test/mcp", "oauth_client_secret": "again"}},
		{name: "url change drops tokens", tool: "update_server", wantDisconnects: 1,
			web: form(url.Values{"url": {"https://c.test/other"}, "transport": {"sse"}, "auth_mode": {"oauth"}, "oauth_client_id": {"cid"},
				"oauth_scopes": {"write"}, "oauth_redirect_uri": {"http://127.0.0.1:9/cb"}, "oauth_authorize_params": {"prompt=login"}}),
			mcp: map[string]any{"url": "https://c.test/other"}},
		{name: "leaving oauth drops tokens", tool: "update_server", wantDisconnects: 1,
			web: form(url.Values{"url": {"https://c.test/other"}, "transport": {"sse"}, "auth_mode": {"none"}, "oauth_client_id": {"cid"},
				"oauth_scopes": {"write"}, "oauth_redirect_uri": {"http://127.0.0.1:9/cb"}, "oauth_authorize_params": {"prompt=login"}}),
			mcp: map[string]any{"auth_mode": "none"}},
		{name: "disable", tool: "update_server",
			web: url.Values{"name": {"w"}, "url": {"https://c.test/other"}, "transport": {"sse"}, "auth_mode": {"none"}, "oauth_client_id": {"cid"},
				"oauth_scopes": {"write"}, "oauth_redirect_uri": {"http://127.0.0.1:9/cb"}, "oauth_authorize_params": {"prompt=login"}},
			mcp: map[string]any{"enabled": false}},
	}

	for _, s := range steps {
		// Web.
		reloads, disc := e.reloads.n.Load(), e.oauth.disconnected.Load()
		path := "/admin/servers"
		if s.tool == "update_server" {
			sv, err := e.st.GetServerByName(ctx, "w")
			if err != nil {
				t.Fatalf("%s: %v", s.name, err)
			}
			path += "/" + itoa(sv.ID)
		}
		if code, body := web.post(path, s.web); code != http.StatusOK || strings.Contains(body, "flash error") {
			t.Fatalf("%s (web): %d %s", s.name, code, body)
		}
		webReloads, webDisc := e.reloads.n.Load()-reloads, e.oauth.disconnected.Load()-disc

		// MCP, on its own server "m".
		reloads, disc = e.reloads.n.Load(), e.oauth.disconnected.Load()
		args := map[string]any{"name": "m"}
		for k, v := range s.mcp {
			args[k] = v
		}
		ok(t, cs, s.tool, args, nil)
		mcpReloads, mcpDisc := e.reloads.n.Load()-reloads, e.oauth.disconnected.Load()-disc

		if webReloads != 1 || mcpReloads != 1 {
			t.Errorf("%s: reloads web %d, mcp %d, want 1 each", s.name, webReloads, mcpReloads)
		}
		if webDisc != s.wantDisconnects || mcpDisc != s.wantDisconnects {
			t.Errorf("%s: disconnects web %d, mcp %d, want %d", s.name, webDisc, mcpDisc, s.wantDisconnects)
		}
		w, _ := e.st.GetServerByName(ctx, "w")
		m, _ := e.st.GetServerByName(ctx, "m")
		if w == nil || m == nil {
			t.Fatalf("%s: a server is missing", s.name)
		}
		switch s.name {
		case "url change keeps secrets":
			if w.StaticBearer != markerBearer || w.StaticHeaders["X-Key"] != markerHeader {
				t.Fatalf("%s: secrets not kept: %+v", s.name, w)
			}
		case "clear bearer":
			if w.StaticBearer != "" || w.StaticHeaders["X-Key"] != markerHeader {
				t.Fatalf("%s: %+v", s.name, w)
			}
		case "to oauth drops static secrets":
			if w.StaticBearer != "" || w.StaticHeaders != nil || w.OAuthClientSecret != markerSecret {
				t.Fatalf("%s: %+v", s.name, w)
			}
		}
		if nw, nm := normalised(w), normalised(m); !reflect.DeepEqual(nw, nm) {
			t.Fatalf("%s: web and MCP stored different rows\nweb: %+v\nmcp: %+v", s.name, nw, nm)
		}
	}
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }
