package store

import (
	"bytes"
	"context"
	"errors"
	"reflect"
	"slices"
	"testing"

	"github.com/Fabrimat/CentralMCP/internal/secrets"
)

func staticServer(name string) *Server {
	return &Server{
		Name:          name,
		URL:           "https://mcp.example.test/mcp",
		Transport:     TransportStreamableHTTP,
		AuthMode:      AuthStatic,
		StaticBearer:  "bearer-" + name,
		StaticHeaders: map[string]string{"X-Api-Key": "header-" + name},
		Enabled:       true,
	}
}

func TestServerCRUD(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()

	sv := staticServer("github")
	if err := s.CreateServer(ctx, sv); err != nil {
		t.Fatal(err)
	}
	if sv.ID == 0 || sv.CreatedAt.IsZero() || !sv.CreatedAt.Equal(sv.UpdatedAt) {
		t.Fatalf("create did not fill ID/timestamps: %+v", sv)
	}

	got, err := s.GetServer(ctx, sv.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, sv) {
		t.Fatalf("GetServer = %+v\nwant %+v", got, sv)
	}
	byName, err := s.GetServerByName(ctx, "github")
	if err != nil || byName.ID != sv.ID {
		t.Fatalf("GetServerByName = %+v, %v", byName, err)
	}

	// Switch to OAuth and drop the static secrets.
	sv.AuthMode = AuthOAuth
	sv.Transport = TransportSSE
	sv.StaticBearer = ""
	sv.StaticHeaders = nil
	sv.OAuthClientID = "client"
	sv.OAuthClientSecret = "client-secret"
	sv.OAuthScopes = "read write"
	sv.Enabled = false
	if err := s.UpdateServer(ctx, sv); err != nil {
		t.Fatal(err)
	}
	got, err = s.GetServer(ctx, sv.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, sv) {
		t.Fatalf("after update = %+v\nwant %+v", got, sv)
	}

	other := staticServer("linear")
	if err := s.CreateServer(ctx, other); err != nil {
		t.Fatal(err)
	}
	list, err := s.ListServers(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 2 || list[0].Name != "github" || list[1].Name != "linear" {
		t.Fatalf("ListServers = %+v", list)
	}

	if err := s.DeleteServer(ctx, sv.ID); err != nil {
		t.Fatal(err)
	}
	_, err = s.GetServer(ctx, sv.ID)
	isErr(t, err, ErrNotFound)
	isErr(t, s.DeleteServer(ctx, sv.ID), ErrNotFound)
	isErr(t, s.UpdateServer(ctx, sv), ErrNotFound)
	_, err = s.GetServerByName(ctx, "nope")
	isErr(t, err, ErrNotFound)
}

func TestServerNameConflict(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	if err := s.CreateServer(ctx, staticServer("dup")); err != nil {
		t.Fatal(err)
	}
	isErr(t, s.CreateServer(ctx, staticServer("dup")), ErrConflict)

	b := staticServer("other")
	if err := s.CreateServer(ctx, b); err != nil {
		t.Fatal(err)
	}
	b.Name = "dup"
	isErr(t, s.UpdateServer(ctx, b), ErrConflict)
}

func TestServerValidation(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	tests := []struct {
		name   string
		mutate func(*Server)
	}{
		{"empty name", func(sv *Server) { sv.Name = "" }},
		{"double underscore", func(sv *Server) { sv.Name = "a__b" }},
		{"space in name", func(sv *Server) { sv.Name = "a b" }},
		{"relative url", func(sv *Server) { sv.URL = "/mcp" }},
		{"ftp url", func(sv *Server) { sv.URL = "ftp://host/mcp" }},
		{"userinfo in url", func(sv *Server) { sv.URL = "https://user:pass@host/mcp" }},
		{"unknown transport", func(sv *Server) { sv.Transport = "stdio" }},
		{"empty transport", func(sv *Server) { sv.Transport = "" }},
		{"unknown auth mode", func(sv *Server) { sv.AuthMode = "auto" }},
		{"empty auth mode", func(sv *Server) { sv.AuthMode = "" }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sv := staticServer("valid")
			tt.mutate(sv)
			isErr(t, s.CreateServer(ctx, sv), ErrInvalid)
		})
	}

	// Updates are validated too.
	sv := staticServer("valid")
	if err := s.CreateServer(ctx, sv); err != nil {
		t.Fatal(err)
	}
	sv.AuthMode = "auto"
	isErr(t, s.UpdateServer(ctx, sv), ErrInvalid)

	// The CHECK constraints back the Go validation.
	_, err := s.db.Exec(`INSERT INTO servers (name, url, transport, auth_mode, created_at, updated_at)
		VALUES ('raw', 'https://x.test', 'stdio', 'none', 0, 0)`)
	if err == nil {
		t.Fatal("CHECK on transport did not fire")
	}
	_, err = s.db.Exec(`INSERT INTO servers (name, url, transport, auth_mode, created_at, updated_at)
		VALUES ('raw', 'https://x.test', 'sse', 'auto', 0, 0)`)
	if err == nil {
		t.Fatal("CHECK on auth_mode did not fire")
	}
}

func TestServerSecretsAreSealedAtRest(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	sv := staticServer("sealed")
	sv.OAuthClientSecret = "oauth-client-secret"
	if err := s.CreateServer(ctx, sv); err != nil {
		t.Fatal(err)
	}

	var bearer, headers, clientSecret []byte
	if err := s.db.QueryRow(`SELECT static_bearer_enc, static_headers_enc, oauth_client_secret_enc
		FROM servers WHERE id = ?`, sv.ID).Scan(&bearer, &headers, &clientSecret); err != nil {
		t.Fatal(err)
	}
	for col, pair := range map[string][2][]byte{
		"static_bearer_enc":       {bearer, []byte(sv.StaticBearer)},
		"static_headers_enc":      {headers, []byte(sv.StaticHeaders["X-Api-Key"])},
		"oauth_client_secret_enc": {clientSecret, []byte(sv.OAuthClientSecret)},
	} {
		if len(pair[0]) == 0 {
			t.Errorf("%s is empty", col)
		}
		if bytes.Contains(pair[0], pair[1]) {
			t.Errorf("%s holds the plaintext", col)
		}
	}
}

func TestServerEmptySecretsAreNull(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	sv := &Server{Name: "open", URL: "http://open.test/sse", Transport: TransportSSE, AuthMode: AuthNone}
	if err := s.CreateServer(ctx, sv); err != nil {
		t.Fatal(err)
	}
	var nulls int
	if err := s.db.QueryRow(`SELECT (static_bearer_enc IS NULL) + (static_headers_enc IS NULL)
		+ (oauth_client_secret_enc IS NULL) FROM servers WHERE id = ?`, sv.ID).Scan(&nulls); err != nil {
		t.Fatal(err)
	}
	if nulls != 3 {
		t.Fatalf("%d of 3 secret columns are NULL", nulls)
	}
	got, err := s.GetServer(ctx, sv.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.StaticBearer != "" || got.StaticHeaders != nil || got.OAuthClientSecret != "" {
		t.Fatalf("empty secrets did not read back empty: %+v", got)
	}
}

func TestServerWrongKeyFailsToOpen(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	s, err := Open(ctx, dir, testKey(t))
	if err != nil {
		t.Fatal(err)
	}
	sv := staticServer("locked")
	if err := s.CreateServer(ctx, sv); err != nil {
		t.Fatal(err)
	}
	s.Close()

	s, err = Open(ctx, dir, testKey(t))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	_, err = s.GetServer(ctx, sv.ID)
	if !errors.Is(err, secrets.ErrDecrypt) {
		t.Fatalf("err = %v, want secrets.ErrDecrypt", err)
	}
}

func TestServerOAuthOptions(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	sv := staticServer("opts")
	sv.AuthMode = AuthOAuth
	sv.StaticBearer, sv.StaticHeaders = "", nil
	sv.OAuthRedirectURI = "http://127.0.0.1:33418/callback"
	sv.OAuthAuthorizeParams = map[string]string{"prompt": "consent"}
	if err := s.CreateServer(ctx, sv); err != nil {
		t.Fatal(err)
	}
	got, err := s.GetServer(ctx, sv.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.OAuthRedirectURI != sv.OAuthRedirectURI || got.OAuthAuthorizeParams["prompt"] != "consent" {
		t.Fatalf("got %+v", got)
	}

	for _, bad := range []string{
		"https://127.0.0.1/cb", "http://example.com/cb", "http://127.0.0.2/cb", "http://127.0.0.1/cb#x",
		"http://u:p@localhost/cb", "http://localhost.evil.com/cb", "not a url",
	} {
		sv.OAuthRedirectURI = bad
		isErr(t, s.UpdateServer(ctx, sv), ErrInvalid)
	}
	for _, ok := range []string{"http://localhost:8080/x", "http://[::1]:9/cb", "http://127.0.0.1/"} {
		if err := ValidateLoopbackRedirect(ok); err != nil {
			t.Errorf("%s rejected: %v", ok, err)
		}
	}
	sv.OAuthRedirectURI = ""
	for k := range ReservedAuthorizeParams {
		sv.OAuthAuthorizeParams = map[string]string{k: "x"}
		isErr(t, s.UpdateServer(ctx, sv), ErrInvalid)
	}
}

func TestServerToolTimeout(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	sv := staticServer("slow")
	if err := s.CreateServer(ctx, sv); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.GetServer(ctx, sv.ID); got.ToolTimeout != 0 {
		t.Fatalf("default timeout = %d, want 0", got.ToolTimeout)
	}
	sv.ToolTimeout = 90
	if err := s.UpdateServer(ctx, sv); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.GetServer(ctx, sv.ID); got.ToolTimeout != 90 {
		t.Fatalf("timeout = %d", got.ToolTimeout)
	}
	for _, bad := range []int{-1, MaxToolTimeout + 1} {
		sv.ToolTimeout = bad
		isErr(t, s.UpdateServer(ctx, sv), ErrInvalid)
	}
}

// A row written before migration 0011 (it names none of its columns) reads
// back with redaction on and empty lists.
func TestToolFilterMigrationDefaults(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	res, err := s.db.ExecContext(ctx, `INSERT INTO servers (name, url, transport, auth_mode, enabled, created_at, updated_at)
		VALUES ('old', 'https://old.example.test/mcp', 'streamable_http', 'none', 1, 1, 1)`)
	if err != nil {
		t.Fatal(err)
	}
	id, _ := res.LastInsertId()
	got, err := s.GetServer(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if !got.RedactResults || len(got.ToolsAllow) != 0 || len(got.ToolsDeny) != 0 || len(got.RedactKeys) != 0 {
		t.Fatalf("defaults = %+v", got)
	}
}

func TestServerToolFilterRoundTrip(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	sv := staticServer("tt")
	sv.ToolsAllow = []string{"list_*", "get_*", "track_task"}
	sv.ToolsDeny = []string{"get_me"}
	sv.RedactResults = true
	sv.RedactKeys = []string{"session_key"}
	if err := s.CreateServer(ctx, sv); err != nil {
		t.Fatal(err)
	}
	got, _ := s.GetServer(ctx, sv.ID)
	if !slices.Equal(got.ToolsAllow, sv.ToolsAllow) || !slices.Equal(got.ToolsDeny, sv.ToolsDeny) ||
		!got.RedactResults || !slices.Equal(got.RedactKeys, sv.RedactKeys) {
		t.Fatalf("got %+v", got)
	}
	if got.ToolAllowed("get_me") || !got.ToolAllowed("get_task") {
		t.Fatal("filter not applied")
	}
	sv.ToolsAllow, sv.ToolsDeny, sv.RedactResults, sv.RedactKeys = nil, nil, false, nil
	if err := s.UpdateServer(ctx, sv); err != nil {
		t.Fatal(err)
	}
	got, _ = s.GetServer(ctx, sv.ID)
	if len(got.ToolsAllow) != 0 || len(got.ToolsDeny) != 0 || got.RedactResults || len(got.RedactKeys) != 0 {
		t.Fatalf("cleared = %+v", got)
	}
	sv.ToolsDeny = []string{"a b"}
	isErr(t, s.UpdateServer(ctx, sv), ErrInvalid)
	sv.ToolsDeny, sv.RedactKeys = nil, []string{""}
	isErr(t, s.UpdateServer(ctx, sv), ErrInvalid)
}

// Corrupt list columns do not break listing; the filter fails closed.
func TestCorruptToolFilterColumnsFailClosed(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	good := staticServer("good")
	bad := staticServer("bad")
	for _, sv := range []*Server{good, bad} {
		sv.RedactResults = true
		if err := s.CreateServer(ctx, sv); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.db.ExecContext(ctx, `UPDATE servers SET tools_allow = 'not json', tools_deny = '{"a":1}', redact_keys = '[1,' WHERE id = ?`, bad.ID); err != nil {
		t.Fatal(err)
	}
	list, err := s.ListServers(ctx)
	if err != nil || len(list) != 2 {
		t.Fatalf("ListServers: %v, %d servers", err, len(list))
	}
	for _, sv := range list {
		switch sv.Name {
		case "good":
			if !sv.ToolAllowed("anything") {
				t.Fatal("the healthy server was affected")
			}
		case "bad":
			for _, tool := range []string{"get_me", "list_x", "["} {
				if sv.ToolAllowed(tool) {
					t.Fatalf("corrupt filter exposed %q", tool)
				}
			}
			if !sv.RedactResults || len(sv.RedactKeys) != 0 {
				t.Fatalf("redaction = %v %v", sv.RedactResults, sv.RedactKeys)
			}
		}
	}
}
