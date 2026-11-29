package store

import (
	"bytes"
	"context"
	"testing"
	"time"
)

func TestOAuthCredentials(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	sv := staticServer("oauthy")
	sv.AuthMode = AuthOAuth
	if err := s.CreateServer(ctx, sv); err != nil {
		t.Fatal(err)
	}

	_, err := s.GetOAuthCredentials(ctx, sv.ID)
	isErr(t, err, ErrNotFound)
	isErr(t, s.UpdateOAuthTokens(ctx, sv.ID, "a", "r", "Bearer", time.Time{}), ErrNotFound)

	exp := time.Now().Add(time.Hour).Truncate(time.Second).UTC()
	c := &OAuthCredentials{ServerID: sv.ID, AccessToken: "ACCESS-MARK", RefreshToken: "REFRESH-MARK",
		TokenType: "Bearer", ExpiresAt: exp, ClientRegistrationJSON: `{"client_id":"c"}`,
		ClientSecret: "DCR-SECRET-MARK", DiscoveryJSON: `{"issuer":"i"}`, Resource: sv.URL}
	if err := s.PutOAuthCredentials(ctx, c); err != nil {
		t.Fatal(err)
	}
	got, err := s.GetOAuthCredentials(ctx, sv.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.AccessToken != "ACCESS-MARK" || got.RefreshToken != "REFRESH-MARK" || got.ClientSecret != "DCR-SECRET-MARK" ||
		!got.ExpiresAt.Equal(exp) || got.Resource != sv.URL || got.ClientRegistrationJSON != `{"client_id":"c"}` {
		t.Fatalf("got %+v", got)
	}

	// Nothing secret is stored in clear.
	var row []byte
	if err := s.db.QueryRow(`SELECT CAST(access_token_enc AS BLOB) || CAST(refresh_token_enc AS BLOB) ||
		CAST(client_secret_enc AS BLOB) FROM oauth_credentials`).Scan(&row); err != nil {
		t.Fatal(err)
	}
	for _, m := range []string{"ACCESS-MARK", "REFRESH-MARK", "DCR-SECRET-MARK"} {
		if bytes.Contains(row, []byte(m)) {
			t.Fatalf("%s stored in clear", m)
		}
	}

	if err := s.UpdateOAuthTokens(ctx, sv.ID, "A2", "R2", "Bearer", time.Time{}); err != nil {
		t.Fatal(err)
	}
	got, _ = s.GetOAuthCredentials(ctx, sv.ID)
	if got.AccessToken != "A2" || got.RefreshToken != "R2" || !got.ExpiresAt.IsZero() || got.ClientSecret != "DCR-SECRET-MARK" {
		t.Fatalf("after update %+v", got)
	}

	// Put replaces.
	c.AccessToken = "A3"
	if err := s.PutOAuthCredentials(ctx, c); err != nil {
		t.Fatal(err)
	}
	got, _ = s.GetOAuthCredentials(ctx, sv.ID)
	if got.AccessToken != "A3" {
		t.Fatal("put did not replace")
	}

	if err := s.CreateOAuthPending(ctx, &OAuthPending{State: "st", ServerID: sv.ID, CodeVerifier: "v", Context: []byte("{}")}); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteOAuthState(ctx, sv.ID); err != nil {
		t.Fatal(err)
	}
	_, err = s.GetOAuthCredentials(ctx, sv.ID)
	isErr(t, err, ErrNotFound)
	_, err = s.TakeOAuthPending(ctx, "st", time.Hour)
	isErr(t, err, ErrNotFound)

	// Deleting the server removes its OAuth state.
	if err := s.PutOAuthCredentials(ctx, c); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteServer(ctx, sv.ID); err != nil {
		t.Fatal(err)
	}
	_, err = s.GetOAuthCredentials(ctx, sv.ID)
	isErr(t, err, ErrNotFound)
}

func TestOAuthPending(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	sv := staticServer("p")
	if err := s.CreateServer(ctx, sv); err != nil {
		t.Fatal(err)
	}
	p := &OAuthPending{State: "abc", ServerID: sv.ID, CodeVerifier: "VERIFIER-MARK", Context: []byte(`{"secret":"CTX-MARK"}`)}
	if err := s.CreateOAuthPending(ctx, p); err != nil {
		t.Fatal(err)
	}
	isErr(t, s.CreateOAuthPending(ctx, p), ErrConflict)

	var row []byte
	if err := s.db.QueryRow("SELECT code_verifier_enc || context_enc FROM oauth_pending").Scan(&row); err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(row, []byte("VERIFIER-MARK")) || bytes.Contains(row, []byte("CTX-MARK")) {
		t.Fatal("pending attempt stored in clear")
	}

	got, err := s.TakeOAuthPending(ctx, "abc", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if got.ServerID != sv.ID || got.CodeVerifier != "VERIFIER-MARK" || string(got.Context) != `{"secret":"CTX-MARK"}` {
		t.Fatalf("got %+v", got)
	}
	// A state is single use.
	_, err = s.TakeOAuthPending(ctx, "abc", time.Hour)
	isErr(t, err, ErrNotFound)

	// Expired attempts are refused and purged.
	if err := s.CreateOAuthPending(ctx, &OAuthPending{State: "old", ServerID: sv.ID, CodeVerifier: "v"}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec("UPDATE oauth_pending SET created_at = created_at - 3600"); err != nil {
		t.Fatal(err)
	}
	_, err = s.TakeOAuthPending(ctx, "old", 10*time.Minute)
	isErr(t, err, ErrNotFound)
	var n int
	_ = s.db.QueryRow("SELECT COUNT(*) FROM oauth_pending").Scan(&n)
	if n != 0 {
		t.Fatal("expired attempt not purged")
	}

	// Unknown server.
	isErr(t, s.CreateOAuthPending(ctx, &OAuthPending{State: "x", ServerID: 999, CodeVerifier: "v"}), ErrNotFound)
}

func TestOAuthStatus(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	sv := staticServer("statusy")
	sv.AuthMode = AuthOAuth
	if err := s.CreateServer(ctx, sv); err != nil {
		t.Fatal(err)
	}
	isErr(t, s.UpdateOAuthStatus(ctx, sv.ID, OAuthStatus{}), ErrNotFound)

	at := time.Now().Truncate(time.Second).UTC()
	st := OAuthStatus{LastRefreshAt: at, LastRefreshResult: "http_401", LastErrorCode: "http_401",
		ConsecutiveFailures: 2, NoRefreshToken: true, GrantedScope: "read write", LastExpiresIn: 3600}
	c := &OAuthCredentials{ServerID: sv.ID, AccessToken: "A", RefreshToken: "R", Resource: sv.URL, Status: st}
	if err := s.PutOAuthCredentials(ctx, c); err != nil {
		t.Fatal(err)
	}
	got, _ := s.GetOAuthCredentials(ctx, sv.ID)
	if got.Status != st {
		t.Fatalf("got %+v, want %+v", got.Status, st)
	}
	// Tokens updates leave the status alone.
	if err := s.UpdateOAuthTokens(ctx, sv.ID, "A2", "R2", "Bearer", time.Time{}); err != nil {
		t.Fatal(err)
	}
	got, _ = s.GetOAuthCredentials(ctx, sv.ID)
	if got.Status != st {
		t.Fatalf("status changed by a token update: %+v", got.Status)
	}
	if err := s.UpdateOAuthStatus(ctx, sv.ID, OAuthStatus{LastRefreshResult: "ok"}); err != nil {
		t.Fatal(err)
	}
	got, _ = s.GetOAuthCredentials(ctx, sv.ID)
	if got.Status.LastRefreshResult != "ok" || got.Status.ConsecutiveFailures != 0 || !got.Status.LastRefreshAt.IsZero() {
		t.Fatalf("after update %+v", got.Status)
	}
	// A new connection resets the status, it does not inherit failures.
	c.Status = OAuthStatus{}
	if err := s.PutOAuthCredentials(ctx, c); err != nil {
		t.Fatal(err)
	}
	got, _ = s.GetOAuthCredentials(ctx, sv.ID)
	if got.Status != (OAuthStatus{}) {
		t.Fatalf("status survived a reconnect: %+v", got.Status)
	}
	// Deleting the credentials makes late status writes fail.
	if err := s.DeleteOAuthState(ctx, sv.ID); err != nil {
		t.Fatal(err)
	}
	isErr(t, s.UpdateOAuthStatus(ctx, sv.ID, st), ErrNotFound)
}
