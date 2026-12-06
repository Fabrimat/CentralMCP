package oauth

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/oauth2"

	"github.com/Fabrimat/CentralMCP/internal/store"
	"github.com/Fabrimat/CentralMCP/internal/upstream"
)

// syncBuf is a log sink safe for concurrent use.
type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuf) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func loggedEnv(t *testing.T) (*env, *syncBuf) {
	buf := &syncBuf{}
	return newEnvWith(t, envConfig{dcr: true, logger: slog.New(slog.NewTextHandler(buf, nil))}), buf
}

func TestClassifyWithoutErrorCode(t *testing.T) {
	for status, soft := range map[int]bool{400: true, 401: true, 403: false, 429: false, 500: false, 503: false} {
		err := &oauth2.RetrieveError{Response: &http.Response{StatusCode: status, Status: http.StatusText(status)}}
		f := classify(err)
		if f.soft != soft || f.immediate || terminal(err) {
			t.Errorf("status %d without error code: %+v", status, f)
		}
	}
	for _, code := range []string{"invalid_grant", "invalid_client", "unauthorized_client", "invalid_target"} {
		if !terminal(&oauth2.RetrieveError{ErrorCode: code, Response: &http.Response{StatusCode: 500}}) {
			t.Errorf("%s not terminal", code)
		}
	}
	if f := classify(&oauth2.RetrieveError{ErrorCode: "temporarily_unavailable", Response: &http.Response{StatusCode: 400}}); f.soft || f.immediate {
		t.Errorf("other error codes are transient: %+v", f)
	}
}

func (e *env) status() store.OAuthStatus {
	e.t.Helper()
	c, err := e.st.GetOAuthCredentials(context.Background(), e.sv.ID)
	if err != nil {
		e.t.Fatal(err)
	}
	return c.Status
}

// A blank 401 parks the server only at the third consecutive failure; a
// success starts the count again.
func TestBlankRefreshRejectionParksAfterThreeFailures(t *testing.T) {
	e := newEnv(t, true)
	e.connect()
	ctx := context.Background()
	e.as.blankRefresh401.Store(true)
	for i := 1; i <= 2; i++ {
		_, err := e.mgr.Token(ctx, e.sv, true)
		if err == nil || errors.Is(err, upstream.ErrNeedsAuth) {
			t.Fatalf("failure %d: err = %v, want a plain error", i, err)
		}
		if st := e.status(); st.ConsecutiveFailures != i || st.LastErrorCode != "http_401" {
			t.Fatalf("failure %d: status %+v", i, st)
		}
	}
	// A success resets the counter.
	e.as.blankRefresh401.Store(false)
	if _, err := e.mgr.Token(ctx, e.sv, true); err != nil {
		t.Fatal(err)
	}
	if st := e.status(); st.ConsecutiveFailures != 0 || st.LastErrorCode != "" || st.LastRefreshResult != "ok" {
		t.Fatalf("after a success: %+v", st)
	}
	e.as.blankRefresh401.Store(true)
	for i := 1; i <= 2; i++ {
		if _, err := e.mgr.Token(ctx, e.sv, true); errors.Is(err, upstream.ErrNeedsAuth) {
			t.Fatalf("failure %d parked", i)
		}
	}
	_, err := e.mgr.Token(ctx, e.sv, true)
	if !errors.Is(err, upstream.ErrNeedsAuth) || !strings.Contains(err.Error(), "refused the refresh 3 times: reconnect") {
		t.Fatalf("third failure: %v", err)
	}
	// The grant is dead: no further request goes out, from this manager
	// or from a fresh one that only has the stored count.
	calls := e.as.refreshCalls.Load()
	if _, err := e.mgr.Token(ctx, e.sv, true); !errors.Is(err, upstream.ErrNeedsAuth) {
		t.Fatalf("fourth call: %v", err)
	}
	fresh := New(e.st, Options{RedirectURI: e.cb.URL + "/oauth/callback", Logger: quiet()})
	if _, err := fresh.Token(ctx, e.sv, true); !errors.Is(err, upstream.ErrNeedsAuth) {
		t.Fatalf("fresh manager: %v", err)
	}
	if n := e.as.refreshCalls.Load(); n != calls {
		t.Fatalf("%d more refresh requests for a parked grant", n-calls)
	}
}

// A transient failure (503) never touches the count or breaks a streak of
// strikes: 401, 503, 401, 503, 401 is three strikes.
func TestTransientFailuresDoNotTouchTheStrikes(t *testing.T) {
	e := newEnv(t, true)
	e.connect()
	ctx := context.Background()
	soft := func() error {
		e.as.blankRefresh401.Store(true)
		defer e.as.blankRefresh401.Store(false)
		_, err := e.mgr.Token(ctx, e.sv, true)
		return err
	}
	transient := func() {
		e.as.failRefresh.Store(1)
		if _, err := e.mgr.Token(ctx, e.sv, true); err == nil || errors.Is(err, upstream.ErrNeedsAuth) {
			t.Fatalf("503: %v", err)
		}
	}
	for i := 1; i <= 2; i++ {
		if err := soft(); err == nil || errors.Is(err, upstream.ErrNeedsAuth) {
			t.Fatalf("strike %d: %v", i, err)
		}
		transient()
		if st := e.status(); st.ConsecutiveFailures != i || st.LastErrorCode != "http_401" {
			t.Fatalf("after a 503 in strike %d: %+v", i, st)
		}
	}
	if err := soft(); !errors.Is(err, upstream.ErrNeedsAuth) {
		t.Fatalf("third strike: %v", err)
	}
}

// With no streak running, a transient failure is only recorded.
func TestTransientFailureIsOnlyRecorded(t *testing.T) {
	e := newEnv(t, true)
	e.connect()
	e.as.failRefresh.Store(1)
	if _, err := e.mgr.Token(context.Background(), e.sv, true); err == nil {
		t.Fatal("no error")
	}
	if st := e.status(); st.ConsecutiveFailures != 0 || st.LastErrorCode != "http_503" || st.LastRefreshResult == "ok" {
		t.Fatalf("status %+v", st)
	}
}

// Callers waiting while a refresh fails share that failure: one request,
// one strike.
func TestWaitingCallersShareAFailure(t *testing.T) {
	e := newEnv(t, true)
	e.connect()
	e.as.refreshDelay = 200 * time.Millisecond
	e.as.refreshBody400.Store(`{"detail":"refresh_token_expired"}`)
	var wg sync.WaitGroup
	for i := 0; i < 5; i++ {
		wg.Go(func() { _, _ = e.mgr.Token(context.Background(), e.sv, true) })
	}
	wg.Wait()
	if n := e.as.refreshCalls.Load(); n != 1 {
		t.Fatalf("%d refresh requests for 5 waiting callers, want 1", n)
	}
	if st := e.status(); st.ConsecutiveFailures != 1 {
		t.Fatalf("status %+v", st)
	}
}

// A 400 with JSON that has no "error" field counts like a bodyless 400,
// is logged without token-like text, and is stored as a short code.
func TestDetailWithoutErrorFieldIsSoft(t *testing.T) {
	e, logs := loggedEnv(t)
	e.connect()
	e.as.refreshBody400.Store(`{"detail":"refresh_token_expired","trace":"abcdefghijklmnopqrstuvwxyz0123456789"}`)
	ctx := context.Background()
	for i := 1; i <= 2; i++ {
		_, err := e.mgr.Token(ctx, e.sv, true)
		if err == nil || errors.Is(err, upstream.ErrNeedsAuth) {
			t.Fatalf("failure %d: %v", i, err)
		}
	}
	st := e.status()
	if st.LastErrorCode != "detail:refresh_token_expired" || st.ConsecutiveFailures != 2 ||
		!strings.Contains(st.LastRefreshResult, "refresh_token_expired") {
		t.Fatalf("status %+v", st)
	}
	_, err := e.mgr.Token(ctx, e.sv, true)
	if !errors.Is(err, upstream.ErrNeedsAuth) || !strings.Contains(err.Error(), "the provider refused the refresh 3 times: reconnect") {
		t.Fatalf("third failure: %v", err)
	}
	out := logs.String()
	if !strings.Contains(out, "detail") || !strings.Contains(out, "trace") || !strings.Contains(out, "refresh_token_expired") {
		t.Fatalf("log lacks the field names or detail:\n%s", out)
	}
}

func TestSanitize(t *testing.T) {
	got := sanitizeText("bad\ntoken eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.abcdefghij and "+strings.Repeat("x ", 100), 120)
	if strings.Contains(got, "eyJ") || strings.ContainsAny(got, "\n") || len([]rune(got)) > 124 {
		t.Fatalf("got %q", got)
	}
	if _, detail, code, _ := describeBody([]byte(`{"detail":"Not a code!"}`)); detail != "Not a code!" || code != "" {
		t.Fatalf("detail %q code %q", detail, code)
	}
	if _, _, code, _ := describeBody([]byte(`{"detail":"abcdefghijklmnopqrstuvwxyz0123456789"}`)); code != "" {
		t.Fatalf("token-like detail became a code: %q", code)
	}
	if f, _, _, _ := describeBody([]byte(`not json`)); f != nil {
		t.Fatal("fields of a non-JSON body")
	}
}

func TestRefreshAndExchangeAreLoggedWithoutTokens(t *testing.T) {
	e, logs := loggedEnv(t)
	e.connect()
	tok, err := e.mgr.Token(context.Background(), e.sv, true)
	if err != nil {
		t.Fatal(err)
	}
	out := logs.String()
	for _, want := range []string{"oauth code exchanged", "oauth token refreshed", "expires_in=3600",
		"refresh_token_present=true", "rotated=true", "scope=read", "server=secured"} {
		if !strings.Contains(out, want) {
			t.Errorf("log lacks %q:\n%s", want, out)
		}
	}
	creds, _ := e.st.GetOAuthCredentials(context.Background(), e.sv.ID)
	for _, secret := range []string{tok, creds.AccessToken, creds.RefreshToken} {
		if strings.Contains(out, secret) {
			t.Fatal("a token value was logged")
		}
	}
	st := e.mgr.Status(context.Background(), e.sv)
	if st.GrantedScope != "read" || st.LastRefreshResult != "ok" || st.LastRefreshAt.IsZero() || st.ExpiryUnknown || st.NoRefreshToken {
		t.Fatalf("status %+v", st)
	}
}

func TestNoRefreshTokenIsReported(t *testing.T) {
	e, logs := loggedEnv(t)
	e.as.noRefreshToken.Store(true)
	e.connect()
	st := e.mgr.Status(context.Background(), e.sv)
	if !st.Connected || !st.NoRefreshToken || st.CanRefresh {
		t.Fatalf("status %+v", st)
	}
	if !strings.Contains(logs.String(), "level=WARN") || !strings.Contains(logs.String(), "no refresh token") {
		t.Fatalf("no warning logged:\n%s", logs.String())
	}
	// A reconnect that does return one clears the warning.
	e.as.noRefreshToken.Store(false)
	e.connect()
	if st := e.mgr.Status(context.Background(), e.sv); st.NoRefreshToken || !st.CanRefresh {
		t.Fatalf("status after reconnect %+v", st)
	}
}

func TestZeroExpiryIsUnknown(t *testing.T) {
	e := newEnv(t, true)
	e.as.firstTTL = 0
	e.connect()
	st := e.mgr.Status(context.Background(), e.sv)
	if !st.Connected || !st.ExpiryUnknown || !st.ExpiresAt.IsZero() {
		t.Fatalf("status %+v", st)
	}
}

// invalid_grant is never retried: not by a later call, not after a restart.
func TestInvalidGrantIsNeverRetried(t *testing.T) {
	e := newEnv(t, true)
	e.connect()
	ctx := context.Background()
	e.as.rejectRefresh.Store(true)
	if _, err := e.mgr.Token(ctx, e.sv, true); !errors.Is(err, upstream.ErrNeedsAuth) {
		t.Fatal(err)
	}
	calls := e.as.refreshCalls.Load()
	fresh := New(e.st, Options{RedirectURI: e.cb.URL + "/oauth/callback", Logger: quiet()})
	for _, m := range []*Manager{e.mgr, fresh} {
		if _, err := m.Token(ctx, e.sv, true); !errors.Is(err, upstream.ErrNeedsAuth) || !strings.Contains(err.Error(), "invalid_grant") {
			t.Fatalf("err = %v", err)
		}
	}
	if n := e.as.refreshCalls.Load(); n != calls {
		t.Fatalf("%d more refresh requests after invalid_grant", n-calls)
	}
}

// A URL-shaped scope and a long snake_case detail code are data, not
// tokens: they are shown as they are.
func TestSanitizerKeepsScopesAndDetailCodes(t *testing.T) {
	e, logs := loggedEnv(t)
	const scope = "https://api.example.test/auth/read_the_whole_account_data"
	e.as.scope.Store(scope)
	e.connect()
	if st := e.mgr.Status(context.Background(), e.sv); st.GrantedScope != scope {
		t.Fatalf("granted scope = %q", st.GrantedScope)
	}
	if !strings.Contains(logs.String(), scope) {
		t.Fatalf("scope missing from the log:\n%s", logs.String())
	}
	e.as.refreshBody400.Store(`{"detail":"refresh_token_expired_for_this_grant"}`)
	if _, err := e.mgr.Token(context.Background(), e.sv, true); err == nil {
		t.Fatal("no error")
	}
	if st := e.status(); st.LastErrorCode != "detail:refresh_token_expired_for_this_grant" {
		t.Fatalf("status %+v", st)
	}
}

func TestRedactionFailsClosed(t *testing.T) {
	hex40 := strings.Repeat("a1b2c3d4e5", 4)
	upper32 := strings.Repeat("ABCDEFGH", 4)
	digits30 := strings.Repeat("1234567890", 3)
	lower30 := strings.Repeat("qwertyuiop", 3)
	jwt := "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dBjftJeZ4CVPmB92K27uhbUJU1p1r"
	for _, secret := range []string{hex40, upper32, digits30, lower30, jwt} {
		got := sanitizeText("denied "+secret+" end", 200)
		if strings.Contains(got, secret[:12]) || !strings.Contains(got, "[redacted]") {
			t.Errorf("not redacted: %q -> %q", secret, got)
		}
	}
	// A token in the path or query of a URL is redacted with the URL.
	if got := sanitizeText("see https://x.example/cb?code="+hex40, 200); strings.Contains(got, hex40) {
		t.Errorf("token in a URL kept: %q", got)
	}
	for _, ok := range []string{"refresh_token_expired", "invalid_grant", "refresh_token_expired_for_this_grant",
		"https://api.example.test/auth/read_the_whole_account_data", "some-kebab-case-words-here-ok"} {
		if got := sanitizeText(ok, 200); got != ok {
			t.Errorf("%q became %q", ok, got)
		}
	}
}

func TestScopeIsFilteredPerItem(t *testing.T) {
	jwt := "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dBjftJeZ4CVPmB92K27uhbUJU1p1r"
	got := sanitizeScope("read write https://api.example.test/auth/full_access "+jwt+" offline_access", 500)
	want := "read write https://api.example.test/auth/full_access [redacted] offline_access"
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
	if got := sanitizeScope(strings.Repeat("a1b2c3d4e5", 4), 500); got != "[redacted]" {
		t.Fatalf("hex item: %q", got)
	}
}

func TestRedactionOfSegmentedCredentials(t *testing.T) {
	for _, secret := range []string{"ab12cd34-ef56gh78-ij90kl12", "Ab_Cd_Ef_Gh_Ij_Kl_Mn", "ab12cd34.ef56gh78.ij90kl12"} {
		if got := sanitizeText("x "+secret+" y", 200); strings.Contains(got, secret) || !strings.Contains(got, "[redacted]") {
			t.Errorf("%q -> %q", secret, got)
		}
	}
	for _, s := range []string{"see https://x.example/cb?code=abc123def", "https://x.example/cb#state=abc123def"} {
		if got := sanitizeText(s, 200); strings.Contains(got, "abc123def") {
			t.Errorf("%q -> %q", s, got)
		}
	}
	for _, ok := range []string{"refresh_token_expired", "invalid_grant", "token_expired_2024", "https://x.example/cb?state=plain&x=1"} {
		if got := sanitizeText(ok, 200); got != ok {
			t.Errorf("%q became %q", ok, got)
		}
	}
	// URLs in provider detail are reduced before they are logged or stored.
	_, detail, _, _ := describeBody([]byte(`{"detail":"see https://p.example/path?code=abc123def"}`))
	if strings.Contains(detail, "abc123def") || strings.Contains(detail, "/path") {
		t.Errorf("detail %q", detail)
	}
}

// A strike less than the gap after the previous one is recorded, not
// counted.
func TestStrikesAreSpacedApart(t *testing.T) {
	e := newEnvWith(t, envConfig{dcr: true, strikeGap: 300 * time.Millisecond})
	e.connect()
	ctx := context.Background()
	e.as.blankRefresh401.Store(true)
	for i := 0; i < 4; i++ {
		if _, err := e.mgr.Token(ctx, e.sv, true); errors.Is(err, upstream.ErrNeedsAuth) {
			t.Fatalf("attempt %d parked", i)
		}
	}
	if st := e.status(); st.ConsecutiveFailures != 1 {
		t.Fatalf("strikes counted without spacing: %+v", st)
	}
	for i := 2; i <= 3; i++ {
		time.Sleep(350 * time.Millisecond)
		_, err := e.mgr.Token(ctx, e.sv, true)
		if i < 3 && (errors.Is(err, upstream.ErrNeedsAuth) || e.status().ConsecutiveFailures != i) {
			t.Fatalf("strike %d: %v %+v", i, err, e.status())
		}
		if i == 3 && !errors.Is(err, upstream.ErrNeedsAuth) {
			t.Fatalf("third spaced strike: %v", err)
		}
	}
}

// A rejected grant answers needs_auth at once, while the access token is
// still valid, and the pool follows without waiting for the expiry.
func TestDeadGrantCutsOffAValidToken(t *testing.T) {
	e := keepAliveEnv(t, 3600)
	pool := upstream.New(upstream.Options{Logger: quiet(), Tokens: e.mgr, MinBackoff: 20 * time.Millisecond, MaxBackoff: 50 * time.Millisecond})
	defer pool.Close()
	e.mgr.SetOnChange(pool.Restart)
	servers, _ := e.st.ListServers(context.Background())
	pool.Sync(servers)
	health := func() upstream.State { h, _ := pool.Health(e.sv.ID); return h.State }
	waitFor(t, "ok", 5*time.Second, func() bool { return health() == upstream.StateOK })

	// Make the refresher due now.
	l := e.mgr.lock(e.sv.ID)
	l.Lock()
	e.mgr.mu.Lock()
	e.mgr.cached[e.sv.ID].due = time.Now()
	e.mgr.mu.Unlock()
	l.Unlock()
	e.as.rejectRefresh.Store(true)
	before := e.as.refreshCalls.Load()
	e.mgr.StartKeepAlive()
	defer e.mgr.Close()
	waitFor(t, "needs_auth", 5*time.Second, func() bool { return health() == upstream.StateNeedsAuth })
	if _, err := e.mgr.Token(context.Background(), e.sv, false); !errors.Is(err, upstream.ErrNeedsAuth) {
		t.Fatalf("Token with a still valid access token: %v", err)
	}
	time.Sleep(200 * time.Millisecond)
	if n := e.as.refreshCalls.Load() - before; n != 1 {
		t.Fatalf("%d token requests, want 1", n)
	}
}

// Provider text in a refresh error is sanitized on the first failure too.
func TestFirstFailureTextIsRedacted(t *testing.T) {
	e := newEnv(t, true)
	e.connect()
	secret := strings.Repeat("a1b2c3d4e5", 4)
	e.as.refreshBody400.Store(`{"error":"server_error","error_description":"echo ` + secret + `"}`)
	_, err := e.mgr.Token(context.Background(), e.sv, true)
	if err == nil || strings.Contains(err.Error(), secret) {
		t.Fatalf("err = %v", err)
	}
	if st := e.status(); strings.Contains(st.LastRefreshResult, secret) {
		t.Fatal("stored result holds the secret")
	}
	e.as.refreshBody400.Store(`{"error":"invalid_grant","error_description":"echo ` + secret + `"}`)
	_, err = e.mgr.Token(context.Background(), e.sv, true)
	if !errors.Is(err, upstream.ErrNeedsAuth) || strings.Contains(err.Error(), secret) {
		t.Fatalf("terminal err = %v", err)
	}
}

// The background refresher's backoff doubles with every failed attempt.
func TestKeepAliveBackoffDoubles(t *testing.T) {
	e := newEnv(t, true)
	e.connect()
	e.mgr.kaBackoff = 100 * time.Millisecond
	ctx := context.Background()
	var gaps []time.Duration
	for i := 0; i < 3; i++ {
		e.as.failRefresh.Store(1)
		_, _ = e.mgr.Token(ctx, e.sv, true)
		l := e.mgr.lock(e.sv.ID)
		l.Lock()
		gaps = append(gaps, time.Until(e.mgr.cached[e.sv.ID].kaNext))
		l.Unlock()
	}
	for i, want := range []time.Duration{100, 200, 400} {
		w := want * time.Millisecond
		if gaps[i] > w || gaps[i] < w-50*time.Millisecond {
			t.Fatalf("backoff %d = %s, want about %s (all %v)", i, gaps[i], w, gaps)
		}
	}
}

func TestExpiresInAsAString(t *testing.T) {
	e := newEnv(t, true)
	e.connect()
	e.as.expiresInString.Store(true)
	if _, err := e.mgr.Token(context.Background(), e.sv, true); err != nil {
		t.Fatal(err)
	}
	st := e.mgr.Status(context.Background(), e.sv)
	if st.ExpiryUnknown || time.Until(st.ExpiresAt) < 50*time.Minute || e.status().LastExpiresIn != 3600 {
		t.Fatalf("status %+v / %+v", st, e.status())
	}
}
