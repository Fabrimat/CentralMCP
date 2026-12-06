package oauth

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/oauth2"

	"github.com/Fabrimat/CentralMCP/internal/upstream"
)

// elevenLabsMetadataFailure is the body ElevenLabs answered to refreshes on
// 2026-12-04 while it could not fetch the client metadata document: an
// OAuth error object sent as the JSON text of "detail".
const elevenLabsMetadataFailure = `{"detail":"{\"error\":\"invalid_client\",\"error_description\":\"Could not fetch the client metadata document.\"}"}`

func TestNestedDetailCodes(t *testing.T) {
	_, detail, code, inner := describeBody([]byte(elevenLabsMetadataFailure))
	if inner != "invalid_client" || code != "" || !strings.Contains(detail, "Could not fetch the client metadata document") {
		t.Fatalf("detail %q code %q inner %q", detail, code, inner)
	}
	if _, _, _, inner := describeBody([]byte(`{"detail":{"error":"invalid_grant"}}`)); inner != "invalid_grant" {
		t.Fatalf("object detail: inner %q", inner)
	}
	if _, _, _, inner := describeBody([]byte(`{"detail":"{\"error\":\"eyJhbGciOiJIUzI1NiJ9.abcdefghijklmnop\"}"}`)); inner != "" {
		t.Fatalf("token-like inner code kept: %q", inner)
	}

	bad := func(body string) error {
		_, _, code, inner := describeBody([]byte(body))
		re := &oauth2.RetrieveError{Response: &http.Response{StatusCode: 400, Status: "400 Bad Request"}}
		return &detailError{RetrieveError: re, code: code, inner: inner}
	}
	for _, c := range []struct {
		body string
		cimd bool
		want string
	}{
		{elevenLabsMetadataFailure, true, "client_metadata:invalid_client"},
		{elevenLabsMetadataFailure, false, "detail:invalid_client"},
		{`{"detail":"{\"error\":\"invalid_grant\"}"}`, true, "detail:invalid_grant"},
		{`{"detail":"refresh_token_expired"}`, true, "detail:refresh_token_expired"},
	} {
		f := classifyFor(bad(c.body), c.cimd)
		if f.code != c.want || !f.soft || f.immediate {
			t.Errorf("%s (cimd %v): %+v, want soft %s", c.body, c.cimd, f, c.want)
		}
	}
	// A top-level invalid_client ends the grant of a registered client, not
	// of a metadata document client.
	top := &oauth2.RetrieveError{ErrorCode: "invalid_client", Response: &http.Response{StatusCode: 400}}
	if f := classifyFor(top, false); !f.immediate {
		t.Errorf("registered client: %+v", f)
	}
	if f := classifyFor(top, true); f.immediate || !f.soft || f.code != "client_metadata:invalid_client" {
		t.Errorf("metadata document client: %+v", f)
	}
	if !isMetadataClient("https://gw.example/oauth/client-metadata.json") || isMetadataClient("abc123") {
		t.Error("isMetadataClient")
	}
}

// The incident of 2026-12-04: a metadata document client gets the
// ElevenLabs answer. Concurrent callers share one request per attempt, a
// burst never parks the grant, and once the provider can fetch the document
// again the same refresh token works, without a new authorization.
func TestMetadataFetchFailureIsRetriedNotTerminal(t *testing.T) {
	e := newEnvWith(t, envConfig{cimd: true, metadataURL: true, strikeGap: strikeGap})
	e.connect()
	ctx := context.Background()
	e.as.refreshBody400.Store(elevenLabsMetadataFailure)
	e.as.refreshDelay = 50 * time.Millisecond

	for burst := 1; burst <= 3; burst++ {
		before := e.as.refreshCalls.Load()
		var wg sync.WaitGroup
		errs := make(chan error, 8)
		for i := 0; i < 8; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				_, err := e.mgr.Token(ctx, e.sv, true)
				errs <- err
			}()
		}
		wg.Wait()
		close(errs)
		for err := range errs {
			if err == nil || errors.Is(err, upstream.ErrNeedsAuth) {
				t.Fatalf("burst %d: err = %v, want a plain refresh error", burst, err)
			}
		}
		// The callers that queued behind the first share its failure; at most
		// one more request can start between two of them.
		if n := e.as.refreshCalls.Load() - before; n < 1 || n > 2 {
			t.Fatalf("burst %d: %d token requests for 8 concurrent callers", burst, n)
		}
	}
	// With the default strike gap of ten minutes, a few minutes of failures
	// count once.
	st := e.status()
	if st.LastErrorCode != "client_metadata:invalid_client" || st.ConsecutiveFailures != 1 ||
		!strings.Contains(st.LastRefreshResult, "Could not fetch the client metadata document") {
		t.Fatalf("status %+v", st)
	}

	e.as.refreshBody400.Store("")
	if _, err := e.mgr.Token(ctx, e.sv, true); err != nil {
		t.Fatalf("refresh after the provider recovered: %v", err)
	}
	if st := e.status(); st.ConsecutiveFailures != 0 || st.LastRefreshResult != "ok" {
		t.Fatalf("after recovery: %+v", st)
	}
	// The rotated token was stored: a fresh manager refreshes from the
	// database (the fake rejects reuse of a rotated token).
	fresh, _ := e.newRuntime()
	if _, err := fresh.Token(ctx, e.sv, true); err != nil {
		t.Fatalf("refresh from the stored rotated token: %v", err)
	}
}

// A grant parked by soft strikes is not final: calls answer needs_auth
// without a request, the refresher probes it every probeEvery, also from a
// restarted process, and a success brings the pool back to ok.
func TestSoftParkedGrantIsProbedAndRevives(t *testing.T) {
	e := newCIMDEnv(t, true)
	e.connect()
	ctx := context.Background()
	e.as.refreshBody400.Store(elevenLabsMetadataFailure)
	for i := 1; i <= strikes; i++ {
		_, err := e.mgr.Token(ctx, e.sv, true)
		if (i < strikes) == errors.Is(err, upstream.ErrNeedsAuth) {
			t.Fatalf("strike %d: %v", i, err)
		}
		if i == strikes && !strings.Contains(err.Error(), "client metadata document") {
			t.Fatalf("parked error: %v", err)
		}
	}
	calls := e.as.refreshCalls.Load()
	if _, err := e.mgr.Token(ctx, e.sv, true); !errors.Is(err, upstream.ErrNeedsAuth) || e.as.refreshCalls.Load() != calls {
		t.Fatalf("a call on a parked grant: %v, %d requests", err, e.as.refreshCalls.Load()-calls)
	}

	// Restart: a new manager and an eagerly connecting pool over the same
	// database.
	e.mgr.Close()
	e.pool.Close()
	mgr := New(e.st, Options{RedirectURI: e.cb.URL + "/oauth/callback", ClientMetadataURL: e.meta.URL + "/oauth/client-metadata.json", Logger: quiet()})
	e.mgr = mgr // the metadata handler serves through e.mgr
	mgr.kaScan, mgr.kaBackoff, mgr.probeEvery = 10*time.Millisecond, 10*time.Millisecond, 300*time.Millisecond
	pool := upstream.New(upstream.Options{Logger: quiet(), Tokens: mgr, MinBackoff: 20 * time.Millisecond, MaxBackoff: 50 * time.Millisecond})
	defer pool.Close()
	mgr.SetOnChange(pool.Restart)
	servers, _ := e.st.ListServers(ctx)
	if err := mgr.LoadIndex(ctx, servers); err != nil {
		t.Fatal(err)
	}
	pool.Sync(servers)
	health := func() upstream.State { h, _ := pool.Health(e.sv.ID); return h.State }
	waitFor(t, "needs_auth after the restart", 5*time.Second, func() bool { return health() == upstream.StateNeedsAuth })
	if n := e.as.refreshCalls.Load(); n != calls {
		t.Fatalf("the restarted pool sent %d refresh requests", n-calls)
	}

	mgr.StartKeepAlive()
	defer mgr.Close()
	// The first probe goes out at once after the restart, the next ones
	// every probeEvery while the provider still fails.
	waitFor(t, "the first probe", 5*time.Second, func() bool { return e.as.refreshCalls.Load() > calls })
	time.Sleep(450 * time.Millisecond)
	// Bounds loose enough for a loaded host: more than one probe, and not
	// one per scan (which would be about 45).
	if n := e.as.refreshCalls.Load() - calls; n < 2 || n > 5 {
		t.Fatalf("%d probes in about 1.5 probe intervals", n)
	}
	if health() != upstream.StateNeedsAuth {
		t.Fatalf("health %s while the probes fail", health())
	}

	e.as.refreshBody400.Store("")
	waitFor(t, "ok after a successful probe", 5*time.Second, func() bool { return health() == upstream.StateOK })
	if st := e.status(); st.ConsecutiveFailures != 0 || st.LastRefreshResult != "ok" {
		t.Fatalf("status after the revival %+v", st)
	}
	if _, err := pool.Tools(ctx, e.sv.ID); err != nil {
		t.Fatalf("tools after the revival: %v", err)
	}
}

// A terminal code is still final: the refresher never probes it.
func TestTerminalGrantIsNotProbed(t *testing.T) {
	e := keepAliveEnv(t, 3600)
	e.mgr.kaBackoff, e.mgr.probeEvery = 10*time.Millisecond, 10*time.Millisecond
	e.as.rejectRefresh.Store(true)
	if _, err := e.mgr.Token(context.Background(), e.sv, true); !errors.Is(err, upstream.ErrNeedsAuth) {
		t.Fatalf("invalid_grant: %v", err)
	}
	calls := e.as.refreshCalls.Load()
	e.mgr.StartKeepAlive()
	defer e.mgr.Close()
	time.Sleep(300 * time.Millisecond)
	if n := e.as.refreshCalls.Load(); n != calls {
		t.Fatalf("%d probes of a rejected grant", n-calls)
	}
}

// A probe answered with a terminal code ends the grant for good and the
// pool's error stops promising a retry.
func TestProbeTurnsTerminal(t *testing.T) {
	e := newCIMDEnv(t, true)
	e.connect()
	ctx := context.Background()
	e.mgr.probeEvery = 10 * time.Millisecond // the next probe is scheduled when a strike fails
	e.as.refreshBody400.Store(elevenLabsMetadataFailure)
	for i := 0; i < strikes; i++ {
		_, _ = e.mgr.Token(ctx, e.sv, true)
	}
	pool := upstream.New(upstream.Options{Logger: quiet(), Tokens: e.mgr, MinBackoff: 20 * time.Millisecond, MaxBackoff: 50 * time.Millisecond})
	defer pool.Close()
	e.mgr.SetOnChange(pool.Restart)
	servers, _ := e.st.ListServers(ctx)
	pool.Sync(servers)
	lastErr := func() string { h, _ := pool.Health(e.sv.ID); return h.LastError }
	waitFor(t, "the soft park", 5*time.Second, func() bool { return strings.Contains(lastErr(), "retrying every") })

	e.as.refreshBody400.Store("")
	e.as.rejectRefresh.Store(true)
	e.mgr.kaScan, e.mgr.kaBackoff = 10*time.Millisecond, 10*time.Millisecond
	e.mgr.StartKeepAlive()
	defer e.mgr.Close()
	waitFor(t, "the terminal error in the pool", 5*time.Second, func() bool { return strings.Contains(lastErr(), "refresh rejected") })
	calls := e.as.refreshCalls.Load()
	time.Sleep(200 * time.Millisecond)
	if n := e.as.refreshCalls.Load(); n != calls {
		t.Fatalf("%d probes after the terminal code", n-calls)
	}
}
