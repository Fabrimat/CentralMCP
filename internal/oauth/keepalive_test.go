package oauth

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/Fabrimat/CentralMCP/internal/upstream"
)

// keepAliveEnv is a connected server whose tokens live two seconds, with a
// refresher that scans often.
func keepAliveEnv(t *testing.T, ttl int) *env {
	e := newEnv(t, true)
	e.as.firstTTL, e.as.ttl = ttl, ttl
	e.mgr.kaMin, e.mgr.kaScan = 10*time.Millisecond, 10*time.Millisecond
	e.connect()
	return e
}

func waitFor(t *testing.T, what string, d time.Duration, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(d)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestKeepAliveRefreshesWithoutCalls(t *testing.T) {
	e := keepAliveEnv(t, 2)
	e.mgr.StartKeepAlive()
	defer e.mgr.Close()

	// The first window is 80% of two seconds, +-10%: nothing before it ends.
	time.Sleep(500 * time.Millisecond)
	if n := e.as.refreshCalls.Load(); n != 0 {
		t.Fatalf("%d refreshes before the window ended", n)
	}
	waitFor(t, "the first refresh", 5*time.Second, func() bool { return e.as.refreshCalls.Load() >= 1 })
	// Exactly once per window: no second refresh right after the first.
	time.Sleep(300 * time.Millisecond)
	if n := e.as.refreshCalls.Load(); n != 1 {
		t.Fatalf("%d refreshes in the first two windows' gap, want 1", n)
	}
	waitFor(t, "the second refresh", 5*time.Second, func() bool { return e.as.refreshCalls.Load() >= 2 })

	// The rotation was stored: a fresh manager can refresh from the
	// database (the fake rejects reuse of a rotated token).
	e.mgr.Close()
	fresh := New(e.st, Options{RedirectURI: e.cb.URL + "/oauth/callback", Logger: quiet()})
	if _, err := fresh.Token(context.Background(), e.sv, true); err != nil {
		t.Fatalf("refresh from the stored token: %v", err)
	}
	st := e.status()
	if st.LastRefreshResult != "ok" || st.LastExpiresIn != 2 {
		t.Fatalf("status %+v", st)
	}
}

func TestKeepAliveStopsAfterDisconnect(t *testing.T) {
	e := keepAliveEnv(t, 2)
	e.mgr.StartKeepAlive()
	defer e.mgr.Close()
	waitFor(t, "a refresh", 5*time.Second, func() bool { return e.as.refreshCalls.Load() >= 1 })
	if err := e.mgr.Disconnect(context.Background(), e.sv.ID); err != nil {
		t.Fatal(err)
	}
	calls := e.as.refreshCalls.Load()
	time.Sleep(1500 * time.Millisecond)
	if n := e.as.refreshCalls.Load(); n != calls {
		t.Fatalf("refreshed %d more times after Disconnect", n-calls)
	}
}

func TestKeepAliveStopsOnClose(t *testing.T) {
	e := keepAliveEnv(t, 2)
	e.mgr.StartKeepAlive()
	waitFor(t, "a refresh", 5*time.Second, func() bool { return e.as.refreshCalls.Load() >= 1 })
	done := make(chan struct{})
	go func() { e.mgr.Close(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Close did not return")
	}
	calls := e.as.refreshCalls.Load()
	time.Sleep(1500 * time.Millisecond)
	if n := e.as.refreshCalls.Load(); n != calls {
		t.Fatalf("refreshed %d more times after Close", n-calls)
	}
	e.mgr.Close() // idempotent
}

func TestKeepAliveSkipsUnknownExpiry(t *testing.T) {
	e := keepAliveEnv(t, 0)
	e.mgr.StartKeepAlive()
	defer e.mgr.Close()
	time.Sleep(700 * time.Millisecond)
	if n := e.as.refreshCalls.Load(); n != 0 {
		t.Fatalf("%d proactive refreshes without a known expiry", n)
	}
}

// A rejected grant is tried once, then left alone until a reconnect.
func TestKeepAliveLeavesARejectedGrantAlone(t *testing.T) {
	e := keepAliveEnv(t, 2)
	e.as.rejectRefresh.Store(true)
	e.mgr.StartKeepAlive()
	defer e.mgr.Close()
	waitFor(t, "the rejected refresh", 5*time.Second, func() bool { return e.as.refreshCalls.Load() >= 1 })
	time.Sleep(1500 * time.Millisecond)
	if n := e.as.refreshCalls.Load(); n != 1 {
		t.Fatalf("%d refreshes of a rejected grant, want 1", n)
	}
	if st := e.status(); st.LastErrorCode != "invalid_grant" {
		t.Fatalf("status %+v", st)
	}
	// Nor do calls send the dead token again.
	if _, err := e.mgr.Token(context.Background(), e.sv, true); !errors.Is(err, upstream.ErrNeedsAuth) {
		t.Fatalf("Token after the rejection: %v", err)
	}
	if n := e.as.refreshCalls.Load(); n != 1 {
		t.Fatalf("%d refreshes after Token on a rejected grant, want 1", n)
	}
}
