package oauth

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Fabrimat/CentralMCP/internal/store"
)

// flakyStore fails UpdateOAuthTokens a set number of times, or always.
type flakyStore struct {
	*store.Store
	failures atomic.Int32 // fail this many calls
	always   atomic.Bool
	calls    atomic.Int32
}

func (f *flakyStore) UpdateOAuthTokens(ctx context.Context, id int64, access, refresh, tokenType string, exp time.Time) error {
	f.calls.Add(1)
	if f.always.Load() {
		return errors.New("disk is on fire")
	}
	if f.failures.Add(-1) >= 0 {
		return errors.New("database is locked")
	}
	return f.Store.UpdateOAuthTokens(ctx, id, access, refresh, tokenType, exp)
}

func flakyManager(e *env, f *flakyStore) *Manager {
	m := New(f, Options{RedirectURI: e.cb.URL + "/oauth/callback", Logger: quiet()})
	m.persistBackoff = []time.Duration{time.Millisecond, time.Millisecond}
	return m
}

func TestPersistRetriesAfterATransientStoreFailure(t *testing.T) {
	e := newEnv(t, true)
	e.connect()
	f := &flakyStore{Store: e.st}
	m := flakyManager(e, f)
	ctx := context.Background()
	f.failures.Store(1)
	if _, err := m.Token(ctx, e.sv, true); err != nil {
		t.Fatal(err)
	}
	if f.calls.Load() != 2 {
		t.Fatalf("%d writes, want 2 (one failed, one retry)", f.calls.Load())
	}
	// The rotated token reached the disk: a fresh manager can refresh.
	fresh := New(e.st, Options{RedirectURI: e.cb.URL + "/oauth/callback", Logger: quiet()})
	if _, err := fresh.Token(ctx, e.sv, true); err != nil {
		t.Fatalf("refresh from the stored token: %v", err)
	}
}

func TestPersistFailureKeepsTheRotatedTokenAndRetriesLater(t *testing.T) {
	e := newEnv(t, true)
	e.connect()
	f := &flakyStore{Store: e.st}
	m := flakyManager(e, f)
	ctx := context.Background()
	f.always.Store(true)

	tok, err := m.Token(ctx, e.sv, true)
	if err != nil || tok == "" {
		t.Fatalf("token after a failed write: %q, %v", tok, err)
	}
	// The next refresh must use the rotated token (the fake rejects reuse),
	// although nothing was ever stored.
	if _, err := m.Token(ctx, e.sv, true); err != nil {
		t.Fatalf("second refresh with the rotated token: %v", err)
	}
	m.mu.Lock()
	pending := m.cached[e.sv.ID].persistPending
	m.mu.Unlock()
	if !pending {
		t.Fatal("not marked as persist pending")
	}

	// Once the store works, the next call writes the tokens, before doing
	// anything else.
	f.always.Store(false)
	if _, err := m.Token(ctx, e.sv, false); err != nil {
		t.Fatal(err)
	}
	m.mu.Lock()
	pending = m.cached[e.sv.ID].persistPending
	m.mu.Unlock()
	if pending {
		t.Fatal("still pending after the store recovered")
	}
	fresh := New(e.st, Options{RedirectURI: e.cb.URL + "/oauth/callback", Logger: quiet()})
	if _, err := fresh.Token(ctx, e.sv, true); err != nil {
		t.Fatalf("refresh from the stored token: %v", err)
	}
}
