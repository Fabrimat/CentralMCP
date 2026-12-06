package oauth

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"strings"
	"time"

	"github.com/Fabrimat/CentralMCP/internal/store"
	"github.com/Fabrimat/CentralMCP/internal/upstream"
)

// Keep-alive defaults. Some providers expire a refresh token that was not
// used for a while, so every connected server's tokens are refreshed before
// the access token runs out, whether or not anybody calls the server.
const (
	// keepAliveFraction of the access token's lifetime passes before the
	// proactive refresh.
	keepAliveFraction = 0.8
	// keepAliveMin is the shortest wait between a refresh and the next.
	keepAliveMin = time.Minute
	// keepAliveScan is how often the refresher looks for due servers.
	keepAliveScan = 15 * time.Second
	// keepAliveBackoff is the base wait after a failed proactive refresh,
	// doubled per further failure up to 16 times.
	keepAliveBackoff = 30 * time.Second
	// keepAliveBackoffMax caps that backoff.
	keepAliveBackoffMax = 10 * time.Minute
	// strikeGap is the least time between two counted soft failures
	// (answers without a usable error code), so a short blip of the
	// provider cannot park a grant: three strikes take at least 20 minutes.
	// It was one minute until a four-minute failure of ElevenLabs to fetch
	// the client metadata document parked a healthy grant (2026-12-04).
	strikeGap = 10 * time.Minute
	// probeEvery is how often the refresher tries a grant parked by soft
	// strikes again; a success brings the server back without a new
	// authorization.
	probeEvery = 30 * time.Minute
)

// issued records that the session's tokens were issued at t and schedules
// the proactive refresh: 80% of the lifetime, at least m.kaMin, spread by a
// random +-10% so servers do not refresh in lockstep. Without an expiry
// there is nothing to schedule.
func (s *session) issued(m *Manager, t time.Time) {
	if t.IsZero() {
		t = time.Now()
	}
	s.issuedAt = t
	s.due = time.Time{}
	if s.creds.ExpiresAt.IsZero() {
		return
	}
	wait := time.Duration(float64(s.creds.ExpiresAt.Sub(t)) * keepAliveFraction)
	wait = max(wait, m.kaMin)
	wait = time.Duration(float64(wait) * (0.9 + 0.2*rand.Float64()))
	s.due = t.Add(wait)
}

// dead reports whether the grant is parked: calls answer needs_auth without
// a request. A terminal code is final until the admin reconnects; a grant
// parked by soft strikes is still probed by the refresher (softDead).
func (s *session) dead() bool {
	return terminalCodes[s.creds.Status.LastErrorCode] || s.softDead()
}

// softDead reports whether the grant is parked by strikes of a soft code.
func (s *session) softDead() bool {
	st := s.creds.Status
	return isSoftCode(st.LastErrorCode) && st.ConsecutiveFailures >= strikes
}

// deadError is the error for a parked grant, from its stored status.
func (s *session) deadError() error { return s.deadErrorFor(s.creds.Status) }

func (s *session) deadErrorFor(st store.OAuthStatus) error {
	switch {
	case terminalCodes[st.LastErrorCode]:
		return fmt.Errorf("%w: refresh rejected: %s", upstream.ErrNeedsAuth, st.LastRefreshResult)
	case strings.HasPrefix(st.LastErrorCode, clientMetadataPrefix):
		return fmt.Errorf("%w: the provider could not use the client metadata document %d times (%s): check that it is served on the public URL; retrying every %s",
			upstream.ErrNeedsAuth, st.ConsecutiveFailures, st.LastErrorCode, probeEvery)
	}
	return fmt.Errorf("%w: the provider refused the refresh %d times: reconnect (retrying every %s)", upstream.ErrNeedsAuth, st.ConsecutiveFailures, probeEvery)
}

// keepAliveDue reports whether the background refresher should refresh the
// session now. The caller holds the server's lock. A grant parked by soft
// strikes is due at kaNext (at once after a restart), whatever its expiry.
func (m *Manager) keepAliveDue(s *session, now time.Time) bool {
	if s.creds.RefreshToken == "" || terminalCodes[s.creds.Status.LastErrorCode] {
		return false
	}
	if s.softDead() {
		return !now.Before(s.kaNext)
	}
	if s.creds.ExpiresAt.IsZero() || s.due.IsZero() {
		return false
	}
	return !now.Before(s.due) && !now.Before(s.kaNext)
}

// StartKeepAlive starts the background refresher, once. Call it after
// LoadIndex and Close the manager on shutdown.
//
// For every connected oauth server with a refresh token and a known expiry
// it refreshes at about 80% of the access token's lifetime (at least a
// minute, jittered), using the same per-server lock as Token, so a
// credential is never refreshed twice at once. A server without an expiry
// is not refreshed proactively; neither is one whose grant was rejected,
// until it is connected again.
func (m *Manager) StartKeepAlive() {
	m.kaMu.Lock()
	defer m.kaMu.Unlock()
	if m.kaCancel != nil {
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	m.kaCancel = cancel
	m.kaWG.Add(1)
	go func() {
		defer m.kaWG.Done()
		t := time.NewTicker(m.kaScan)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				m.keepAliveTick(ctx)
			}
		}
	}()
}

// Close stops the background refresher and waits for it, including a
// refresh in flight, which is always allowed to finish and store its
// tokens. Then it makes one last, bounded attempt to store tokens that a
// failed write left only in memory.
func (m *Manager) Close() {
	m.kaMu.Lock()
	cancel := m.kaCancel
	m.kaMu.Unlock()
	if cancel != nil {
		cancel()
	}
	m.kaWG.Wait()
	m.flushPending()
}

// flushPending stores the tokens of every session marked persist pending,
// one attempt each. It is bounded but not instant: each write has its own
// timeout (see persist), so with the store unreachable shutdown can take
// that long per pending server.
func (m *Manager) flushPending() {
	m.mu.Lock()
	ids := make([]int64, 0, len(m.pending))
	for id := range m.pending {
		ids = append(ids, id)
	}
	m.mu.Unlock()
	if len(ids) == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, id := range ids {
		sv, err := m.store.GetServer(ctx, id)
		if err != nil {
			sv = &store.Server{ID: id, Name: "(unknown)"}
		}
		l := m.lock(id)
		l.Lock()
		m.mu.Lock()
		s := m.cached[id]
		m.mu.Unlock()
		if s != nil && s.persistPending {
			_ = m.persist(ctx, sv, s, false)
		}
		l.Unlock()
	}
}

func (m *Manager) keepAliveTick(ctx context.Context) {
	m.mu.Lock()
	ids := make([]int64, 0, len(m.hasCr))
	for id := range m.hasCr {
		ids = append(ids, id)
	}
	m.mu.Unlock()
	for _, id := range ids {
		if ctx.Err() != nil {
			return
		}
		sv, err := m.store.GetServer(ctx, id)
		if errors.Is(err, store.ErrNotFound) {
			m.forget(id)
			continue
		}
		if err != nil || sv.AuthMode != store.AuthOAuth {
			if err == nil {
				m.forget(id)
			}
			continue
		}
		// Errors are logged by the refresh itself; not-connected and
		// needs-auth outcomes need no action here.
		rq := tokenRequest{keepAlive: true, startedAt: time.Now()}
		_, _ = m.token(ctx, sv, &rq)
		m.announceParked(sv, &rq)
	}
}

// forget drops a server that was deleted or no longer uses OAuth.
func (m *Manager) forget(id int64) {
	l := m.lock(id)
	l.Lock()
	defer l.Unlock()
	m.mu.Lock()
	delete(m.cached, id)
	delete(m.pending, id)
	m.mu.Unlock()
	m.setIndex(id, "")
}
