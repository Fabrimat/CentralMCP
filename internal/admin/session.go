package admin

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	cookieName = "cmcp_admin"
	cookiePath = "/admin"
)

// sessions issues and checks signed admin session cookies.
//
// The signing key is random per process: a restart logs the admin out, and
// so does a password change (which needs a restart). Logged-out sessions
// are remembered until they would have expired anyway.
type sessions struct {
	key [32]byte
	ttl time.Duration
	now func() time.Time

	mu      sync.Mutex
	revoked map[string]time.Time // session id -> expiry
}

func newSessions(ttl time.Duration) *sessions {
	s := &sessions{ttl: ttl, now: time.Now, revoked: map[string]time.Time{}}
	if _, err := rand.Read(s.key[:]); err != nil {
		panic(err)
	}
	return s
}

func (s *sessions) mac(parts ...[]byte) []byte {
	m := hmac.New(sha256.New, s.key[:])
	for _, p := range parts {
		m.Write(p)
		m.Write([]byte{0})
	}
	return m.Sum(nil)
}

// issue returns a new cookie value and its session id.
func (s *sessions) issue() (value, id string) {
	payload := make([]byte, 24)
	if _, err := rand.Read(payload[:16]); err != nil {
		panic(err)
	}
	binary.BigEndian.PutUint64(payload[16:], uint64(s.now().Add(s.ttl).Unix()))
	enc := base64.RawURLEncoding
	value = enc.EncodeToString(payload) + "." + enc.EncodeToString(s.mac([]byte("session"), payload))
	return value, enc.EncodeToString(payload[:16])
}

// verify returns the session id of a valid, unexpired, not revoked cookie
// value.
func (s *sessions) verify(value string) (string, bool) {
	enc := base64.RawURLEncoding
	p, sig, ok := strings.Cut(value, ".")
	if !ok {
		return "", false
	}
	payload, err1 := enc.DecodeString(p)
	gotMAC, err2 := enc.DecodeString(sig)
	if err1 != nil || err2 != nil || len(payload) != 24 {
		return "", false
	}
	if !hmac.Equal(gotMAC, s.mac([]byte("session"), payload)) {
		return "", false
	}
	exp := time.Unix(int64(binary.BigEndian.Uint64(payload[16:])), 0)
	if !s.now().Before(exp) {
		return "", false
	}
	id := enc.EncodeToString(payload[:16])
	s.mu.Lock()
	_, revoked := s.revoked[id]
	s.mu.Unlock()
	if revoked {
		return "", false
	}
	return id, true
}

func (s *sessions) revoke(value string) {
	id, ok := s.verify(value)
	if !ok {
		return
	}
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, exp := range s.revoked {
		if now.After(exp) {
			delete(s.revoked, k)
		}
	}
	s.revoked[id] = now.Add(s.ttl)
}

// csrfToken is bound to the session, so it cannot be reused across
// sessions and needs no storage.
func (s *sessions) csrfToken(sessionID string) string {
	return base64.RawURLEncoding.EncodeToString(s.mac([]byte("csrf"), []byte(sessionID)))
}

func (s *sessions) checkCSRF(sessionID, token string) bool {
	want := s.csrfToken(sessionID)
	return subtle.ConstantTimeCompare([]byte(want), []byte(token)) == 1
}

// secureRequest reports whether the browser reached us over HTTPS, directly
// or through a proxy. The admin is often reached over plain http on a
// private network while the public URL is https, so this is decided per
// request rather than from the configuration.
func secureRequest(r *http.Request) bool {
	return r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
}

func (s *sessions) setCookie(w http.ResponseWriter, r *http.Request, value string) {
	http.SetCookie(w, &http.Cookie{
		Name:     cookieName,
		Value:    value,
		Path:     cookiePath,
		MaxAge:   int(s.ttl / time.Second),
		HttpOnly: true,
		Secure:   secureRequest(r),
		SameSite: http.SameSiteLaxMode,
	})
}

func clearCookie(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{
		Name:     cookieName,
		Value:    "",
		Path:     cookiePath,
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   secureRequest(r),
		SameSite: http.SameSiteLaxMode,
	})
}

// loginThrottle limits login attempts:
//   - every address gets at most perClient attempts per window, so a client
//     over its limit only locks itself out until the window ends;
//   - addresses that never logged in successfully also share a hard global
//     cap per window, which bounds guessing from many addresses;
//   - addresses that logged in successfully recently are exempt from the
//     global cap, so a flood from elsewhere cannot lock the admin out.
//
// Memory is bounded: the global cap bounds the addresses tracked per window,
// and at most maxTrusted addresses are remembered as trusted.
type loginThrottle struct {
	perClient  int
	global     int
	window     time.Duration
	trustFor   time.Duration
	maxTrusted int
	now        func() time.Time

	mu      sync.Mutex
	start   time.Time
	total   int // attempts from untrusted addresses in this window
	clients map[string]int
	trusted map[string]time.Time // address -> trusted until
}

func newLoginThrottle(now func() time.Time) *loginThrottle {
	return &loginThrottle{perClient: 10, global: 100, window: time.Minute, trustFor: 30 * 24 * time.Hour,
		maxTrusted: 64, now: now, clients: map[string]int{}, trusted: map[string]time.Time{}}
}

func (t *loginThrottle) rollLocked() {
	if t.now().Sub(t.start) >= t.window {
		t.start, t.total = t.now(), 0
		clear(t.clients)
	}
}

func (t *loginThrottle) trustedLocked(client string) bool {
	until, ok := t.trusted[client]
	if ok && t.now().After(until) {
		delete(t.trusted, client)
		return false
	}
	return ok
}

// acquire counts an attempt for client, in the same step as the limit
// checks, and reports whether it may go ahead.
func (t *loginThrottle) acquire(client string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.rollLocked()
	if t.clients[client] >= t.perClient {
		return false
	}
	trusted := t.trustedLocked(client)
	if !trusted {
		if t.total >= t.global {
			return false
		}
		t.total++
	}
	t.clients[client]++
	return true
}

// succeeded gives back the attempt of a successful login and trusts the
// address from now on.
func (t *loginThrottle) succeeded(client string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.clients[client] > 0 {
		t.clients[client]--
		if !t.trustedLocked(client) && t.total > 0 {
			t.total--
		}
	}
	if _, ok := t.trusted[client]; !ok && len(t.trusted) >= t.maxTrusted {
		// Forget the address trusted for the shortest remaining time.
		var oldest string
		for addr, until := range t.trusted {
			if oldest == "" || until.Before(t.trusted[oldest]) {
				oldest = addr
			}
		}
		delete(t.trusted, oldest)
	}
	t.trusted[client] = t.now().Add(t.trustFor)
}

// passwordMatches compares in constant time, whatever the lengths.
func passwordMatches(got, want string) bool {
	g := sha256.Sum256([]byte(got))
	w := sha256.Sum256([]byte(want))
	return subtle.ConstantTimeCompare(g[:], w[:]) == 1
}
