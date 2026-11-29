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

// loginThrottle limits login attempts per client address. A client over
// its limit only locks itself out, until the window ends. Failures from
// other addresses never refuse a login: past a global count they only add
// delay. When too many addresses are tracked, new ones share one overflow
// bucket, which keeps memory bounded.
type loginThrottle struct {
	perClient  int
	slowAfter  int // global attempts per window before extra delay
	extraDelay time.Duration
	window     time.Duration
	maxTrack   int
	now        func() time.Time

	mu      sync.Mutex
	start   time.Time
	total   int
	clients map[string]int
}

const overflowBucket = "\x00overflow"

func newLoginThrottle(now func() time.Time) *loginThrottle {
	return &loginThrottle{perClient: 10, slowAfter: 50, extraDelay: 2 * time.Second, window: time.Minute,
		maxTrack: 4096, now: now, clients: map[string]int{}}
}

func (t *loginThrottle) rollLocked() {
	if t.now().Sub(t.start) >= t.window {
		t.start, t.total = t.now(), 0
		clear(t.clients)
	}
}

func (t *loginThrottle) bucketLocked(client string) string {
	if _, tracked := t.clients[client]; !tracked && len(t.clients) >= t.maxTrack {
		return overflowBucket
	}
	return client
}

// acquire counts an attempt for client, in the same step as the limit
// check, and reports whether it may go ahead and how long to wait first.
func (t *loginThrottle) acquire(client string) (ok bool, delay time.Duration) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.rollLocked()
	b := t.bucketLocked(client)
	if t.clients[b] >= t.perClient {
		return false, 0
	}
	t.clients[b]++
	t.total++
	if t.total > t.slowAfter {
		delay = t.extraDelay
	}
	return true, delay
}

// release gives back the attempt of a successful login.
func (t *loginThrottle) release(client string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	b := client
	if _, tracked := t.clients[client]; !tracked {
		b = overflowBucket
	}
	if t.clients[b] > 0 {
		t.clients[b]--
		t.total--
	}
}

// passwordMatches compares in constant time, whatever the lengths.
func passwordMatches(got, want string) bool {
	g := sha256.Sum256([]byte(got))
	w := sha256.Sum256([]byte(want))
	return subtle.ConstantTimeCompare(g[:], w[:]) == 1
}
