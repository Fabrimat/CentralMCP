package oauth

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"golang.org/x/oauth2"

	"github.com/Fabrimat/CentralMCP/internal/store"
	"github.com/Fabrimat/CentralMCP/internal/upstream"
)

// Warnings shown with the status of a server.
const (
	// NoRefreshTokenWarning is shown when the code exchange returned no
	// refresh token.
	NoRefreshTokenWarning = "No refresh token was issued: reconnect when the access token expires"
	// NoRefreshTokenHint says what may make a provider issue one.
	NoRefreshTokenHint = "Some providers only issue a refresh token when the scopes include offline_access or the authorize parameters include prompt=consent."
)

// strikes is how many consecutive failures of the same kind, for a token
// endpoint answer without a usable error code, it takes to give up on a
// grant.
const strikes = 3

// Status describes a server's OAuth connection for the admin UI and the
// admin MCP. It holds no secret. LastRefreshResult and GrantedScope come
// from the provider (redacted, truncated): treat them as untrusted text.
type Status struct {
	Connected  bool
	ExpiresAt  time.Time
	CanRefresh bool
	Issuer     string
	Registered bool // the client was registered dynamically

	// ExpiryUnknown: the provider gave no expiry; the token is used until
	// the upstream rejects it.
	ExpiryUnknown bool
	// NoRefreshToken: the code exchange returned no refresh token.
	NoRefreshToken      bool
	LastRefreshAt       time.Time
	LastRefreshResult   string // "ok" or the error of the last failed refresh
	LastErrorCode       string
	ConsecutiveFailures int
	GrantedScope        string
	// PersistPending: refreshed tokens are held in memory because writing
	// them failed; they are written at the next use.
	PersistPending bool
}

// Status reports whether a server has credentials and their health.
func (m *Manager) Status(ctx context.Context, sv *store.Server) Status {
	c, err := m.store.GetOAuthCredentials(ctx, sv.ID)
	if err != nil || c.Resource != sv.URL {
		return Status{}
	}
	var ac attemptContext
	_ = json.Unmarshal([]byte(c.ClientRegistrationJSON), &ac)
	m.mu.Lock()
	pending := m.pending[sv.ID]
	m.mu.Unlock()
	return Status{
		Connected: true, ExpiresAt: c.ExpiresAt, ExpiryUnknown: c.ExpiresAt.IsZero(),
		CanRefresh: c.RefreshToken != "", Issuer: ac.Discovery.Issuer, Registered: ac.Registered,
		NoRefreshToken: c.Status.NoRefreshToken, LastRefreshAt: c.Status.LastRefreshAt,
		LastRefreshResult: c.Status.LastRefreshResult, LastErrorCode: c.Status.LastErrorCode,
		ConsecutiveFailures: c.Status.ConsecutiveFailures, GrantedScope: c.Status.GrantedScope,
		PersistPending: pending,
	}
}

// tokenRequest says why Token is called.
type tokenRequest struct {
	force bool
	// startedAt is when the caller began to wait for the server's lock: a
	// refresh that finished after it is shared instead of repeated.
	startedAt time.Time
	// parked is set by token when this call's refresh ended the grant (a
	// terminal code or the third strike).
	parked bool
	// keepAlive: the background refresher; refreshes only when due.
	keepAlive bool
	// revived is set by token when this call's refresh brought back a grant
	// that was parked by soft failures.
	revived bool
}

// Token implements upstream.TokenProvider. One refresh at a time runs per
// server; concurrent callers wait for it and share its result, success or
// failure.
func (m *Manager) Token(ctx context.Context, sv *store.Server, force bool) (string, error) {
	rq := tokenRequest{force: force, startedAt: time.Now()}
	tok, err := m.token(ctx, sv, &rq)
	return tok, err
}

// announceParked restarts the server's session when the background
// refresher just ended its grant, so the pool's health moves to needs_auth
// now (the restart asks for a token, which answers needs_auth from the
// stored status without a request) instead of when the access token
// expires. A refresh made for the pool's own call needs no announcement:
// the error already parks the server. It runs outside the server's lock and
// on its own goroutine.
//
// It does the same when the refresher's probe revived a grant parked by soft
// failures: the pool stopped trying when it parked, so only a restart brings
// the server back.
func (m *Manager) announceParked(sv *store.Server, rq *tokenRequest) {
	if (rq.parked || rq.revived) && rq.keepAlive {
		go m.changed(sv.ID)
	}
}

func (m *Manager) token(ctx context.Context, sv *store.Server, rq *tokenRequest) (string, error) {
	ctx = m.forServer(ctx, sv)
	l := m.lock(sv.ID)
	l.Lock()
	defer l.Unlock()

	m.mu.Lock()
	s := m.cached[sv.ID]
	m.mu.Unlock()
	if s == nil {
		c, err := m.store.GetOAuthCredentials(ctx, sv.ID)
		if errors.Is(err, store.ErrNotFound) {
			return "", fmt.Errorf("%w: not connected", upstream.ErrNeedsAuth)
		}
		if err != nil {
			return "", err
		}
		ac, err := decodeContext([]byte(c.ClientRegistrationJSON))
		if err != nil {
			return "", fmt.Errorf("%w: stored client is unreadable", upstream.ErrNeedsAuth)
		}
		ac.ClientSecret = c.ClientSecret
		s = &session{creds: c, ctx: *ac}
		s.issued(m, c.UpdatedAt)
		// A grant stored as dead parks the pool: a probe that revives it
		// must restart the server.
		s.parked = s.dead()
		m.mu.Lock()
		m.cached[sv.ID] = s
		m.mu.Unlock()
	}
	// Tokens are bound to the URL they were issued for: never send them
	// anywhere else, for example after the server URL was edited.
	if s.creds.Resource != sv.URL {
		return "", fmt.Errorf("%w: the credentials were issued for another URL", upstream.ErrNeedsAuth)
	}

	// Tokens a failed write left only in memory are stored before anything
	// else; a failure here changes nothing for this call.
	if s.persistPending {
		if err := m.persist(ctx, sv, s, false); errors.Is(err, store.ErrNotFound) {
			return "", fmt.Errorf("%w: disconnected", upstream.ErrNeedsAuth)
		}
	}

	// A grant known to be gone (rejected earlier, by this process or one
	// before it) is never used or sent again, even while the cached access
	// token has not expired: the server answers needs_auth at once, also
	// after a restart of its session. A terminal code needs a new
	// authorization. A grant parked by soft strikes was never refused as
	// such (its refresh token was not rotated, since no answer carried a new
	// one), so only the background refresher probes it, at most every
	// m.probeEvery, and a success brings it back.
	probe := rq.keepAlive && s.softDead() && m.keepAliveDue(s, time.Now())
	if s.dead() && !probe {
		s.parked = true
		return "", s.deadError()
	}

	force := rq.force
	if rq.keepAlive {
		if !probe && !m.keepAliveDue(s, time.Now()) {
			return "", nil
		}
		force = true
	}
	expired := !s.creds.ExpiresAt.IsZero() && time.Until(s.creds.ExpiresAt) < refreshMargin
	if !force && !expired && s.creds.AccessToken != "" {
		return s.creds.AccessToken, nil
	}
	// A refresh that ran while this caller waited for the lock is shared:
	// its tokens are fresh, or its failure would repeat.
	if s.refreshedAt.After(rq.startedAt) && s.creds.AccessToken != "" {
		if rq.keepAlive {
			return "", nil
		}
		return s.creds.AccessToken, nil
	}
	if s.failure != nil && s.failedAt.After(rq.startedAt) {
		return "", s.failure
	}
	if s.creds.RefreshToken == "" {
		return "", fmt.Errorf("%w: the access token expired and there is no refresh token", upstream.ErrNeedsAuth)
	}
	// Refresh and persist even if this caller gives up: once the provider
	// has rotated the refresh token, losing the new one would strand the
	// server.
	rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	ctx = rctx
	oldRefresh := s.creds.RefreshToken
	tok, err := m.refresh(ctx, &s.ctx, oldRefresh)
	if err != nil {
		return "", m.refreshFailed(ctx, sv, s, err, rq)
	}
	if s.parked {
		rq.revived, s.parked = true, false
		m.log.Info("oauth grant works again: the server reconnects without a new authorization", "server", sv.Name)
	}
	refresh := tok.RefreshToken
	if refresh == "" {
		refresh = oldRefresh // not rotated
	}
	tokenType := tok.TokenType
	if tokenType == "" {
		tokenType = "Bearer"
	}
	expiresIn, scope := tokenFacts(tok)
	now := time.Now()

	// The new tokens go into memory first: with rotation the old refresh
	// token is dead now, so a failed write must never lose the new one.
	updated := *s.creds
	updated.AccessToken, updated.RefreshToken, updated.TokenType, updated.ExpiresAt = tok.AccessToken, refresh, tokenType, tok.Expiry
	st := updated.Status
	st.LastRefreshAt, st.LastRefreshResult, st.LastErrorCode, st.ConsecutiveFailures = now, "ok", "", 0
	st.LastExpiresIn = expiresIn
	if scope != "" {
		st.GrantedScope = scope
	}
	updated.Status = st
	s.creds = &updated
	s.refreshedAt, s.failure, s.kaNext, s.kaFails = now, nil, time.Time{}, 0
	s.issued(m, now)
	m.setPending(sv.ID, true)
	s.persistPending = true
	m.log.Info("oauth token refreshed", "server", sv.Name, "expires_in", expiresIn,
		"refresh_token_present", tok.RefreshToken != "", "rotated", tok.RefreshToken != "" && tok.RefreshToken != oldRefresh,
		"scope", scope)
	if err := m.persist(ctx, sv, s, true); errors.Is(err, store.ErrNotFound) {
		return "", fmt.Errorf("%w: disconnected", upstream.ErrNeedsAuth)
	}
	m.writeStatus(ctx, sv, st)
	return tok.AccessToken, nil
}

// refreshFailed records a failed refresh and returns the error for the
// callers. The counter of consecutive failures counts soft failures of the
// same kind at least m.strikeGap apart; a different soft code starts it again
// at one, and transient failures leave it alone.
func (m *Manager) refreshFailed(ctx context.Context, sv *store.Server, s *session, err error, rq *tokenRequest) error {
	f := classifyFor(err, isMetadataClient(s.ctx.ClientID))
	wasDead := s.dead()
	var de *detailError
	if errors.As(err, &de) && len(de.fields) > 0 {
		m.log.Warn("oauth token endpoint answered without an error code", "server", sv.Name,
			"status", de.Response.StatusCode, "fields", de.fields, "detail", de.detail)
	}
	st := s.creds.Status
	n := 1 // consecutive failures after this one
	now := time.Now()
	tooSoon := false
	if f.soft && st.LastErrorCode == f.code && st.ConsecutiveFailures > 0 {
		n = st.ConsecutiveFailures + 1
		if now.Sub(s.strikeAt) < m.strikeGap {
			// A blip must not kill a grant: a strike right after the
			// previous one is recorded below but not counted.
			n, tooSoon = st.ConsecutiveFailures, true
		}
	}
	if f.soft && !tooSoon {
		s.strikeAt = now
	}
	st.LastRefreshAt, st.LastRefreshResult = now, sanitizeText(upstream.RedactURLs(oauthErrorText(err)), 200)
	transient := !f.soft && !f.immediate
	if wasDead && f.soft && n < strikes {
		// A probe of a parked grant that fails with another soft code
		// keeps it parked: it has not worked since.
		n = strikes
	}
	switch {
	case tooSoon:
		// Only the result text and time changed.
	case !transient:
		st.LastErrorCode, st.ConsecutiveFailures = f.code, n
	case st.ConsecutiveFailures == 0:
		// A transient failure never touches the count or breaks a streak
		// of strikes: with none running it is only recorded as the code.
		st.LastErrorCode = f.code
	default:
		n = st.ConsecutiveFailures
	}
	c := *s.creds
	c.Status = st
	s.creds = &c
	m.writeStatus(ctx, sv, st)

	var out error
	switch {
	case f.immediate:
		// Also when a probe of a soft-parked grant gets a terminal code: the
		// pool's error must stop promising a retry.
		rq.parked = !s.parked || wasDead
		s.parked = true
		m.log.Error("oauth refresh rejected: authorize the server again", "server", sv.Name, "code", f.code, "err", st.LastRefreshResult)
		out = fmt.Errorf("%w: refresh rejected: %s", upstream.ErrNeedsAuth, st.LastRefreshResult)
	case wasDead && s.dead():
		// A failed probe: still parked, nothing new to announce.
		m.log.Warn("oauth refresh still failing", "server", sv.Name, "code", f.code, "retry_in", m.probeEvery)
		out = s.deadError()
	case f.soft && !tooSoon && n >= strikes:
		rq.parked = !s.parked
		s.parked = true
		m.log.Error("oauth refresh refused repeatedly: the server needs authorization", "server", sv.Name,
			"code", f.code, "failures", n, "retry_in", m.probeEvery)
		out = s.deadErrorFor(st)
	default:
		m.log.Warn("oauth refresh failed", "server", sv.Name, "code", f.code, "failures", n)
		out = fmt.Errorf("token refresh: %s", st.LastRefreshResult)
	}
	s.failure, s.failedAt = out, now
	// The background refresher backs off with every failed attempt, of any
	// kind: doubling from kaBackoff, at most keepAliveBackoffMax. A grant
	// parked by soft strikes is probed every m.probeEvery instead.
	s.kaFails++
	s.kaNext = now.Add(min(m.kaBackoff<<min(s.kaFails-1, 10), keepAliveBackoffMax))
	if s.softDead() {
		s.kaNext = now.Add(m.probeEvery)
	}
	return out
}

// isMetadataClient reports whether a client ID is a client ID metadata
// document URL rather than an opaque registered ID.
func isMetadataClient(clientID string) bool {
	u, err := url.Parse(clientID)
	return err == nil && (u.Scheme == "https" || u.Scheme == "http") && u.Host != ""
}

// writeStatus stores the status, best effort: it never fails a token call.
func (m *Manager) writeStatus(ctx context.Context, sv *store.Server, st store.OAuthStatus) {
	wctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	if err := m.store.UpdateOAuthStatus(wctx, sv.ID, st); err != nil && !errors.Is(err, store.ErrNotFound) {
		m.log.Warn("oauth: could not store the token status", "server", sv.Name, "err", upstream.RedactURLs(err.Error()))
	}
}

func (m *Manager) setPending(serverID int64, v bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if v {
		m.pending[serverID] = true
	} else {
		delete(m.pending, serverID)
	}
}

// failure is how a token endpoint error counts.
type failure struct {
	code string
	// immediate: the grant or client is gone for good.
	immediate bool
	// soft: no usable error code with status 400 or 401; terminal only
	// after strikes consecutive failures of the same code.
	soft bool
}

var terminalCodes = map[string]bool{
	"invalid_grant": true, "invalid_client": true, "unauthorized_client": true, "invalid_target": true,
}

// TerminalCode reports whether an error code from Status.LastErrorCode ends
// the grant or client for good.
func TerminalCode(code string) bool { return terminalCodes[code] }

// classify sorts a refresh error. invalid_grant, invalid_client,
// unauthorized_client and invalid_target end the grant at once. A 400 or 401
// without an error code (blank, not JSON, or JSON without an "error" field)
// is soft. Anything else (429, 5xx, network errors, other codes) is
// transient.
func classify(err error) failure { return classifyFor(err, false) }

// classifyFor is classify for a client that is or is not a client ID
// metadata document (cimd). For such a client the provider fetches the
// document, at least whenever its cached copy is older than our
// Cache-Control allows, and answers invalid_client when that fetch fails:
// that says nothing about the grant, so it is soft (counted, retried) and
// stored as "client_metadata:invalid_client", never as the terminal code.
// An error code wrapped in a "detail" field is soft too, as
// "detail:<code>": the answer is malformed, so it is not trusted to end a
// grant at once.
func classifyFor(err error, cimd bool) failure {
	var re *oauth2.RetrieveError
	if !errors.As(err, &re) {
		return failure{code: "network"}
	}
	if cimd && re.ErrorCode == "invalid_client" {
		return failure{code: clientMetadataPrefix + "invalid_client", soft: true}
	}
	if terminalCodes[re.ErrorCode] {
		return failure{code: re.ErrorCode, immediate: true}
	}
	if re.ErrorCode != "" {
		return failure{code: sanitizeCode(re.ErrorCode)}
	}
	if re.Response == nil {
		return failure{code: "unknown"}
	}
	status := re.Response.StatusCode
	code := fmt.Sprintf("http_%d", status)
	if status != http.StatusBadRequest && status != http.StatusUnauthorized {
		return failure{code: code}
	}
	var de *detailError
	switch {
	case !errors.As(err, &de):
	case cimd && de.inner == "invalid_client":
		code = clientMetadataPrefix + "invalid_client"
	case de.inner != "":
		code = "detail:" + de.inner
	case de.code != "":
		code = "detail:" + de.code
	}
	return failure{code: code, soft: true}
}

// clientMetadataPrefix marks a soft code that blames the client metadata
// document rather than the grant.
const clientMetadataPrefix = "client_metadata:"

// terminal reports whether a token endpoint error means the grant or client
// is gone for good at once, as opposed to a failure worth retrying.
func terminal(err error) bool { return classify(err).immediate }

func isSoftCode(code string) bool {
	return code == "http_400" || code == "http_401" || strings.HasPrefix(code, "detail:") ||
		strings.HasPrefix(code, clientMetadataPrefix)
}

// detailError is a token endpoint answer that is JSON without a standard
// error field. It carries what is safe to log of it.
type detailError struct {
	*oauth2.RetrieveError
	fields []string // top-level field names
	detail string   // sanitized text of the "detail" field
	code   string   // detail as a short code, when it looks like one
	// inner is the "error" code of an OAuth error object sent as the JSON
	// text of "detail" (ElevenLabs answers
	// {"detail": "{\"error\":\"invalid_client\",...}"}), sanitized.
	inner string
}

func (e *detailError) Unwrap() error { return e.RetrieveError }

func (e *detailError) Error() string { return e.RetrieveError.Error() }

var (
	codeLike = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,60}$`)
)

// sanitizeText makes provider text fit to log and store: control characters
// become spaces, anything that looks like a token is replaced, and the
// result is cut to n runes. A scope is not run through the token filter
// (it is data the admin wants to see, and URL-shaped scopes exist).
func sanitizeText(s string, n int) string {
	return redactTokens(cleanText(s, n))
}

// SanitizeText is sanitizeText for other packages: provider or upstream text
// made fit to show a monitor (control characters replaced, token-shaped runs
// redacted, cut to n runes).
func SanitizeText(s string, n int) string { return sanitizeText(s, n) }

var (
	urlRe = regexp.MustCompile(`[A-Za-z][A-Za-z0-9+.-]*://[^\s"'<>]*`)
	runRe = regexp.MustCompile(`[A-Za-z0-9._~+/=-]{20,}`)
)

// redactTokens fails closed: every unbroken run of 20 or more characters of
// [A-Za-z0-9._~+/=-] is replaced, unless it is a URL with a scheme or a
// snake_case or kebab-case word whose segments are short. Long hex strings,
// single-case runs, digests and JWTs are therefore redacted too.
func redactTokens(s string) string {
	var b strings.Builder
	last := 0
	for _, loc := range urlRe.FindAllStringIndex(s, -1) {
		b.WriteString(redactRuns(s[last:loc[0]]))
		if urlOK(s[loc[0]:loc[1]]) {
			b.WriteString(s[loc[0]:loc[1]])
		} else {
			b.WriteString("[redacted]")
		}
		last = loc[1]
	}
	b.WriteString(redactRuns(s[last:]))
	return b.String()
}

func redactRuns(s string) string {
	return runRe.ReplaceAllStringFunc(s, func(run string) string {
		if wordsOK(run) {
			return run
		}
		return "[redacted]"
	})
}

// wordsOK: snake_case, kebab-case or dotted words. Every segment must be
// lower case letters only (at most 15) or a short number (at most 4 digits);
// a segment that mixes letters and digits, or cases, is credential-shaped
// and fails the whole run.
func wordsOK(run string) bool {
	for _, seg := range strings.FieldsFunc(run, func(r rune) bool { return r == '_' || r == '-' || r == '.' }) {
		letters, digits := 0, 0
		for _, r := range seg {
			switch {
			case r >= 'a' && r <= 'z':
				letters++
			case r >= '0' && r <= '9':
				digits++
			default:
				return false
			}
		}
		if (letters > 0 && digits > 0) || letters > 15 || digits > 4 {
			return false
		}
	}
	return true
}

// mixesLettersAndDigits reports whether s has both, whatever its length.
func mixesLettersAndDigits(s string) bool {
	var letter, digit bool
	for _, r := range s {
		switch {
		case r >= '0' && r <= '9':
			digit = true
		case r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z':
			letter = true
		}
	}
	return letter && digit
}

// urlOK accepts a URL whose pieces (split at / ? & = # @ :) are each short
// or word-like, and whose query and fragment values never mix letters and
// digits (a code or token rides there whatever its length).
func urlOK(u string) bool {
	if i := strings.IndexAny(u, "?#"); i >= 0 {
		for _, kv := range strings.FieldsFunc(u[i+1:], func(r rune) bool { return r == '&' || r == '?' || r == '#' || r == ';' }) {
			_, v, found := strings.Cut(kv, "=")
			if !found {
				v = kv
			}
			if mixesLettersAndDigits(v) {
				return false
			}
		}
	}
	for _, piece := range strings.FieldsFunc(u, func(r rune) bool { return strings.ContainsRune("/?&=#@:", r) }) {
		if len(piece) >= 20 && !wordsOK(piece) {
			return false
		}
	}
	return true
}

// sanitizeScope filters a scope string item by item (whitespace separated):
// short items and URL-shaped or word-like ones stay, credential-shaped ones
// are redacted.
func sanitizeScope(s string, n int) string {
	items := strings.Fields(cleanText(s, 4*n))
	for i, it := range items {
		switch {
		case len(it) < 20:
		case urlRe.MatchString(it) && urlRe.FindString(it) == it && urlOK(it):
		case wordsOK(it):
		default:
			items[i] = "[redacted]"
		}
	}
	return cleanText(strings.Join(items, " "), n)
}

// cleanText turns control characters into spaces and cuts to n runes.
func cleanText(s string, n int) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s)
	s = strings.TrimSpace(s)
	if r := []rune(s); len(r) > n {
		s = string(r[:n]) + "..."
	}
	return s
}

// sanitizeCode is sanitizeText for a value that should be a short code.
func sanitizeCode(s string) string {
	s = sanitizeText(s, 60)
	if !codeLike.MatchString(s) {
		return "error"
	}
	return s
}

// describeBody extracts what is safe to log from a JSON token endpoint
// answer without an "error" field: its top-level field names and a
// sanitized "detail".
func describeBody(body []byte) (fields []string, detail, code, inner string) {
	var obj map[string]json.RawMessage
	if json.Unmarshal(body, &obj) != nil {
		return nil, "", "", ""
	}
	for k := range obj {
		fields = append(fields, sanitizeText(k, 40))
	}
	sort.Strings(fields)
	raw, ok := obj["detail"]
	if !ok {
		return fields, "", "", ""
	}
	var text string
	if json.Unmarshal(raw, &text) != nil {
		text = string(raw) // a list or object: keep its JSON, sanitized
	}
	// An OAuth error object wrapped in "detail", as a JSON string or as an
	// object: its "error" is the real code.
	var wrapped struct {
		Error string `json:"error"`
	}
	if json.Unmarshal([]byte(text), &wrapped) == nil && wrapped.Error != "" {
		if c := sanitizeCode(wrapped.Error); c != "error" {
			inner = c
		}
	}
	detail = sanitizeText(upstream.RedactURLs(text), 120)
	if codeLike.MatchString(detail) && !strings.Contains(detail, "[redacted]") {
		code = detail
	}
	return fields, detail, code, inner
}

func oauthErrorText(err error) string {
	var re *oauth2.RetrieveError
	if errors.As(err, &re) {
		if re.ErrorCode != "" {
			s := re.ErrorCode
			if re.ErrorDescription != "" {
				s += ": " + re.ErrorDescription
			}
			return s
		}
		// No error code: do not echo the provider's response body.
		s := "the token endpoint request failed"
		if re.Response != nil {
			s = "the token endpoint answered HTTP " + re.Response.Status
		}
		var de *detailError
		if errors.As(err, &de) && de.detail != "" {
			s += " (detail: " + de.detail + ")"
		}
		return s
	}
	return err.Error()
}

// tokenFacts reads expires_in and scope as the provider sent them (never a
// token value), for logs and the status.
func tokenFacts(tok *oauth2.Token) (expiresIn int64, scope string) {
	switch v := tok.Extra("expires_in").(type) {
	case float64:
		expiresIn = int64(v)
	case int64:
		expiresIn = v
	case string:
		_, _ = fmt.Sscan(v, &expiresIn)
	}
	if expiresIn == 0 && !tok.Expiry.IsZero() {
		expiresIn = int64(time.Until(tok.Expiry).Round(time.Second) / time.Second)
	}
	if v, ok := tok.Extra("scope").(string); ok {
		scope = sanitizeScope(v, 500)
	}
	return expiresIn, scope
}

func randomString(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// refresh exchanges a refresh token. It is done by hand rather than with
// oauth2.TokenSource so the request can carry the resource parameter
// (RFC 8707), which the MCP authorization spec requires on token requests.
func (m *Manager) refresh(ctx context.Context, ac *attemptContext, refreshToken string) (*oauth2.Token, error) {
	form := url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {refreshToken},
	}
	if ac.ResourceIndicator != "" {
		form.Set("resource", ac.ResourceIndicator)
	}
	if len(ac.Scopes) > 0 {
		form.Set("scope", strings.Join(ac.Scopes, " "))
	}
	style := ac.authStyle()
	if style == oauth2.AuthStyleInParams {
		form.Set("client_id", ac.ClientID)
		if ac.ClientSecret != "" {
			form.Set("client_secret", ac.ClientSecret)
		}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, ac.Discovery.TokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	if style == oauth2.AuthStyleInHeader {
		req.SetBasicAuth(url.QueryEscape(ac.ClientID), url.QueryEscape(ac.ClientSecret))
	}
	resp, err := m.client(req.Context()).Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	var out struct {
		AccessToken      string  `json:"access_token"`
		TokenType        string  `json:"token_type"`
		RefreshToken     string  `json:"refresh_token"`
		ExpiresIn        flexInt `json:"expires_in"`
		Scope            string  `json:"scope"`
		Error            string  `json:"error"`
		ErrorDescription string  `json:"error_description"`
	}
	_ = json.Unmarshal(body, &out)
	if resp.StatusCode < 200 || resp.StatusCode > 299 || out.AccessToken == "" {
		re := &oauth2.RetrieveError{Response: resp, ErrorCode: out.Error, ErrorDescription: out.ErrorDescription}
		if out.Error != "" {
			return nil, re
		}
		fields, detail, code, inner := describeBody(body)
		return nil, &detailError{RetrieveError: re, fields: fields, detail: detail, code: code, inner: inner}
	}
	tok := &oauth2.Token{AccessToken: out.AccessToken, TokenType: out.TokenType, RefreshToken: out.RefreshToken}
	if out.ExpiresIn > 0 {
		tok.Expiry = time.Now().Add(time.Duration(out.ExpiresIn) * time.Second)
	}
	return tok.WithExtra(map[string]any{"expires_in": float64(out.ExpiresIn), "scope": out.Scope}), nil
}

// persist writes the session's tokens, with retry set retrying a few times
// with a short backoff (a single attempt otherwise, for the path every call
// takes while the store is down). On success persistPending is cleared. On failure it stays set
// and the failure is logged (the error text of the store holds no token).
// ErrNotFound means the credentials were deleted meanwhile: the session is
// dropped so a late refresh cannot bring them back. The caller holds the
// server's lock.
func (m *Manager) persist(ctx context.Context, sv *store.Server, s *session, retry bool) error {
	ctx = context.WithoutCancel(ctx)
	c := s.creds
	var err error
	for attempt := 0; ; attempt++ {
		wctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		err = m.store.UpdateOAuthTokens(wctx, sv.ID, c.AccessToken, c.RefreshToken, c.TokenType, c.ExpiresAt)
		cancel()
		if err == nil {
			s.persistPending = false
			m.setPending(sv.ID, false)
			return nil
		}
		if errors.Is(err, store.ErrNotFound) {
			m.mu.Lock()
			delete(m.cached, sv.ID)
			delete(m.pending, sv.ID)
			m.mu.Unlock()
			return err
		}
		if !retry || attempt >= len(m.persistBackoff) {
			break
		}
		time.Sleep(m.persistBackoff[attempt])
	}
	m.log.Error("oauth: could not store refreshed tokens; they are kept in memory and stored at the next use",
		"server", sv.Name, "err", upstream.RedactURLs(err.Error()))
	return err
}

// flexInt is a JSON integer that may also arrive as a string, as some
// providers send expires_in (golang.org/x/oauth2 accepts both too).
type flexInt int64

func (f *flexInt) UnmarshalJSON(b []byte) error {
	t := strings.Trim(strings.TrimSpace(string(b)), `"`)
	if t == "" || t == "null" {
		return nil
	}
	n, err := strconv.ParseInt(t, 10, 64)
	if err != nil {
		fl, ferr := strconv.ParseFloat(t, 64)
		if ferr != nil {
			return nil // unusable: treated as no expiry, like a missing one
		}
		n = int64(fl)
	}
	*f = flexInt(n)
	return nil
}
