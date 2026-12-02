package upstream

import (
	"context"
	"net/http"
	"net/url"
	"strings"
)

// authTransport injects the static credentials of one server and reports
// 401/403 answers.
//
// Credentials are added only to requests for the configured scheme and host.
// http.Client strips Authorization on cross-host redirects, but a round
// tripper runs on every hop, so it has to make that check itself.
type authTransport struct {
	base    http.RoundTripper
	scheme  string
	host    string
	bearer  string
	headers map[string]string
	// bearerFunc, if set, supplies the bearer token per request (OAuth).
	bearerFunc func(ctx context.Context) (string, error)
	// onAuthFailure is called with the status of every 401 or 403 answer
	// from the configured host.
	onAuthFailure func(status int)
}

func newAuthTransport(base http.RoundTripper, endpoint *url.URL, bearer string, headers map[string]string, onAuthFailure func(int)) *authTransport {
	return &authTransport{
		base:          base,
		scheme:        strings.ToLower(endpoint.Scheme),
		host:          strings.ToLower(endpoint.Host),
		bearer:        bearer,
		headers:       headers,
		onAuthFailure: onAuthFailure,
	}
}

func (t *authTransport) sameOrigin(u *url.URL) bool {
	return strings.ToLower(u.Scheme) == t.scheme && strings.ToLower(u.Host) == t.host
}

func (t *authTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	ours := t.sameOrigin(req.URL)
	if ours && t.bearerFunc != nil {
		token, err := t.bearerFunc(req.Context())
		if err != nil {
			if req.Body != nil {
				_ = req.Body.Close()
			}
			return nil, err
		}
		req = req.Clone(req.Context())
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if ours && (t.bearer != "" || len(t.headers) > 0) {
		req = req.Clone(req.Context())
		for k, v := range t.headers {
			req.Header.Set(k, v)
		}
		if t.bearer != "" {
			req.Header.Set("Authorization", "Bearer "+t.bearer)
		}
	}
	resp, err := t.base.RoundTrip(req)
	if err == nil && ours && t.onAuthFailure != nil &&
		(resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden) {
		t.onAuthFailure(resp.StatusCode)
	}
	return resp, err
}
