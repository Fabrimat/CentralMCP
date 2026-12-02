package upstream

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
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
	// onAuthFailure is called with the status of a 401 or 403 answer from
	// the configured host to a request that carries the session: every POST
	// and, for the legacy SSE transport, the GET of its event stream.
	onAuthFailure func(status int)
	// streamable is set for the streamable HTTP transport, unset for the
	// legacy SSE one.
	streamable bool
	// streamWait, when set (streamable HTTP only), bounds how long the GET
	// of the optional standalone event stream may wait for response headers.
	streamWait time.Duration
	// onStreamUnanswered is called when that GET is given up.
	onStreamUnanswered func()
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
	var resp *http.Response
	var err error
	if ours && t.streamable && t.streamWait > 0 && req.Method == http.MethodGet {
		resp, err = t.standaloneStream(req)
	} else {
		resp, err = t.base.RoundTrip(req)
	}
	if err == nil && ours && t.onAuthFailure != nil && t.carriesSession(req) &&
		(resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden) {
		t.onAuthFailure(resp.StatusCode)
	}
	return resp, err
}

// carriesSession reports whether a refusal of req means the server refuses
// the credentials. With streamable HTTP only POSTs carry the session: the
// standalone GET stream and the closing DELETE are optional, and gateways
// in front of MCP servers (AWS API Gateway for one) answer 403 to methods
// they do not route, whatever the token. With the legacy SSE transport the
// GET is the session's event stream.
func (t *authTransport) carriesSession(req *http.Request) bool {
	switch req.Method {
	case http.MethodPost:
		return true
	case http.MethodGet:
		return !t.streamable
	}
	return false
}

// standaloneStream sends the GET that opens the standalone event stream of
// a streamable HTTP session. The SDK sends it inside Connect and waits for
// its answer, so a server or proxy that never answers it (one that buffers
// event streams until they end) would block the connect. A server streaming
// events sends its headers at once; one that has not answered within
// streamWait is taken not to offer the stream, which the MCP specification
// allows, and gets the answer that says so: 405.
func (t *authTransport) standaloneStream(req *http.Request) (*http.Response, error) {
	ctx, cancel := context.WithCancel(req.Context())
	type result struct {
		resp *http.Response
		err  error
	}
	done := make(chan result, 1)
	go func() {
		resp, err := t.base.RoundTrip(req.WithContext(ctx))
		done <- result{resp, err}
	}()
	timer := time.NewTimer(t.streamWait)
	defer timer.Stop()
	select {
	case r := <-done:
		if r.err != nil {
			cancel()
			return nil, r.err
		}
		r.resp.Body = &cancelOnClose{ReadCloser: r.resp.Body, cancel: cancel}
		return r.resp, nil
	case <-timer.C:
		cancel()
		go func() {
			if r := <-done; r.resp != nil {
				_ = r.resp.Body.Close()
			}
		}()
		if t.onStreamUnanswered != nil {
			t.onStreamUnanswered()
		}
		return &http.Response{
			Status:     "405 Method Not Allowed",
			StatusCode: http.StatusMethodNotAllowed,
			Proto:      "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1,
			Header:  http.Header{"Content-Type": {"text/plain"}},
			Body:    http.NoBody,
			Request: req,
		}, nil
	}
}

// cancelOnClose ends the request context of a stream when its body is
// closed.
type cancelOnClose struct {
	io.ReadCloser
	cancel context.CancelFunc
}

func (c *cancelOnClose) Close() error {
	err := c.ReadCloser.Close()
	c.cancel()
	return err
}
