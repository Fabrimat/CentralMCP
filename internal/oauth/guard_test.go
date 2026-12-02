package oauth

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// TestGuardedClientRedirects checks that a POST is never replayed to the
// target of a redirect, while discovery GETs still follow one.
func TestGuardedClientRedirects(t *testing.T) {
	var leaked atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if b, _ := io.ReadAll(r.Body); len(b) > 0 {
			leaked.Add(1)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{}`)
	}))
	defer target.Close()
	for _, code := range []int{http.StatusFound, http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
		redirector := httptest.NewServer(http.RedirectHandler(target.URL+"/token", code))
		c := guardedClient()

		resp, err := c.Post(redirector.URL, "application/x-www-form-urlencoded",
			strings.NewReader("grant_type=refresh_token&refresh_token=secret-refresh"))
		if err == nil {
			resp.Body.Close()
			t.Errorf("%d: POST followed the redirect", code)
		} else if !strings.Contains(err.Error(), "refusing to follow a redirect of a POST") {
			t.Errorf("%d: unexpected error %v", code, err)
		}

		resp, err = c.Get(redirector.URL)
		if err != nil {
			t.Errorf("%d: GET did not follow the redirect: %v", code, err)
		} else {
			resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Errorf("%d: GET ended with %d", code, resp.StatusCode)
			}
		}
		redirector.Close()
	}
	if n := leaked.Load(); n != 0 {
		t.Fatalf("a request body reached the redirect target %d times", n)
	}
}

func TestGuardedClientRedirectLimit(t *testing.T) {
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, srv.URL+"/again", http.StatusFound)
	}))
	defer srv.Close()
	resp, err := guardedClient().Get(srv.URL)
	if err == nil {
		resp.Body.Close()
		t.Fatal("an endless redirect chain was followed")
	}
	if !strings.Contains(err.Error(), "too many redirects") {
		t.Fatalf("unexpected error %v", err)
	}
}
