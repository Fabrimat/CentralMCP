package oauth

import (
	"encoding/json"
	"errors"
	"html/template"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// The callback is often the only route exposed to the internet, and the
// admin UI usually lives on another (private) host, so it answers with a
// self-contained page instead of redirecting into the admin.
var callbackPage = template.Must(template.New("cb").Parse(`<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{.Title}} - CentralMCP</title></head>
<body>
<h1>{{.Title}}</h1>
<p>{{.Message}}</p>
<p>You can close this tab and go back to the CentralMCP admin.</p>
</body>
</html>
`))

// CallbackHandler serves GET /oauth/callback. It needs no session: the
// single-use state from the pending attempt is what ties the redirect to an
// authorization the admin started.
func (m *Manager) CallbackHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Cache-Control", "no-store")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Content-Security-Policy", "default-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Content-Type", "text/html; charset=utf-8")

		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		q := r.URL.Query()
		_, err := m.Callback(r.Context(), q.Get("state"), q.Get("code"), q.Get("iss"),
			q.Get("error"), q.Get("error_description"))

		data := struct{ Title, Message string }{"Connected", "The server is now authorized. CentralMCP connects to it on its next use."}
		status := http.StatusOK
		if err != nil {
			status = http.StatusBadRequest
			data.Title = "Authorization failed"
			var ce *CallbackError
			switch {
			case errors.As(err, &ce):
				data.Message = ce.Msg
			case errors.Is(err, ErrInvalidState):
				data.Message = ErrInvalidState.Error()
			default:
				m.log.Error("oauth callback failed", "err", err)
				status = http.StatusInternalServerError
				data.Message = "Something went wrong while completing the authorization. Check the server logs."
			}
		}
		w.WriteHeader(status)
		_ = callbackPage.Execute(w, data)
	})
}

// ClientMetadataURL returns where the client ID metadata document is served
// for a public URL, or "" when that URL is not https: providers only accept
// a client ID that is a non-root https URL.
func ClientMetadataURL(publicURL string) string {
	u := strings.TrimRight(publicURL, "/") + "/oauth/client-metadata.json"
	pu, err := url.Parse(u)
	if err != nil || pu.Scheme != "https" || pu.Path == "" {
		return ""
	}
	return u
}

// metadataLogEvery is the least time between two log lines for fetches of
// the client metadata document.
const metadataLogEvery = 10 * time.Second

// ClientMetadataHandler serves GET /oauth/client-metadata.json, the client
// ID metadata document. It answers 404 when no document URL is configured.
func (m *Manager) ClientMetadataHandler() http.Handler {
	doc := map[string]any{
		"client_id":                  m.metaURL,
		"client_name":                "CentralMCP",
		"redirect_uris":              []string{m.redirect},
		"grant_types":                []string{"authorization_code", "refresh_token"},
		"response_types":             []string{"code"},
		"token_endpoint_auth_method": "none",
	}
	body, _ := json.Marshal(doc)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if m.metaURL == "" {
			http.NotFound(w, r)
			return
		}
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "public, max-age=300")
		_, _ = w.Write(body)
		// Providers fetch the document to validate refreshes too; a line
		// per fetch (at most one per metadataLogEvery, the path is public)
		// shows whether a provider's "could not fetch" ever reached us.
		now := time.Now().UnixNano()
		if last := m.metaLogged.Load(); now-last >= int64(metadataLogEvery) && m.metaLogged.CompareAndSwap(last, now) {
			m.log.Info("client metadata document served", "user_agent", sanitizeText(r.UserAgent(), 80))
		}
	})
}
