package oauth

import (
	"errors"
	"html/template"
	"net/http"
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
