// Package admin serves the admin UI under /admin: servers with their health,
// namespaces with their servers and API keys.
//
// Pages are rendered with html/template; htmx (embedded) only polls the
// health table and submits forms in place. Every route sits behind one
// wrapper that applies the security headers, the cross-origin check, the
// session check and, on every non-GET request, the CSRF token check.
package admin

import (
	"bytes"
	"context"
	"embed"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/Fabrimat/CentralMCP/internal/control"
	"github.com/Fabrimat/CentralMCP/internal/store"
	"github.com/Fabrimat/CentralMCP/internal/upstream"
)

//go:embed templates/*.html
var templateFS embed.FS

//go:embed static
var staticFS embed.FS

// Store is the part of the store the admin uses.
type Store interface {
	control.Store

	GetServerCatalog(ctx context.Context, serverID int64) (*store.ServerCatalog, error)
	CreateAdminKey(ctx context.Context, name string) (*store.AdminKey, string, error)
	ListAdminKeys(ctx context.Context) ([]*store.AdminKey, error)
	DeleteAdminKey(ctx context.Context, id int64) error
}

// Upstreams reports health, checks servers on demand and calls tools.
type Upstreams = control.Upstreams

// OAuth connects oauth servers. Optional.
type OAuth = control.OAuth

// Reloader applies the stored configuration to the running gateway.
type Reloader = control.Reloader

// Options configures the admin UI.
type Options struct {
	Password string
	// PasswordHash is a bcrypt hash of the password, used instead of
	// Password when set.
	PasswordHash string
	// PublicURL is shown as the base of namespace endpoints.
	PublicURL string
	Version   string
	Logger    *slog.Logger
	// SessionTTL defaults to 12h.
	SessionTTL time.Duration
	// OAuth, if set, enables connecting oauth servers.
	OAuth OAuth
	// OAuthRedirectURI is shown for providers that need it registered.
	OAuthRedirectURI string
	// AdminMCP says whether the admin MCP endpoint is switched on; the
	// settings page shows it next to the admin API keys.
	AdminMCP bool
	// Usage reads the tool call log for the usage page. Nil: the call log
	// is off and the page says so.
	Usage Usage
	// CallLogDropped, if set, reports how many calls the log did not
	// record.
	CallLogDropped func() uint64
}

// Usage reads the tool call log.
type Usage interface {
	ToolUsageSince(ctx context.Context, since time.Time) ([]*store.ToolUsage, error)
	CallerUsageSince(ctx context.Context, since time.Time) ([]*store.CallerUsage, error)
}

// Admin is the admin UI handler.
type Admin struct {
	store     Store
	upstreams Upstreams
	reloader  Reloader
	opts      Options
	log       *slog.Logger
	sessions  *sessions
	throttle  *loginThrottle
	// loginDelay is added to every failed login.
	loginDelay time.Duration
	pages      map[string]*template.Template
	handler    http.Handler
}

// New returns the admin UI. Mount it at "/admin/".
func New(st Store, ups Upstreams, rl Reloader, opts Options) (*Admin, error) {
	if opts.Password == "" && opts.PasswordHash == "" {
		return nil, errors.New("admin: a password or a password hash is required")
	}
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	if opts.SessionTTL <= 0 {
		opts.SessionTTL = 12 * time.Hour
	}
	a := &Admin{
		store:     st,
		upstreams: ups,
		reloader:  rl,
		opts:      opts,
		log:       opts.Logger,
		sessions:  newSessions(opts.SessionTTL),
		throttle:  newLoginThrottle(time.Now),

		loginDelay: 500 * time.Millisecond,
	}
	if err := a.parseTemplates(); err != nil {
		return nil, err
	}
	a.handler = a.routes()
	return a, nil
}

func (a *Admin) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	a.handler.ServeHTTP(w, r)
}

func (a *Admin) routes() http.Handler {
	mux := http.NewServeMux()
	static, _ := fs.Sub(staticFS, "static")
	mux.Handle("GET /admin/static/", http.StripPrefix("/admin/static/", http.FileServerFS(static)))

	mux.HandleFunc("GET /admin/{$}", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/admin/servers", http.StatusSeeOther)
	})
	mux.HandleFunc("GET /admin/login", a.loginPage)
	mux.HandleFunc("POST /admin/login", a.login)
	mux.HandleFunc("POST /admin/logout", a.logout)

	mux.HandleFunc("GET /admin/servers", a.listServers)
	mux.HandleFunc("GET /admin/servers/rows", a.serverRows)
	mux.HandleFunc("GET /admin/servers/events", a.serverEvents)
	mux.HandleFunc("GET /admin/servers/new", a.newServer)
	mux.HandleFunc("POST /admin/servers", a.createServer)
	mux.HandleFunc("GET /admin/servers/{id}", a.editServer)
	mux.HandleFunc("POST /admin/servers/{id}", a.updateServer)
	mux.HandleFunc("POST /admin/servers/{id}/delete", a.deleteServer)
	mux.HandleFunc("POST /admin/servers/{id}/check", a.checkServer)
	mux.HandleFunc("POST /admin/servers/{id}/tools/block", a.setToolBlocked)
	mux.HandleFunc("POST /admin/servers/{id}/rules", a.addRule)
	mux.HandleFunc("POST /admin/servers/{id}/rules/{rid}/delete", a.deleteRule)
	mux.HandleFunc("POST /admin/servers/{id}/rules/{rid}/lock", a.lockRule)
	mux.HandleFunc("POST /admin/servers/{id}/kind-lock", a.lockKind)
	mux.HandleFunc("POST /admin/servers/{id}/oauth/connect", a.oauthConnect)
	mux.HandleFunc("POST /admin/servers/{id}/oauth/complete", a.oauthComplete)
	mux.HandleFunc("POST /admin/servers/{id}/oauth/disconnect", a.oauthDisconnect)

	mux.HandleFunc("GET /admin/namespaces", a.listNamespaces)
	mux.HandleFunc("GET /admin/namespaces/new", a.newNamespace)
	mux.HandleFunc("POST /admin/namespaces", a.createNamespace)
	mux.HandleFunc("GET /admin/namespaces/{id}", a.editNamespace)
	mux.HandleFunc("POST /admin/namespaces/{id}", a.updateNamespace)
	mux.HandleFunc("POST /admin/namespaces/{id}/delete", a.deleteNamespace)
	mux.HandleFunc("POST /admin/namespaces/{id}/keys", a.createKey)
	mux.HandleFunc("POST /admin/namespaces/{id}/keys/{kid}/delete", a.deleteKey)
	mux.HandleFunc("POST /admin/namespaces/{id}/identities", a.addIdentity)
	mux.HandleFunc("POST /admin/namespaces/{id}/identities/delete", a.removeIdentity)

	mux.HandleFunc("GET /admin/settings", a.settings)
	mux.HandleFunc("GET /admin/usage", a.usage)
	mux.HandleFunc("POST /admin/settings/keys", a.createAdminKey)
	mux.HandleFunc("POST /admin/settings/human-only", a.setHumanOnly)
	mux.HandleFunc("POST /admin/settings/keys/{kid}/delete", a.deleteAdminKey)

	cop := http.NewCrossOriginProtection()
	return securityHeaders(limitBody(cop.Handler(a.requireSession(mux))))
}

// maxBodyBytes bounds every admin request body. The largest form (a server
// with headers, tool filters and authorize parameters, or a namespace with
// its 4096-character description) is a few KB; without a limit Go accepts
// 10 MB of form data, also on the login page, which needs no session.
const maxBodyBytes = 1 << 20

// limitBody answers 413 to a body that announces more than maxBodyBytes and
// cuts any other body at that size, so parsing it fails instead of reading on.
func limitBody(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ContentLength > maxBodyBytes {
			http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
		next.ServeHTTP(w, r)
	})
}

// publicPaths are reachable without a session.
func isPublic(r *http.Request) bool {
	return r.URL.Path == "/admin/login" || strings.HasPrefix(r.URL.Path, "/admin/static/")
}

type ctxKey struct{}

func sessionID(r *http.Request) string {
	id, _ := r.Context().Value(ctxKey{}).(string)
	return id
}

// requireSession checks the session cookie on every non-public route and
// the CSRF token on every request that is not GET or HEAD.
func (a *Admin) requireSession(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if isPublic(r) {
			next.ServeHTTP(w, r)
			return
		}
		c, err := r.Cookie(cookieName)
		id, ok := "", false
		if err == nil {
			id, ok = a.sessions.verify(c.Value)
		}
		if !ok {
			if r.Header.Get("HX-Request") == "true" {
				// A redirect would be followed by the XHR and swap the login
				// page into the current page; ask htmx to navigate instead.
				w.Header().Set("HX-Redirect", "/admin/login")
				http.Error(w, "session expired", http.StatusUnauthorized)
				return
			}
			http.Redirect(w, r, "/admin/login", http.StatusSeeOther)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			token := r.Header.Get("X-CSRF-Token")
			if token == "" {
				token = r.PostFormValue("csrf")
			}
			if !a.sessions.checkCSRF(id, token) {
				http.Error(w, "invalid or missing CSRF token", http.StatusForbidden)
				return
			}
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, id)))
	})
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy",
			"default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; "+
				"form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "same-origin")
		h.Set("X-Frame-Options", "DENY")
		if !strings.HasPrefix(r.URL.Path, "/admin/static/") {
			h.Set("Cache-Control", "no-store")
		}
		next.ServeHTTP(w, r)
	})
}

// svc returns the write layer over the admin's current collaborators.
func (a *Admin) svc() *control.Service {
	// Human: every handler that writes sits behind requireSession, so the
	// request comes from a person signed in with the admin password. This
	// is the only place that may set it (see control/locks.go).
	s := &control.Service{Store: a.store, Upstreams: a.upstreams, Reloader: a.reloader, Log: a.log, Human: true}
	if a.opts.OAuth != nil {
		s.OAuth = a.opts.OAuth
	}
	return s
}

// page is the data every template gets.
type page struct {
	Title   string
	Nav     string
	CSRF    string
	Version string
	Error   string
	Notice  string
	Data    any
	// Events is the recent event list of the servers page.
	Events []upstream.Event
}

func (a *Admin) render(w http.ResponseWriter, r *http.Request, status int, name string, p page) {
	t, ok := a.pages[name]
	if !ok {
		http.Error(w, "unknown page", http.StatusInternalServerError)
		return
	}
	if id := sessionID(r); id != "" {
		p.CSRF = a.sessions.csrfToken(id)
	}
	p.Version = a.opts.Version
	var buf bytes.Buffer
	tmpl := "layout"
	if strings.HasPrefix(name, "fragment:") {
		tmpl = "fragment"
	}
	if err := t.ExecuteTemplate(&buf, tmpl, p); err != nil {
		a.log.Error("rendering admin page", "page", name, "err", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if r.Method == http.MethodPost {
		// A page rendered in answer to a boosted POST must not put the POST
		// URL in the address bar: a refresh would GET a POST-only route.
		w.Header().Set("HX-Push-Url", "false")
	}
	w.WriteHeader(status)
	_, _ = buf.WriteTo(w)
}

func (a *Admin) parseTemplates() error {
	funcs := template.FuncMap{
		"ago":       ago,
		"until":     until,
		"stateText": stateText,
		"stamp":     stamp,
		"deref":     func(b *bool) bool { return b != nil && *b },
	}
	pages := map[string][]string{
		"login":           {"templates/layout.html", "templates/login.html"},
		"servers":         {"templates/layout.html", "templates/servers.html", "templates/server_rows.html", "templates/server_events.html"},
		"fragment:rows":   {"templates/server_rows.html"},
		"fragment:events": {"templates/server_events.html"},
		"server_form":     {"templates/layout.html", "templates/server_form.html"},
		"namespaces":      {"templates/layout.html", "templates/namespaces.html"},
		"namespace_new":   {"templates/layout.html", "templates/namespace_new.html"},
		"namespace":       {"templates/layout.html", "templates/namespace.html"},
		"settings":        {"templates/layout.html", "templates/settings.html"},
		"usage":           {"templates/layout.html", "templates/usage.html"},
	}
	a.pages = map[string]*template.Template{}
	for name, files := range pages {
		t, err := template.New(name).Funcs(funcs).ParseFS(templateFS, files...)
		if err != nil {
			return fmt.Errorf("admin: parse %s: %w", name, err)
		}
		a.pages[name] = t
	}
	return nil
}

func ago(t time.Time) string {
	if t.IsZero() {
		return "never"
	}
	d := time.Since(t)
	switch {
	case d < time.Minute:
		return "just now"
	case d < time.Hour:
		return fmt.Sprintf("%d min ago", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%d h ago", int(d.Hours()))
	default:
		return t.Format("2006-01-02")
	}
}

func until(t time.Time) string {
	if t.IsZero() {
		return "expiry unknown"
	}
	d := time.Until(t)
	switch {
	case d <= 0:
		return "expired"
	case d < time.Hour:
		return fmt.Sprintf("in %d min", int(d.Minutes())+1)
	case d < 48*time.Hour:
		return fmt.Sprintf("in %d h", int(d.Hours()))
	default:
		return t.Format("2006-01-02")
	}
}

func stateText(s upstream.State) string {
	switch s {
	case upstream.StateIdle:
		return "idle (not used yet)"
	case upstream.StateNeedsAuth:
		return "needs authorization"
	default:
		return string(s)
	}
}

// stamp formats an event time, in UTC so the page reads the same wherever
// the admin sits.
func stamp(t time.Time) string { return t.UTC().Format("2006-01-02 15:04:05") + " UTC" }
