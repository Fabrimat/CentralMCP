package admin

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Fabrimat/CentralMCP/internal/oauth"
	"github.com/Fabrimat/CentralMCP/internal/store"
	"github.com/Fabrimat/CentralMCP/internal/upstream"
)

type serverRow struct {
	ID          int64
	Name        string
	Host        string
	Transport   store.Transport
	AuthMode    store.AuthMode
	Enabled     bool
	State       upstream.State
	LastError   string
	LastErrorAt time.Time
	LastSuccess time.Time
	// DownSince is when the current outage began, zero if there is none.
	DownSince time.Time
	Tools     int
}

// eventsShown is how many recent events the servers page lists.
const eventsShown = 50

func (a *Admin) serverEvents(w http.ResponseWriter, r *http.Request) {
	a.render(w, r, http.StatusOK, "fragment:events", page{Events: a.upstreams.Events(eventsShown)})
}

func (a *Admin) serverRows(w http.ResponseWriter, r *http.Request) {
	rows, err := a.loadServerRows(r.Context())
	if err != nil {
		a.fail(w, r, err)
		return
	}
	a.render(w, r, http.StatusOK, "fragment:rows", page{Data: rows})
}

func (a *Admin) listServers(w http.ResponseWriter, r *http.Request) {
	rows, err := a.loadServerRows(r.Context())
	if err != nil {
		a.fail(w, r, err)
		return
	}
	p := page{Title: "Servers", Nav: "servers", Data: rows}
	if r.URL.Query().Get("deleted") != "" {
		p.Notice = "Server deleted."
	}
	p.Events = a.upstreams.Events(eventsShown)
	a.render(w, r, http.StatusOK, "servers", p)
}

func (a *Admin) loadServerRows(ctx context.Context) ([]serverRow, error) {
	servers, err := a.store.ListServers(ctx)
	if err != nil {
		return nil, err
	}
	health := a.upstreams.HealthAll()
	rows := make([]serverRow, 0, len(servers))
	for _, sv := range servers {
		h := health[sv.ID]
		rows = append(rows, serverRow{
			ID:          sv.ID,
			Name:        sv.Name,
			Host:        upstream.RedactURLs(sv.URL),
			Transport:   sv.Transport,
			AuthMode:    sv.AuthMode,
			Enabled:     sv.Enabled,
			State:       h.State,
			LastError:   h.LastError,
			LastErrorAt: h.LastErrorAt,
			LastSuccess: h.LastSuccess,
			DownSince:   h.OutageSince(),
			Tools:       h.Tools,
		})
	}
	return rows, nil
}

// serverView is the server form. It never carries stored secret values,
// only whether they are set.
type serverView struct {
	New             bool
	ID              int64
	Name            string
	URL             string
	Transport       store.Transport
	AuthMode        store.AuthMode
	Enabled         bool
	OAuthClientID   string
	OAuthScopes     string
	HasBearer       bool
	HeaderNames     []string
	HasClientSecret bool
	Health          *upstream.Health
	// OAuth is set for saved oauth servers when OAuth is enabled.
	OAuth *oauth.Status
	// OAuthURL is the provider link of an authorization just started.
	OAuthURL    string
	RedirectURI string
}

func viewOf(sv *store.Server) serverView {
	v := serverView{
		ID:              sv.ID,
		Name:            sv.Name,
		URL:             sv.URL,
		Transport:       sv.Transport,
		AuthMode:        sv.AuthMode,
		Enabled:         sv.Enabled,
		OAuthClientID:   sv.OAuthClientID,
		OAuthScopes:     sv.OAuthScopes,
		HasBearer:       sv.StaticBearer != "",
		HasClientSecret: sv.OAuthClientSecret != "",
	}
	for name := range sv.StaticHeaders {
		v.HeaderNames = append(v.HeaderNames, name)
	}
	sort.Strings(v.HeaderNames)
	return v
}

// failedView re-shows a form that was not saved: the typed plain fields,
// but the secret flags of what is actually stored, so a placeholder never
// claims an unsaved secret is set.
func failedView(typed, stored *store.Server) serverView {
	v := viewOf(typed)
	s := viewOf(stored)
	v.HasBearer, v.HeaderNames, v.HasClientSecret = s.HasBearer, s.HeaderNames, s.HasClientSecret
	return v
}

func secretsNote(r *http.Request) string {
	for _, f := range []string{"static_bearer", "static_headers", "oauth_client_secret"} {
		if strings.TrimSpace(r.PostFormValue(f)) != "" {
			return " Secret fields were not saved: enter them again."
		}
	}
	return ""
}

func (a *Admin) newServer(w http.ResponseWriter, r *http.Request) {
	v := serverView{New: true, Transport: store.TransportStreamableHTTP, AuthMode: store.AuthNone, Enabled: true}
	a.render(w, r, http.StatusOK, "server_form", page{Title: "New server", Nav: "servers", Data: v})
}

func (a *Admin) editServer(w http.ResponseWriter, r *http.Request) {
	sv, ok := a.serverFromPath(w, r)
	if !ok {
		return
	}
	p := page{Title: sv.Name, Nav: "servers", Data: a.viewWithHealth(sv)}
	if r.URL.Query().Get("saved") != "" {
		p.Notice = "Saved."
	}
	a.render(w, r, http.StatusOK, "server_form", p)
}

func (a *Admin) viewWithHealth(sv *store.Server) serverView {
	v := viewOf(sv)
	if h, ok := a.upstreams.HealthAll()[sv.ID]; ok {
		v.Health = &h
	}
	if a.opts.OAuth != nil && sv.AuthMode == store.AuthOAuth && sv.ID != 0 {
		st := a.opts.OAuth.Status(context.Background(), sv)
		v.OAuth = &st
		v.RedirectURI = a.opts.OAuthRedirectURI
	}
	return v
}

// oauthConnect starts an authorization and shows a link to the provider.
// A link, not a redirect: the form POST is same-origin only (CSP
// form-action and htmx both stop at a cross-origin redirect).
func (a *Admin) oauthConnect(w http.ResponseWriter, r *http.Request) {
	sv, ok := a.serverFromPath(w, r)
	if !ok {
		return
	}
	if a.opts.OAuth == nil {
		http.NotFound(w, r)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	p := page{Title: sv.Name, Nav: "servers"}
	authURL, err := a.opts.OAuth.Start(ctx, sv.ID)
	v := a.viewWithHealth(sv)
	if err != nil {
		p.Error = "Could not start the authorization: " + upstream.RedactURLs(err.Error())
	} else {
		v.OAuthURL = authURL
		p.Notice = "Authorization started. Open the provider link below within 10 minutes."
	}
	p.Data = v
	a.render(w, r, http.StatusOK, "server_form", p)
}

func (a *Admin) oauthDisconnect(w http.ResponseWriter, r *http.Request) {
	sv, ok := a.serverFromPath(w, r)
	if !ok {
		return
	}
	if a.opts.OAuth == nil {
		http.NotFound(w, r)
		return
	}
	if err := a.opts.OAuth.Disconnect(r.Context(), sv.ID); err != nil {
		a.fail(w, r, err)
		return
	}
	http.Redirect(w, r, fmt.Sprintf("/admin/servers/%d?saved=1", sv.ID), http.StatusSeeOther)
}

func (a *Admin) createServer(w http.ResponseWriter, r *http.Request) {
	sv, formErr := applyServerForm(&store.Server{}, r)
	if formErr == nil {
		formErr = a.store.CreateServer(r.Context(), sv)
	}
	if formErr != nil {
		v := failedView(sv, &store.Server{})
		v.New = true
		a.render(w, r, formStatus(formErr), "server_form",
			page{Title: "New server", Nav: "servers", Data: v, Error: formMessage(formErr) + secretsNote(r)})
		return
	}
	if msg := a.reload(r.Context()); msg != "" {
		a.render(w, r, http.StatusOK, "server_form", page{Title: sv.Name, Nav: "servers", Data: a.viewWithHealth(sv), Error: msg})
		return
	}
	http.Redirect(w, r, fmt.Sprintf("/admin/servers/%d?saved=1", sv.ID), http.StatusSeeOther)
}

func (a *Admin) updateServer(w http.ResponseWriter, r *http.Request) {
	existing, ok := a.serverFromPath(w, r)
	if !ok {
		return
	}
	// Start from the stored row: secret fields left blank keep their value.
	sv, formErr := applyServerForm(existing, r)
	if formErr == nil {
		formErr = a.store.UpdateServer(r.Context(), sv)
	}
	if formErr != nil {
		a.render(w, r, formStatus(formErr), "server_form",
			page{Title: existing.Name, Nav: "servers", Data: failedView(sv, existing), Error: formMessage(formErr) + secretsNote(r)})
		return
	}
	// OAuth tokens belong to one URL and one client: drop them when either
	// changes, or when the server stops using OAuth.
	if a.opts.OAuth != nil && existing.AuthMode == store.AuthOAuth &&
		(sv.AuthMode != store.AuthOAuth || sv.URL != existing.URL ||
			sv.OAuthClientID != existing.OAuthClientID || sv.OAuthClientSecret != existing.OAuthClientSecret) {
		if err := a.opts.OAuth.Disconnect(r.Context(), sv.ID); err != nil {
			a.log.Error("removing oauth credentials after an edit", "server", sv.Name, "err", err)
		}
	}
	if msg := a.reload(r.Context()); msg != "" {
		a.render(w, r, http.StatusOK, "server_form", page{Title: sv.Name, Nav: "servers", Data: a.viewWithHealth(sv), Error: msg})
		return
	}
	http.Redirect(w, r, fmt.Sprintf("/admin/servers/%d?saved=1", sv.ID), http.StatusSeeOther)
}

func (a *Admin) deleteServer(w http.ResponseWriter, r *http.Request) {
	sv, ok := a.serverFromPath(w, r)
	if !ok {
		return
	}
	if a.opts.OAuth != nil && sv.AuthMode == store.AuthOAuth {
		// Also clears the in-memory copy of its tokens.
		_ = a.opts.OAuth.Disconnect(r.Context(), sv.ID)
	}
	if err := a.store.DeleteServer(r.Context(), sv.ID); err != nil {
		a.fail(w, r, err)
		return
	}
	a.reload(r.Context())
	http.Redirect(w, r, "/admin/servers?deleted=1", http.StatusSeeOther)
}

// checkServer connects a server now, so a new configuration can be tried
// without waiting for a client to use it.
func (a *Admin) checkServer(w http.ResponseWriter, r *http.Request) {
	sv, ok := a.serverFromPath(w, r)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	tools, err := a.upstreams.Tools(ctx, sv.ID)
	p := page{Title: sv.Name, Nav: "servers"}
	if err != nil {
		p.Error = "Check failed: " + upstream.RedactURLs(err.Error())
	} else {
		names := make([]string, 0, len(tools))
		for _, t := range tools {
			names = append(names, t.Name)
		}
		sort.Strings(names)
		p.Notice = fmt.Sprintf("Connected. %d tools: %s", len(tools), strings.Join(names, ", "))
	}
	p.Data = a.viewWithHealth(sv)
	a.render(w, r, http.StatusOK, "server_form", p)
}

func (a *Admin) serverFromPath(w http.ResponseWriter, r *http.Request) (*store.Server, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		http.NotFound(w, r)
		return nil, false
	}
	sv, err := a.store.GetServer(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		http.NotFound(w, r)
		return nil, false
	}
	if err != nil {
		a.fail(w, r, err)
		return nil, false
	}
	return sv, true
}

// formError is a problem with the submitted form, shown to the admin.
type formError string

func (e formError) Error() string { return string(e) }

func formStatus(err error) int {
	if errors.Is(err, store.ErrConflict) {
		return http.StatusConflict
	}
	return http.StatusBadRequest
}

func formMessage(err error) string {
	var fe formError
	switch {
	case errors.As(err, &fe):
		return string(fe)
	case errors.Is(err, store.ErrConflict):
		return "That name is already taken."
	case errors.Is(err, store.ErrInvalid):
		return strings.TrimPrefix(err.Error(), store.ErrInvalid.Error()+": ")
	default:
		return "Could not save: " + err.Error()
	}
}

var headerNameRE = regexp.MustCompile("^[A-Za-z0-9!#$%&'*+.^_`|~-]+$")

// Headers the transport sets itself; overriding them would break MCP.
var reservedHeaders = map[string]bool{
	"host": true, "content-length": true, "content-type": true, "accept": true,
	"connection": true, "transfer-encoding": true, "mcp-session-id": true,
	"mcp-protocol-version": true, "last-event-id": true,
}

func parseHeaders(text string) (map[string]string, error) {
	out := map[string]string{}
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		name, value, ok := strings.Cut(line, ":")
		name, value = strings.TrimSpace(name), strings.TrimSpace(value)
		if !ok || !headerNameRE.MatchString(name) {
			return nil, formError("Each header must be on its own line as Name: value.")
		}
		if reservedHeaders[strings.ToLower(name)] {
			return nil, formError(fmt.Sprintf("The %s header is set by the gateway and cannot be overridden.", name))
		}
		out[name] = value
	}
	return out, nil
}

// applyServerForm returns a copy of base updated from the form. Secret
// fields left blank keep base's value; their "clear" boxes empty them.
// Secrets of an auth mode the server no longer uses are dropped, so none
// are kept around unused.
func applyServerForm(base *store.Server, r *http.Request) (*store.Server, error) {
	sv := *base
	sv.Name = strings.TrimSpace(r.PostFormValue("name"))
	sv.URL = strings.TrimSpace(r.PostFormValue("url"))
	sv.Transport = store.Transport(r.PostFormValue("transport"))
	sv.AuthMode = store.AuthMode(r.PostFormValue("auth_mode"))
	sv.Enabled = r.PostFormValue("enabled") == "on"
	sv.OAuthClientID = strings.TrimSpace(r.PostFormValue("oauth_client_id"))
	sv.OAuthScopes = strings.TrimSpace(r.PostFormValue("oauth_scopes"))

	switch {
	case r.PostFormValue("clear_bearer") == "on":
		sv.StaticBearer = ""
	case strings.TrimSpace(r.PostFormValue("static_bearer")) != "":
		sv.StaticBearer = strings.TrimSpace(r.PostFormValue("static_bearer"))
	}
	switch {
	case r.PostFormValue("clear_headers") == "on":
		sv.StaticHeaders = nil
	case strings.TrimSpace(r.PostFormValue("static_headers")) != "":
		h, err := parseHeaders(r.PostFormValue("static_headers"))
		if err != nil {
			return &sv, err
		}
		sv.StaticHeaders = h
	}
	switch {
	case r.PostFormValue("clear_client_secret") == "on":
		sv.OAuthClientSecret = ""
	case strings.TrimSpace(r.PostFormValue("oauth_client_secret")) != "":
		sv.OAuthClientSecret = strings.TrimSpace(r.PostFormValue("oauth_client_secret"))
	}

	if sv.AuthMode != store.AuthStatic {
		sv.StaticBearer, sv.StaticHeaders = "", nil
	}
	if sv.AuthMode != store.AuthOAuth {
		sv.OAuthClientSecret = ""
	}
	if sv.AuthMode == store.AuthStatic && sv.StaticBearer == "" && len(sv.StaticHeaders) == 0 {
		return &sv, formError("Static auth needs a bearer token or at least one header.")
	}
	return &sv, nil
}

func (a *Admin) fail(w http.ResponseWriter, r *http.Request, err error) {
	a.log.Error("admin request failed", "path", r.URL.Path, "err", err)
	http.Error(w, "internal error", http.StatusInternalServerError)
}
