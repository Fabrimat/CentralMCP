package admin

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Fabrimat/CentralMCP/internal/control"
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

// toolRow is an upstream tool in the server form.
// ruleRow is one access rule as the server page shows it.
type ruleRow struct {
	ID      int64
	Locked  bool
	Scope   string // "every namespace" or the namespace's slug
	Text    string
	Note    string
	Corrupt bool
}

// serverView is the server form. It never carries stored secret values,
// only whether they are set.
type serverView struct {
	New           bool
	ID            int64
	Name          string
	URL           string
	Transport     store.Transport
	AuthMode      store.AuthMode
	Enabled       bool
	OAuthClientID string
	OAuthScopes   string
	// ToolTimeout is the per-call timeout in seconds, 0 for none.
	ToolTimeout int
	// ToolsAllow, ToolsDeny and RedactKeys are one entry per line.
	ToolsAllow    string
	ToolsDeny     string
	BlockKind     store.BlockKind
	KindExcept    string
	RedactResults bool
	RedactKeys    string
	// Tools are every tool of the server, the hidden ones included, from
	// its live list or, when ToolsLive is false, its last-known-good list.
	// ToolsKnown is false when neither is available.
	Tools       []control.ToolStatus
	ToolsLive   bool
	ToolsKnown  bool
	HiddenTools int
	// Items are the prompts, resources and resource templates of a
	// connected server; ItemsKnown is false when it is not connected.
	Items      []control.ItemStatus
	ItemsKnown bool
	// Rules are the server's access rules.
	Rules []ruleRow
	// Namespaces are the choices of the add-rule form's scope.
	Namespaces []*store.Namespace
	// KindLocked: the kind switch is locked. HumanOnly: every permission
	// change is human-only.
	KindLocked bool
	HumanOnly  bool
	// LoopbackRedirect and AuthorizeParams (Name=value lines) are the
	// provider-specific OAuth settings.
	LoopbackRedirect string
	AuthorizeParams  string
	// OAuthAllowPrivate: the OAuth flows may reach private addresses.
	OAuthAllowPrivate bool
	HasBearer         bool
	HeaderNames       []string
	HasClientSecret   bool
	Health            *upstream.Health
	// OAuth is set for saved oauth servers when OAuth is enabled.
	OAuth *oauth.Status
	// OAuthURL is the provider link of an authorization just started.
	OAuthURL string
	// ManualCompletion: the attempt redirects to a loopback address, so the
	// admin pastes the final address back.
	ManualCompletion bool
	RedirectURI      string
}

func viewOf(sv *store.Server) serverView {
	v := serverView{
		ID:                sv.ID,
		Name:              sv.Name,
		URL:               sv.URL,
		Transport:         sv.Transport,
		AuthMode:          sv.AuthMode,
		Enabled:           sv.Enabled,
		OAuthClientID:     sv.OAuthClientID,
		OAuthScopes:       sv.OAuthScopes,
		ToolTimeout:       sv.ToolTimeout,
		ToolsAllow:        strings.Join(sv.ToolsAllow, "\n"),
		ToolsDeny:         strings.Join(sv.ToolsDeny, "\n"),
		BlockKind:         sv.BlockKind,
		KindExcept:        strings.Join(sv.KindExcept, "\n"),
		RedactResults:     sv.RedactResults,
		RedactKeys:        strings.Join(sv.RedactKeys, "\n"),
		LoopbackRedirect:  sv.OAuthRedirectURI,
		OAuthAllowPrivate: sv.OAuthAllowPrivate,
		AuthorizeParams:   control.FormatParams(sv.OAuthAuthorizeParams),
		HasBearer:         sv.StaticBearer != "",
		HasClientSecret:   sv.OAuthClientSecret != "",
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
	v := serverView{New: true, Transport: store.TransportStreamableHTTP, AuthMode: store.AuthNone, Enabled: true, RedactResults: true}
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
	if r.URL.Query().Get("connected") != "" {
		p.Notice = "Authorization completed. The server is connected."
	}
	a.render(w, r, http.StatusOK, "server_form", p)
}

func (a *Admin) viewWithHealth(sv *store.Server) serverView {
	v := viewOf(sv)
	if h, ok := a.upstreams.HealthAll()[sv.ID]; ok {
		v.Health = &h
	}
	if sv.ID != 0 {
		tools, live, known, err := a.svc().ServerTools(context.Background(), sv.ID)
		if err == nil {
			v.Tools, v.ToolsLive, v.ToolsKnown = tools, live, known
			for _, t := range tools {
				if !t.Exposed {
					v.HiddenTools++
				}
			}
		}
		if items, known, err := a.svc().ServerItems(context.Background(), sv.ID); err == nil {
			v.Items, v.ItemsKnown = items, known
		}
		nss, _ := a.store.ListNamespaces(context.Background())
		v.Namespaces = nss
		v.KindLocked = sv.KindLocked
		v.HumanOnly = a.svc().HumanOnly(context.Background())
		slug := map[int64]string{}
		for _, ns := range nss {
			slug[ns.ID] = ns.Slug
		}
		for _, r := range sv.Rules {
			scope := "every namespace"
			if r.NamespaceID != 0 {
				scope = slug[r.NamespaceID]
			}
			v.Rules = append(v.Rules, ruleRow{ID: r.ID, Locked: r.Locked, Scope: scope, Text: r.Describe(), Note: r.Note, Corrupt: r.Corrupt()})
		}
	}
	if a.opts.OAuth != nil && sv.AuthMode == store.AuthOAuth && sv.ID != 0 {
		st := a.opts.OAuth.Status(context.Background(), sv)
		v.OAuth = &st
		v.RedirectURI = a.opts.OAuthRedirectURI
	}
	return v
}

// setToolBlocked is the per-tool switch of the server page.
func (a *Admin) setToolBlocked(w http.ResponseWriter, r *http.Request) {
	sv, ok := a.serverFromPath(w, r)
	if !ok {
		return
	}
	blocked := r.PostFormValue("blocked") == "1"
	target := store.RuleTarget(r.PostFormValue("target"))
	if target == "" {
		target = store.RuleTool
	}
	err := a.svc().SetBlocked(r.Context(), sv.ID, target, r.PostFormValue("tool"), blocked)
	a.afterRuleChange(w, r, sv, err)
}

// addRule adds an access rule from the server page.
func (a *Admin) addRule(w http.ResponseWriter, r *http.Request) {
	sv, ok := a.serverFromPath(w, r)
	if !ok {
		return
	}
	conds, err := store.ParseConditions(r.PostFormValue("conditions"))
	if err == nil {
		target := store.RuleTarget(r.PostFormValue("target"))
		if target == "" {
			target = store.RuleTool
		}
		var nsID int64
		if v := r.PostFormValue("namespace"); v != "" {
			nsID, _ = strconv.ParseInt(v, 10, 64)
			if nsID <= 0 {
				nsID = -1 // not a namespace: refused below
			}
		}
		_, err = a.svc().AddRule(r.Context(), sv.ID, control.RuleInput{Target: target, NamespaceID: nsID,
			Locked:  r.PostFormValue("locked") == "on",
			Pattern: r.PostFormValue("pattern"), Conditions: conds, Note: r.PostFormValue("note")})
	}
	a.afterRuleChange(w, r, sv, err)
}

// deleteRule removes an access rule from the server page.
func (a *Admin) deleteRule(w http.ResponseWriter, r *http.Request) {
	sv, ok := a.serverFromPath(w, r)
	if !ok {
		return
	}
	id, perr := strconv.ParseInt(r.PathValue("rid"), 10, 64)
	if perr != nil {
		http.NotFound(w, r)
		return
	}
	a.afterRuleChange(w, r, sv, a.svc().RemoveRule(r.Context(), sv.ID, id))
}

// lockRule locks or unlocks a rule.
func (a *Admin) lockRule(w http.ResponseWriter, r *http.Request) {
	sv, ok := a.serverFromPath(w, r)
	if !ok {
		return
	}
	id, perr := strconv.ParseInt(r.PathValue("rid"), 10, 64)
	if perr != nil {
		http.NotFound(w, r)
		return
	}
	a.afterRuleChange(w, r, sv, a.svc().SetRuleLocked(r.Context(), sv.ID, id, r.PostFormValue("locked") == "1"))
}

// lockKind locks or unlocks the server's kind switch.
func (a *Admin) lockKind(w http.ResponseWriter, r *http.Request) {
	sv, ok := a.serverFromPath(w, r)
	if !ok {
		return
	}
	a.afterRuleChange(w, r, sv, a.svc().SetKindLocked(r.Context(), sv.ID, r.PostFormValue("locked") == "1"))
}

// afterRuleChange goes back to the server page, showing the error of a
// change that was refused.
func (a *Admin) afterRuleChange(w http.ResponseWriter, r *http.Request, sv *store.Server, err error) {
	if err != nil && !control.Is(err, control.KindReload) {
		if control.Is(err, control.KindNotFound) {
			http.NotFound(w, r)
			return
		}
		if fresh, gerr := a.store.GetServer(r.Context(), sv.ID); gerr == nil {
			sv = fresh
		}
		a.render(w, r, formStatus(err), "server_form", page{Title: sv.Name, Nav: "servers",
			Error: formMessage(err), Data: a.viewWithHealth(sv)})
		return
	}
	http.Redirect(w, r, fmt.Sprintf("/admin/servers/%d?saved=1#tools", sv.ID), http.StatusSeeOther)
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
	p := page{Title: sv.Name, Nav: "servers"}
	v := a.viewWithHealth(sv)
	res, err := a.svc().OAuthStart(r.Context(), sv.ID)
	if err != nil {
		p.Error = "Could not start the authorization: " + formMessage(err)
	} else {
		v.OAuthURL, v.ManualCompletion = res.AuthURL, res.ManualCompletion
		p.Notice = "Authorization started. Open the provider link below within 10 minutes."
	}
	p.Data = v
	a.render(w, r, http.StatusOK, "server_form", p)
}

// oauthComplete finishes a loopback authorization from the address the
// admin pasted. The address carries the authorization code: it is never
// logged or shown again, not even in an error.
func (a *Admin) oauthComplete(w http.ResponseWriter, r *http.Request) {
	sv, ok := a.serverFromPath(w, r)
	if !ok {
		return
	}
	if a.opts.OAuth == nil {
		http.NotFound(w, r)
		return
	}
	err := a.svc().OAuthCompleteManual(r.Context(), sv.ID, r.PostFormValue("redirect_url"))
	if err == nil {
		http.Redirect(w, r, fmt.Sprintf("/admin/servers/%d?connected=1", sv.ID), http.StatusSeeOther)
		return
	}
	msg := "Could not complete the authorization."
	if control.Is(err, control.KindInvalid) {
		msg += " " + formMessage(err)
	}
	v := a.viewWithHealth(sv)
	v.ManualCompletion = sv.OAuthRedirectURI != ""
	a.render(w, r, http.StatusBadRequest, "server_form", page{Title: sv.Name, Nav: "servers", Data: v, Error: msg})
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
	if err := a.svc().OAuthDisconnect(r.Context(), sv.ID); err != nil {
		a.fail(w, r, err)
		return
	}
	http.Redirect(w, r, fmt.Sprintf("/admin/servers/%d?saved=1", sv.ID), http.StatusSeeOther)
}

func (a *Admin) createServer(w http.ResponseWriter, r *http.Request) {
	in, formErr := serverInputFromForm(r)
	var sv *store.Server
	if formErr == nil {
		sv, formErr = a.svc().CreateServer(r.Context(), in)
	} else {
		sv, _ = control.ApplyServer(&store.Server{}, in)
	}
	if formErr != nil && !control.Is(formErr, control.KindReload) {
		v := failedView(sv, &store.Server{})
		v.New = true
		a.render(w, r, formStatus(formErr), "server_form",
			page{Title: "New server", Nav: "servers", Data: v, Error: formMessage(formErr) + secretsNote(r)})
		return
	}
	if formErr != nil {
		a.render(w, r, http.StatusOK, "server_form", page{Title: sv.Name, Nav: "servers", Data: a.viewWithHealth(sv), Error: formMessage(formErr)})
		return
	}
	http.Redirect(w, r, fmt.Sprintf("/admin/servers/%d?saved=1", sv.ID), http.StatusSeeOther)
}

func (a *Admin) updateServer(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	// The service starts from the stored row: secret fields left blank keep
	// their value.
	in, formErr := serverInputFromForm(r)
	var sv, existing *store.Server
	if formErr == nil {
		sv, existing, formErr = a.svc().UpdateServer(r.Context(), id, in)
	} else {
		existing, err = a.store.GetServer(r.Context(), id)
		if err == nil {
			sv, _ = control.ApplyServer(existing, in)
		}
	}
	if existing == nil {
		if control.Is(formErr, control.KindNotFound) || errors.Is(err, store.ErrNotFound) {
			http.NotFound(w, r)
			return
		}
		a.fail(w, r, errors.Join(formErr, err))
		return
	}
	if formErr != nil && !control.Is(formErr, control.KindReload) {
		a.render(w, r, formStatus(formErr), "server_form",
			page{Title: existing.Name, Nav: "servers", Data: failedView(sv, existing), Error: formMessage(formErr) + secretsNote(r)})
		return
	}
	if formErr != nil {
		a.render(w, r, http.StatusOK, "server_form", page{Title: sv.Name, Nav: "servers", Data: a.viewWithHealth(sv), Error: formMessage(formErr)})
		return
	}
	http.Redirect(w, r, fmt.Sprintf("/admin/servers/%d?saved=1", sv.ID), http.StatusSeeOther)
}

func (a *Admin) deleteServer(w http.ResponseWriter, r *http.Request) {
	sv, ok := a.serverFromPath(w, r)
	if !ok {
		return
	}
	// A failed reload is logged by the service; the delete itself is done.
	if err := a.svc().DeleteServer(r.Context(), sv.ID); err != nil && !control.Is(err, control.KindReload) {
		a.fail(w, r, err)
		return
	}
	http.Redirect(w, r, "/admin/servers?deleted=1", http.StatusSeeOther)
}

// checkServer connects a server now, so a new configuration can be tried
// without waiting for a client to use it.
func (a *Admin) checkServer(w http.ResponseWriter, r *http.Request) {
	sv, ok := a.serverFromPath(w, r)
	if !ok {
		return
	}
	tools, err := a.svc().CheckServer(r.Context(), sv.ID)
	p := page{Title: sv.Name, Nav: "servers"}
	if err != nil {
		p.Error = "Check failed: " + formMessage(err)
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

func formStatus(err error) int {
	if control.Is(err, control.KindConflict) {
		return http.StatusConflict
	}
	if control.Is(err, control.KindForbidden) {
		return http.StatusForbidden
	}
	return http.StatusBadRequest
}

// formMessage is the text shown for an error of the control layer.
func formMessage(err error) string {
	var ce *control.Error
	if errors.As(err, &ce) {
		return ce.Msg
	}
	return "Could not save: " + err.Error()
}

// serverInputFromForm reads the server form. Every plain field is taken
// from the form; secret fields left blank keep their stored value and their
// "clear" boxes empty them. On a malformed line the input read so far is
// returned with the error.
func serverInputFromForm(r *http.Request) (control.ServerInput, error) {
	field := func(name string) *string { v := r.PostFormValue(name); return &v }
	transport := store.Transport(r.PostFormValue("transport"))
	mode := store.AuthMode(r.PostFormValue("auth_mode"))
	enabled := r.PostFormValue("enabled") == "on"
	in := control.ServerInput{
		Name:              field("name"),
		URL:               field("url"),
		Transport:         &transport,
		AuthMode:          &mode,
		Enabled:           &enabled,
		OAuthClientID:     field("oauth_client_id"),
		OAuthScopes:       field("oauth_scopes"),
		OAuthRedirectURI:  field("oauth_redirect_uri"),
		StaticBearer:      r.PostFormValue("static_bearer"),
		ClearBearer:       r.PostFormValue("clear_bearer") == "on",
		ClearHeaders:      r.PostFormValue("clear_headers") == "on",
		OAuthClientSecret: r.PostFormValue("oauth_client_secret"),
		ClearClientSecret: r.PostFormValue("clear_client_secret") == "on",
	}
	// The checkbox is read only when the form carries the OAuth section.
	if _, present := r.PostForm["oauth_client_id"]; present {
		allow := r.PostFormValue("oauth_allow_private") == "on"
		in.OAuthAllowPrivate = &allow
	}
	if _, present := r.PostForm["tool_timeout"]; present {
		raw := strings.TrimSpace(r.PostFormValue("tool_timeout"))
		n := 0
		if raw != "" {
			var perr error
			if n, perr = strconv.Atoi(raw); perr != nil {
				return in, &control.Error{Kind: control.KindInvalid, Msg: "The tool timeout must be a whole number of seconds, or 0 for none."}
			}
		}
		in.ToolTimeout = &n
	}
	// The filter and redaction fields come together; a post without them
	// (an older form) keeps what is stored, and a missing checkbox is only
	// read as "off" when the other fields show the form carried it.
	if _, present := r.PostForm["tools_allow"]; present {
		redact := r.PostFormValue("redact_results") == "on"
		in.ToolsAllow = control.ParseListLines(r.PostFormValue("tools_allow"))
		in.ToolsDeny = control.ParseListLines(r.PostFormValue("tools_deny"))
		in.RedactKeys = control.ParseListLines(r.PostFormValue("redact_keys"))
		in.RedactResults = &redact
	}
	if _, present := r.PostForm["block_kind"]; present {
		k := store.BlockKind(r.PostFormValue("block_kind"))
		in.BlockKind = &k
		in.KindExcept = control.ParseListLines(r.PostFormValue("kind_except"))
	}
	params, err := control.ParseParamLines(r.PostFormValue("oauth_authorize_params"))
	if err != nil {
		return in, err
	}
	in.OAuthAuthorizeParams = params
	if !in.ClearHeaders && strings.TrimSpace(r.PostFormValue("static_headers")) != "" {
		if in.StaticHeaders, err = control.ParseHeaderLines(r.PostFormValue("static_headers")); err != nil {
			return in, err
		}
	}
	return in, nil
}

func (a *Admin) fail(w http.ResponseWriter, r *http.Request, err error) {
	a.log.Error("admin request failed", "path", r.URL.Path, "err", err)
	http.Error(w, "internal error", http.StatusInternalServerError)
}
