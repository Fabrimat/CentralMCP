package admin

import (
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/Fabrimat/CentralMCP/internal/control"
	"github.com/Fabrimat/CentralMCP/internal/store"
	"github.com/Fabrimat/CentralMCP/internal/upstream"
)

type namespaceRow struct {
	*store.Namespace
	Servers int
	Keys    int
	Alias   string
}

// endpoint is the single MCP endpoint: the API key selects the namespace.
func (a *Admin) endpoint() string {
	return strings.TrimRight(a.opts.PublicURL, "/") + "/mcp"
}

// alias is the per-namespace URL, which also requires a key of that namespace.
func (a *Admin) alias(slug string) string {
	return strings.TrimRight(a.opts.PublicURL, "/") + "/n/" + slug + "/mcp"
}

func (a *Admin) listNamespaces(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	nss, err := a.store.ListNamespaces(ctx)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	rows := make([]namespaceRow, 0, len(nss))
	for _, ns := range nss {
		svs, err := a.store.ListNamespaceServers(ctx, ns.ID)
		if err != nil {
			a.fail(w, r, err)
			return
		}
		keys, err := a.store.ListAPIKeys(ctx, ns.ID)
		if err != nil {
			a.fail(w, r, err)
			return
		}
		rows = append(rows, namespaceRow{Namespace: ns, Servers: len(svs), Keys: len(keys), Alias: a.alias(ns.Slug)})
	}
	p := page{Title: "Namespaces", Nav: "namespaces", Data: rows}
	if r.URL.Query().Get("deleted") != "" {
		p.Notice = "Namespace deleted."
	}
	a.render(w, r, http.StatusOK, "namespaces", p)
}

func (a *Admin) newNamespace(w http.ResponseWriter, r *http.Request) {
	a.render(w, r, http.StatusOK, "namespace_new", page{Title: "New namespace", Nav: "namespaces", Data: &store.Namespace{KeepUnavailableTools: true}})
}

func (a *Admin) createNamespace(w http.ResponseWriter, r *http.Request) {
	slug, name := strings.TrimSpace(r.PostFormValue("slug")), strings.TrimSpace(r.PostFormValue("name"))
	keep := r.PostFormValue("keep_unavailable_tools") != ""
	lazy := r.PostFormValue("lazy_tools") != ""
	desc := r.PostFormValue("description")
	ns, err := a.svc().CreateNamespace(r.Context(), control.NamespaceInput{Slug: &slug, Name: &name, Keep: &keep, Lazy: &lazy, Description: &desc})
	if err != nil && !control.Is(err, control.KindReload) {
		a.render(w, r, formStatus(err), "namespace_new",
			page{Title: "New namespace", Nav: "namespaces", Data: ns, Error: formMessage(err)})
		return
	}
	http.Redirect(w, r, fmt.Sprintf("/admin/namespaces/%d?saved=1", ns.ID), http.StatusSeeOther)
}

type memberView struct {
	ID      int64
	Name    string
	Checked bool
	State   upstream.State
}

type namespaceView struct {
	NS       *store.Namespace
	Endpoint string
	Alias    string
	Servers  []memberView
	Keys     []*store.APIKey
	// Identities are the tailnet logins and tags that may use the namespace
	// without a key.
	Identities []string
	// NewKey is the plaintext of a key just created. It is shown once.
	NewKey string
}

func (a *Admin) namespaceView(r *http.Request, ns *store.Namespace) (*namespaceView, error) {
	ctx := r.Context()
	all, err := a.store.ListServers(ctx)
	if err != nil {
		return nil, err
	}
	members, err := a.store.ListNamespaceServers(ctx, ns.ID)
	if err != nil {
		return nil, err
	}
	in := map[int64]bool{}
	for _, m := range members {
		in[m.ID] = true
	}
	health := a.upstreams.HealthAll()
	v := &namespaceView{NS: ns, Endpoint: a.endpoint(), Alias: a.alias(ns.Slug)}
	for _, sv := range all {
		v.Servers = append(v.Servers, memberView{ID: sv.ID, Name: sv.Name, Checked: in[sv.ID], State: health[sv.ID].State})
	}
	if v.Keys, err = a.store.ListAPIKeys(ctx, ns.ID); err != nil {
		return nil, err
	}
	if v.Identities, err = a.store.ListNamespaceIdentities(ctx, ns.ID); err != nil {
		return nil, err
	}
	return v, nil
}

func (a *Admin) editNamespace(w http.ResponseWriter, r *http.Request) {
	ns, ok := a.namespaceFromPath(w, r)
	if !ok {
		return
	}
	v, err := a.namespaceView(r, ns)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	p := page{Title: ns.Name, Nav: "namespaces", Data: v}
	if r.URL.Query().Get("saved") != "" {
		p.Notice = "Saved."
	}
	a.render(w, r, http.StatusOK, "namespace", p)
}

func (a *Admin) updateNamespace(w http.ResponseWriter, r *http.Request) {
	ns, ok := a.namespaceFromPath(w, r)
	if !ok {
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	slug, name := strings.TrimSpace(r.PostFormValue("slug")), strings.TrimSpace(r.PostFormValue("name"))
	keep := r.PostFormValue("keep_unavailable_tools") != ""
	lazy := r.PostFormValue("lazy_tools") != ""
	desc := r.PostFormValue("description")
	ids := []int64{}
	for _, s := range r.PostForm["server"] {
		id, err := strconv.ParseInt(s, 10, 64)
		if err != nil {
			http.Error(w, "bad server id", http.StatusBadRequest)
			return
		}
		ids = append(ids, id)
	}

	// The rename is stored even when the members are not: the service
	// applies it with one reload either way.
	updated, err := a.svc().UpdateNamespace(r.Context(), ns.ID,
		control.NamespaceInput{Slug: &slug, Name: &name, Keep: &keep, Lazy: &lazy, Description: &desc, Servers: &ids})
	if err != nil && !control.Is(err, control.KindReload) {
		if updated != nil {
			ns = updated
		}
		v, verr := a.namespaceView(r, ns)
		if verr != nil {
			a.fail(w, r, verr)
			return
		}
		a.render(w, r, formStatus(err), "namespace", page{Title: ns.Name, Nav: "namespaces", Data: v, Error: formMessage(err)})
		return
	}
	http.Redirect(w, r, fmt.Sprintf("/admin/namespaces/%d?saved=1", ns.ID), http.StatusSeeOther)
}

func (a *Admin) deleteNamespace(w http.ResponseWriter, r *http.Request) {
	ns, ok := a.namespaceFromPath(w, r)
	if !ok {
		return
	}
	if err := a.svc().DeleteNamespace(r.Context(), ns.ID); err != nil && !control.Is(err, control.KindReload) {
		a.fail(w, r, err)
		return
	}
	http.Redirect(w, r, "/admin/namespaces?deleted=1", http.StatusSeeOther)
}

// createKey shows the new key once, in the response itself: it is never
// stored and never put in a URL.
func (a *Admin) createKey(w http.ResponseWriter, r *http.Request) {
	ns, ok := a.namespaceFromPath(w, r)
	if !ok {
		return
	}
	_, plain, err := a.svc().CreateAPIKey(r.Context(), ns.ID, r.PostFormValue("key_name"))
	v, verr := a.namespaceView(r, ns)
	if verr != nil {
		a.fail(w, r, verr)
		return
	}
	if err != nil {
		a.render(w, r, formStatus(err), "namespace", page{Title: ns.Name, Nav: "namespaces", Data: v, Error: formMessage(err)})
		return
	}
	v.NewKey = plain
	a.render(w, r, http.StatusOK, "namespace", page{Title: ns.Name, Nav: "namespaces", Data: v,
		Notice: "Key created. Copy it now: it will not be shown again."})
}

// deleteKey revokes a key. API keys are checked against the store on every
// request, so no reload is needed.
func (a *Admin) deleteKey(w http.ResponseWriter, r *http.Request) {
	ns, ok := a.namespaceFromPath(w, r)
	if !ok {
		return
	}
	kid, err := strconv.ParseInt(r.PathValue("kid"), 10, 64)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	if err := a.svc().RevokeAPIKey(r.Context(), ns.ID, kid); err != nil {
		if control.Is(err, control.KindNotFound) {
			http.NotFound(w, r)
			return
		}
		a.fail(w, r, err)
		return
	}
	http.Redirect(w, r, fmt.Sprintf("/admin/namespaces/%d", ns.ID), http.StatusSeeOther)
}

// addIdentity maps a tailnet login or tag to the namespace. The gateway
// reads mappings per request, so no reload is needed.
func (a *Admin) addIdentity(w http.ResponseWriter, r *http.Request) {
	ns, ok := a.namespaceFromPath(w, r)
	if !ok {
		return
	}
	if err := a.svc().AddNamespaceIdentity(r.Context(), ns.ID, r.PostFormValue("identity")); err != nil {
		v, verr := a.namespaceView(r, ns)
		if verr != nil {
			a.fail(w, r, verr)
			return
		}
		a.render(w, r, formStatus(err), "namespace", page{Title: ns.Name, Nav: "namespaces", Data: v, Error: formMessage(err)})
		return
	}
	http.Redirect(w, r, fmt.Sprintf("/admin/namespaces/%d?saved=1", ns.ID), http.StatusSeeOther)
}

// removeIdentity removes a mapping at once.
func (a *Admin) removeIdentity(w http.ResponseWriter, r *http.Request) {
	ns, ok := a.namespaceFromPath(w, r)
	if !ok {
		return
	}
	if err := a.svc().RemoveNamespaceIdentity(r.Context(), ns.ID, r.PostFormValue("identity")); err != nil {
		if control.Is(err, control.KindNotFound) {
			http.NotFound(w, r)
			return
		}
		a.fail(w, r, err)
		return
	}
	http.Redirect(w, r, fmt.Sprintf("/admin/namespaces/%d?saved=1", ns.ID), http.StatusSeeOther)
}

func (a *Admin) namespaceFromPath(w http.ResponseWriter, r *http.Request) (*store.Namespace, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		http.NotFound(w, r)
		return nil, false
	}
	ns, err := a.store.GetNamespace(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		http.NotFound(w, r)
		return nil, false
	}
	if err != nil {
		a.fail(w, r, err)
		return nil, false
	}
	return ns, true
}
