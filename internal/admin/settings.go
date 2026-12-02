package admin

import (
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/Fabrimat/CentralMCP/internal/store"
)

// settingsView is the settings page: the keys of the admin MCP endpoint.
type settingsView struct {
	Keys []*store.AdminKey
	// NewKey is the plaintext of a key just created. It is shown once.
	NewKey string
	// MCPEnabled says whether the admin MCP endpoint is switched on.
	MCPEnabled bool
	Endpoint   string
	// HumanOnly: every permission change is reserved to this UI.
	HumanOnly bool
}

func (a *Admin) settingsView(r *http.Request) (*settingsView, error) {
	keys, err := a.store.ListAdminKeys(r.Context())
	if err != nil {
		return nil, err
	}
	return &settingsView{
		Keys:       keys,
		MCPEnabled: a.opts.AdminMCP,
		HumanOnly:  a.svc().HumanOnly(r.Context()),
		Endpoint:   strings.TrimRight(a.opts.PublicURL, "/") + "/admin/mcp",
	}, nil
}

func (a *Admin) settings(w http.ResponseWriter, r *http.Request) {
	v, err := a.settingsView(r)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	a.render(w, r, http.StatusOK, "settings", page{Title: "Settings", Nav: "settings", Data: v})
}

// createAdminKey shows the new key once, in the response itself: it is never
// stored and never put in a URL. Admin keys are created here only, never
// through the admin MCP endpoint they open.
func (a *Admin) createAdminKey(w http.ResponseWriter, r *http.Request) {
	_, plain, err := a.store.CreateAdminKey(r.Context(), strings.TrimSpace(r.PostFormValue("key_name")))
	v, verr := a.settingsView(r)
	if verr != nil {
		a.fail(w, r, verr)
		return
	}
	if err != nil {
		if errors.Is(err, store.ErrInvalid) {
			a.render(w, r, http.StatusBadRequest, "settings", page{Title: "Settings", Nav: "settings", Data: v,
				Error: strings.TrimPrefix(err.Error(), store.ErrInvalid.Error()+": ")})
			return
		}
		a.fail(w, r, err)
		return
	}
	v.NewKey = plain
	if v.Keys, err = a.store.ListAdminKeys(r.Context()); err != nil {
		a.fail(w, r, err)
		return
	}
	a.render(w, r, http.StatusOK, "settings", page{Title: "Settings", Nav: "settings", Data: v,
		Notice: "Key created. Copy it now: it will not be shown again."})
}

// deleteAdminKey revokes an admin key. Keys are checked against the store on
// every request, so no reload is needed.
func (a *Admin) deleteAdminKey(w http.ResponseWriter, r *http.Request) {
	kid, err := strconv.ParseInt(r.PathValue("kid"), 10, 64)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	if err := a.store.DeleteAdminKey(r.Context(), kid); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			http.NotFound(w, r)
			return
		}
		a.fail(w, r, err)
		return
	}
	http.Redirect(w, r, "/admin/settings", http.StatusSeeOther)
}

// setHumanOnly switches "permissions are human-only".
func (a *Admin) setHumanOnly(w http.ResponseWriter, r *http.Request) {
	if err := a.svc().SetHumanOnly(r.Context(), r.PostFormValue("on") == "1"); err != nil {
		a.fail(w, r, err)
		return
	}
	http.Redirect(w, r, "/admin/settings", http.StatusSeeOther)
}
