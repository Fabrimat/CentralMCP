package declare

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/Fabrimat/CentralMCP/internal/control"
	"github.com/Fabrimat/CentralMCP/internal/oauth"
	"github.com/Fabrimat/CentralMCP/internal/store"
)

// Store is what an apply reads and writes. Writes go through the control
// layer, with the same rules as the admin UI and the admin MCP.
type Store interface {
	control.Store
	GetOAuthCredentials(ctx context.Context, serverID int64) (*store.OAuthCredentials, error)
	DeleteOAuthState(ctx context.Context, serverID int64) error
}

// ApplyOptions configures Apply.
type ApplyOptions struct {
	// DryRun checks the file and reports the plan without writing.
	DryRun bool
	// Prune deletes the servers and namespaces that are not in the file,
	// with their OAuth grants and API keys. Off, they are kept and listed.
	Prune bool
	// Getenv reads the variables the file refers to.
	Getenv func(string) string
}

// Report is what Apply did, or would do on a dry run.
type Report struct {
	Lines   []string
	Changes int
	// Skipped are the changes the control layer refused because they are
	// locked or human-only; Apply then returns ErrSkipped.
	Skipped []string
}

// ErrSkipped is returned, with the report, when some changes were refused
// because they are locked or permissions are human-only. The other changes
// were written.
var ErrSkipped = errors.New("some changes were refused because they are locked or human-only (see SKIPPED above); make them in the admin UI")

func (r *Report) add(change bool, format string, args ...any) {
	r.Lines = append(r.Lines, fmt.Sprintf(format, args...))
	if change {
		r.Changes++
	}
}

type serverPlan struct {
	name     string
	existing *store.Server // nil: new
	in       control.ServerInput
	changed  []string
	// rules: nil keeps the stored rules; otherwise the rules to add and
	// the stored ones to remove.
	file        Server
	rules       *[]Rule
	addRules    []Rule
	removeRules []store.Rule
	// lockNotes are differences in locked rules or lock states that an
	// apply never makes: reported as skipped.
	lockNotes []string
}

type nsPlan struct {
	file      Namespace
	existing  *store.Namespace // nil: new
	in        control.NamespaceInput
	members   []string // nil: keep
	ids       []string // nil: keep
	changed   []string
	addIDs    []string
	removeIDs []string
}

// Apply makes the stored configuration match f. The whole file is checked
// first, secrets resolved and every server and namespace validated with the
// rules of the control layer; nothing is written unless all of it is valid.
// Applying the same file twice changes nothing the second time. API keys
// and OAuth grants of the servers and namespaces that stay are kept; an
// OAuth grant is dropped only where the control layer drops it (URL, client
// or auth mode changed).
func Apply(ctx context.Context, st Store, f *File, opts ApplyOptions) (*Report, error) {
	if opts.Getenv == nil {
		opts.Getenv = func(string) string { return "" }
	}
	rep := &Report{}
	var errs []error
	bad := func(format string, args ...any) { errs = append(errs, fmt.Errorf(format, args...)) }

	current, err := st.ListServers(ctx)
	if err != nil {
		return nil, err
	}
	byName := map[string]*store.Server{}
	for _, sv := range current {
		byName[sv.Name] = sv
	}
	nss, err := st.ListNamespaces(ctx)
	if err != nil {
		return nil, err
	}
	bySlug := map[string]*store.Namespace{}
	for _, ns := range nss {
		bySlug[ns.Slug] = ns
	}

	// Servers.
	var splans []*serverPlan
	inFile := map[string]bool{}
	for _, fs := range f.Servers {
		if inFile[fs.Name] {
			bad("server %q is in the file twice", fs.Name)
			continue
		}
		inFile[fs.Name] = true
		p, perrs := planServer(fs, byName[fs.Name], opts.Getenv)
		errs = append(errs, perrs...)
		if p != nil {
			splans = append(splans, p)
		}
	}
	// Servers that will exist after the apply.
	willExist := map[string]bool{}
	for name := range inFile {
		willExist[name] = true
	}
	for name := range byName {
		if !opts.Prune {
			willExist[name] = true
		}
	}

	// Namespaces.
	var nplans []*nsPlan
	nsInFile := map[string]bool{}
	for _, fn := range f.Namespaces {
		if nsInFile[fn.Slug] {
			bad("namespace %q is in the file twice", fn.Slug)
			continue
		}
		nsInFile[fn.Slug] = true
		p, perrs := planNamespace(ctx, st, fn, bySlug[fn.Slug], willExist)
		errs = append(errs, perrs...)
		if p != nil {
			nplans = append(nplans, p)
		}
	}
	// Rules, once the namespaces that will exist are known.
	nsWillExist := map[string]bool{}
	for slug := range nsInFile {
		nsWillExist[slug] = true
	}
	for slug := range bySlug {
		if !opts.Prune || nsInFile[slug] {
			nsWillExist[slug] = true
		}
	}
	slugOf := map[int64]string{}
	for _, ns := range nss {
		slugOf[ns.ID] = ns.Slug
	}
	for _, p := range splans {
		errs = append(errs, planRules(p, nsWillExist, slugOf)...)
	}
	if len(errs) > 0 {
		return nil, fmt.Errorf("the configuration file was not applied, nothing was written:\n%w", errors.Join(errs...))
	}

	// The plan.
	for _, p := range splans {
		switch {
		case p.existing == nil:
			rep.add(true, "create server %s", p.name)
		case len(p.changed) > 0:
			rep.add(true, "update server %s: %s", p.name, strings.Join(p.changed, ", "))
		default:
			rep.add(false, "server %s is unchanged", p.name)
		}
		for _, r := range p.removeRules {
			if r.Locked {
				rep.add(false, "server %s: rule %q is locked and will not be removed (SKIPPED on apply)", p.name, r.Describe())
				continue
			}
			rep.add(true, "server %s: remove %s", p.name, r.Describe())
		}
		for _, n := range p.lockNotes {
			rep.add(false, "server %s: %s (SKIPPED on apply)", p.name, n)
		}
		for _, r := range p.addRules {
			if r.Locked != nil && *r.Locked {
				rep.add(false, "server %s: rule %s %s is locked in the file: locks are set in the admin UI only (SKIPPED on apply)", p.name, r.Target, r.Pattern)
				continue
			}
			rep.add(true, "server %s: add rule %s %s", p.name, r.Target, r.Pattern)
		}
	}
	for _, p := range nplans {
		switch {
		case p.existing == nil:
			rep.add(true, "create namespace %s", p.file.Slug)
		case len(p.changed) > 0:
			rep.add(true, "update namespace %s: %s", p.file.Slug, strings.Join(p.changed, ", "))
		default:
			rep.add(false, "namespace %s is unchanged", p.file.Slug)
		}
	}
	var pruneNS []*store.Namespace
	for _, ns := range sortedNamespaces(nss) {
		if nsInFile[ns.Slug] {
			continue
		}
		keys, err := st.ListAPIKeys(ctx, ns.ID)
		if err != nil {
			return nil, err
		}
		if opts.Prune {
			pruneNS = append(pruneNS, ns)
			rep.add(true, "delete namespace %s: revokes its %d API key(s)", ns.Slug, len(keys))
		} else {
			rep.add(false, "namespace %s is not in the file and is kept (-prune deletes it and its %d API key(s))", ns.Slug, len(keys))
		}
	}
	var pruneSV []*store.Server
	for _, sv := range sortedServers(current) {
		if inFile[sv.Name] {
			continue
		}
		grant := ""
		if sv.AuthMode == store.AuthOAuth {
			if _, err := st.GetOAuthCredentials(ctx, sv.ID); err == nil {
				grant = " and its OAuth grant"
			}
		}
		if opts.Prune {
			pruneSV = append(pruneSV, sv)
			rep.add(true, "delete server %s%s", sv.Name, grant)
		} else {
			rep.add(false, "server %s is not in the file and is kept (-prune deletes it%s)", sv.Name, grant)
		}
	}
	if opts.DryRun {
		return rep, nil
	}

	// The writes, through the control layer. The gateway is not running in
	// this process: no reload, and OAuth grants are removed in the store.
	svc := &control.Service{Store: st, OAuth: storeOAuth{st}, Actor: "config apply"}
	// skipped records a refusal of a locked or human-only change and lets
	// the rest go on; any other error stops the apply.
	skipped := func(err error, what string) error {
		if !control.Is(err, control.KindForbidden) {
			return err
		}
		line := "SKIPPED (locked): " + what + ": " + err.Error()
		rep.Lines = append(rep.Lines, line)
		rep.Skipped = append(rep.Skipped, line)
		return nil
	}
	if f.PermissionsHumanOnly != nil && *f.PermissionsHumanOnly != svc.HumanOnly(ctx) {
		_ = skipped(&control.Error{Kind: control.KindForbidden, Msg: "The setting is changed in the admin UI only."},
			fmt.Sprintf("setting permissions_human_only to %v", *f.PermissionsHumanOnly))
	}
	for _, p := range splans {
		if fs := p.file; fs.KindLocked != nil && p.existing != nil && *fs.KindLocked != p.existing.KindLocked {
			_ = skipped(&control.Error{Kind: control.KindForbidden, Msg: "Locks are set in the admin UI only."},
				fmt.Sprintf("setting kind_locked of server %s to %v", p.name, *fs.KindLocked))
		}
	}
	ids := map[string]int64{}
	for _, sv := range current {
		ids[sv.Name] = sv.ID
	}
	for _, p := range splans {
		switch {
		case p.existing == nil:
			sv, err := svc.CreateServer(ctx, p.in)
			if err != nil {
				if err := skipped(err, "creating server "+p.name); err != nil {
					return rep, fmt.Errorf("creating server %s: %w", p.name, err)
				}
				continue
			}
			ids[p.name] = sv.ID
		case len(p.changed) > 0:
			if _, _, err := svc.UpdateServer(ctx, p.existing.ID, p.in); err != nil {
				if err := skipped(err, "updating server "+p.name); err != nil {
					return rep, fmt.Errorf("updating server %s: %w", p.name, err)
				}
			}
		}
	}
	for _, p := range nplans {
		if p.members != nil {
			memberIDs := make([]int64, 0, len(p.members))
			for _, m := range p.members {
				if id, ok := ids[m]; ok {
					memberIDs = append(memberIDs, id)
				}
			}
			p.in.Servers = &memberIDs
		}
		nsID := int64(0)
		switch {
		case p.existing == nil:
			ns, err := svc.CreateNamespace(ctx, p.in)
			if err != nil {
				if err := skipped(err, "creating namespace "+p.file.Slug); err != nil {
					return rep, fmt.Errorf("creating namespace %s: %w", p.file.Slug, err)
				}
				continue
			}
			nsID = ns.ID
		case len(p.changed) > 0:
			nsID = p.existing.ID
			if _, err := svc.UpdateNamespace(ctx, nsID, p.in); err != nil {
				if err := skipped(err, "updating namespace "+p.file.Slug); err != nil {
					return rep, fmt.Errorf("updating namespace %s: %w", p.file.Slug, err)
				}
			}
		}
		for _, id := range p.addIDs {
			if err := svc.AddNamespaceIdentity(ctx, nsID, id); err != nil {
				if err := skipped(err, "namespace "+p.file.Slug+": adding "+id); err != nil {
					return rep, fmt.Errorf("namespace %s: adding %s: %w", p.file.Slug, id, err)
				}
			}
		}
		for _, id := range p.removeIDs {
			if err := svc.RemoveNamespaceIdentity(ctx, nsID, id); err != nil {
				return rep, fmt.Errorf("namespace %s: removing %s: %w", p.file.Slug, id, err)
			}
		}
	}
	if err := applyRules(ctx, st, svc, splans, ids, skipped); err != nil {
		return rep, err
	}
	for _, ns := range pruneNS {
		if err := svc.DeleteNamespace(ctx, ns.ID); err != nil {
			if err := skipped(err, "deleting namespace "+ns.Slug); err != nil {
				return rep, fmt.Errorf("deleting namespace %s: %w", ns.Slug, err)
			}
		}
	}
	for _, sv := range pruneSV {
		if err := svc.DeleteServer(ctx, sv.ID); err != nil {
			if err := skipped(err, "deleting server "+sv.Name); err != nil {
				return rep, fmt.Errorf("deleting server %s: %w", sv.Name, err)
			}
		}
	}
	if len(rep.Skipped) > 0 {
		return rep, ErrSkipped
	}
	return rep, nil
}

// planServer turns a file server into control input, resolving its
// variables, and validates the result.
func planServer(fs Server, existing *store.Server, getenv func(string) string) (*serverPlan, []error) {
	var errs []error
	bad := func(format string, args ...any) {
		errs = append(errs, fmt.Errorf("server %s: %s", fs.Name, fmt.Sprintf(format, args...)))
	}
	p := &serverPlan{name: fs.Name, existing: existing, file: fs, rules: fs.Rules}
	in := control.ServerInput{
		Transport: fs.Transport, AuthMode: fs.Auth, Enabled: fs.Enabled, ToolTimeout: fs.ToolTimeout,
		ToolsAllow: present(fs.ToolsAllow), ToolsDeny: present(fs.ToolsDeny), RedactResults: fs.RedactResults, RedactKeys: present(fs.RedactKeys),
		BlockKind: fs.BlockKind, KindExcept: present(fs.KindExcept),
	}
	base := existing
	if existing == nil {
		// Defaults of a new server, as the admin forms give them.
		base = &store.Server{RedactResults: true}
		in.Name = ptr(fs.Name)
		if in.Transport == nil {
			in.Transport = ptr(store.TransportStreamableHTTP)
		}
		if in.AuthMode == nil {
			in.AuthMode = ptr(store.AuthNone)
		}
		if in.Enabled == nil {
			in.Enabled = ptr(true)
		}
	}

	// URL: in the clear or from a variable; unset keeps the stored one.
	switch {
	case fs.URL != "" && fs.URLEnv != "":
		bad("give url or url_env, not both")
	case fs.URL != "":
		in.URL = ptr(fs.URL)
	case fs.URLEnv != "":
		if v := strings.TrimSpace(getenv(fs.URLEnv)); v != "" {
			in.URL = ptr(v)
		} else if existing == nil {
			bad("%s is not set (the URL of a new server is required)", fs.URLEnv)
		}
	case existing == nil:
		bad("url or url_env is required for a new server")
	}

	// Secrets: from variables; an unset variable keeps the stored value,
	// except for a server that moves to another host, whose stored secrets
	// must not follow it (ApplyServer refuses a kept bearer or client
	// secret; headers are merged here, so they are checked here).
	moved := false
	if existing != nil && in.URL != nil && origin(*in.URL) != origin(existing.URL) {
		moved = true
	}
	if fs.BearerEnv != nil {
		in.StaticBearer, in.ClearBearer = secret(*fs.BearerEnv, existing != nil && existing.StaticBearer != "", moved, "bearer token", getenv, bad)
	}
	if fs.HeadersEnv != nil {
		if len(*fs.HeadersEnv) == 0 {
			in.ClearHeaders = true
		} else {
			headers := map[string]string{}
			for _, h := range sortedKeys(*fs.HeadersEnv) {
				env := (*fs.HeadersEnv)[h]
				if v := strings.TrimSpace(getenv(env)); v != "" {
					headers[h] = v
				} else if moved && existing.StaticHeaders[h] != "" {
					bad("%s is not set: the server moves to another host, so the value of header %s must be given again", env, h)
				} else if existing != nil && existing.StaticHeaders[h] != "" {
					headers[h] = existing.StaticHeaders[h]
				} else {
					bad("%s is not set and no value of header %s is stored", env, h)
				}
			}
			in.StaticHeaders = headers
		}
	}
	if o := fs.OAuth; o != nil {
		in.OAuthClientID, in.OAuthScopes, in.OAuthRedirectURI = o.ClientID, o.Scopes, o.RedirectURI
		in.OAuthAllowPrivate = o.AllowPrivate
		if o.AuthorizeParams != nil {
			in.OAuthAuthorizeParams = map[string]string{}
			maps.Copy(in.OAuthAuthorizeParams, *o.AuthorizeParams)
		}
		if o.ClientSecretEnv != nil {
			in.OAuthClientSecret, in.ClearClientSecret = secret(*o.ClientSecretEnv, existing != nil && existing.OAuthClientSecret != "", moved, "client secret", getenv, bad)
		}
	}
	if len(errs) > 0 {
		return nil, errs
	}

	updated, err := control.ApplyServer(base, in)
	if err == nil {
		err = updated.Validate()
	}
	if err != nil {
		bad("%s", strings.TrimPrefix(err.Error(), store.ErrInvalid.Error()+": "))
		return nil, errs
	}
	if fs.URLOrigin != "" && origin(updated.URL) != strings.ToLower(fs.URLOrigin) {
		bad("the URL does not match url_origin %s", fs.URLOrigin)
		return nil, errs
	}
	p.in = in
	if existing != nil {
		p.changed = serverChanges(existing, updated)
	}
	return p, nil
}

// secret resolves one secret reference: "" removes the secret; a set
// variable gives the new value; an unset one keeps the stored value, which
// is an error when nothing is stored or the server moves to another host.
func secret(env string, stored, moved bool, what string, getenv func(string) string, bad func(string, ...any)) (value string, clear bool) {
	if env == "" {
		return "", true
	}
	if v := strings.TrimSpace(getenv(env)); v != "" {
		return v, false
	}
	switch {
	case !stored:
		bad("%s is not set and no %s is stored", env, what)
	case moved:
		bad("%s is not set: the server moves to another host, so the %s must be given again", env, what)
	}
	return "", false
}

// present turns a present list into control input: non-nil, so an empty
// list clears; an absent one (nil) keeps what is stored.
func present(l *[]string) []string {
	if l == nil {
		return nil
	}
	return append([]string{}, *l...)
}

// serverChanges names the fields that differ, never their values.
func serverChanges(a, b *store.Server) []string {
	var out []string
	add := func(diff bool, name string) {
		if diff {
			out = append(out, name)
		}
	}
	add(a.URL != b.URL, "url")
	add(a.Transport != b.Transport, "transport")
	add(a.AuthMode != b.AuthMode, "auth")
	add(a.Enabled != b.Enabled, "enabled")
	add(a.ToolTimeout != b.ToolTimeout, "tool_timeout")
	add(a.StaticBearer != b.StaticBearer, "bearer token")
	add(!maps.Equal(a.StaticHeaders, b.StaticHeaders), "headers")
	add(a.OAuthClientID != b.OAuthClientID, "oauth client_id")
	add(a.OAuthClientSecret != b.OAuthClientSecret, "oauth client secret")
	add(a.OAuthScopes != b.OAuthScopes, "oauth scopes")
	add(a.OAuthRedirectURI != b.OAuthRedirectURI, "oauth redirect_uri")
	add(a.OAuthAllowPrivate != b.OAuthAllowPrivate, "oauth allow_private")
	add(!maps.Equal(a.OAuthAuthorizeParams, b.OAuthAuthorizeParams), "oauth authorize_params")
	add(!slices.Equal(a.ToolsAllow, b.ToolsAllow), "tools_allow")
	add(!slices.Equal(a.ToolsDeny, b.ToolsDeny), "tools_deny")
	add(a.RedactResults != b.RedactResults, "redact_results")
	add(!slices.Equal(a.RedactKeys, b.RedactKeys), "redact_keys")
	add(a.BlockKind != b.BlockKind, "block_kind")
	add(!slices.Equal(a.KindExcept, b.KindExcept), "kind_except")
	return out
}

func planNamespace(ctx context.Context, st Store, fn Namespace, existing *store.Namespace, servers map[string]bool) (*nsPlan, []error) {
	var errs []error
	bad := func(format string, args ...any) {
		errs = append(errs, fmt.Errorf("namespace %s: %s", fn.Slug, fmt.Sprintf(format, args...)))
	}
	p := &nsPlan{file: fn, existing: existing}
	p.in = control.NamespaceInput{Name: fn.Name, Description: fn.Description, Lazy: fn.LazyTools, Keep: fn.KeepUnavailableTools}
	preview := store.Namespace{KeepUnavailableTools: true}
	if existing != nil {
		preview = *existing
	} else {
		p.in.Slug = ptr(fn.Slug)
		preview.Slug = fn.Slug
	}
	if fn.Name != nil {
		preview.Name = strings.TrimSpace(*fn.Name)
	}
	if fn.Description != nil {
		preview.Description = strings.TrimSpace(strings.ReplaceAll(*fn.Description, "\r\n", "\n"))
	}
	if fn.LazyTools != nil {
		preview.LazyTools = *fn.LazyTools
	}
	if fn.KeepUnavailableTools != nil {
		preview.KeepUnavailableTools = *fn.KeepUnavailableTools
	}
	if err := preview.Validate(); err != nil {
		bad("%s", strings.TrimPrefix(err.Error(), store.ErrInvalid.Error()+": "))
	}

	if fn.Servers != nil {
		seen := map[string]bool{}
		p.members = []string{}
		for _, name := range *fn.Servers {
			switch {
			case seen[name]:
				bad("server %s is listed twice", name)
			case !servers[name]:
				bad("server %s does not exist after this apply", name)
			default:
				seen[name] = true
				p.members = append(p.members, name)
			}
		}
	}
	if fn.TailnetIdentities != nil {
		p.ids = []string{}
		for _, raw := range *fn.TailnetIdentities {
			id, err := store.NormalizeIdentity(raw)
			if err != nil {
				bad("%s", strings.TrimPrefix(err.Error(), store.ErrInvalid.Error()+": "))
				continue
			}
			if !slices.Contains(p.ids, id) {
				p.ids = append(p.ids, id)
			}
		}
	}
	if len(errs) > 0 {
		return nil, errs
	}

	var curMembers, curIDs []string
	if existing != nil {
		ms, err := st.ListNamespaceServers(ctx, existing.ID)
		if err != nil {
			return nil, []error{err}
		}
		for _, m := range ms {
			curMembers = append(curMembers, m.Name)
		}
		if curIDs, err = st.ListNamespaceIdentities(ctx, existing.ID); err != nil {
			return nil, []error{err}
		}
		add := func(diff bool, name string) {
			if diff {
				p.changed = append(p.changed, name)
			}
		}
		add(existing.Name != preview.Name, "name")
		add(existing.Description != preview.Description, "description")
		add(existing.LazyTools != preview.LazyTools, "lazy_tools")
		add(existing.KeepUnavailableTools != preview.KeepUnavailableTools, "keep_unavailable_tools")
		add(p.members != nil && !sameSet(curMembers, p.members), "servers")
	}
	if p.ids != nil {
		for _, id := range p.ids {
			if !slices.Contains(curIDs, id) {
				p.addIDs = append(p.addIDs, id)
			}
		}
		for _, id := range curIDs {
			if !slices.Contains(p.ids, id) {
				p.removeIDs = append(p.removeIDs, id)
			}
		}
		if existing != nil && (len(p.addIDs) > 0 || len(p.removeIDs) > 0) {
			p.changed = append(p.changed, "tailnet_identities")
		}
	}
	return p, nil
}

func sameSet(a, b []string) bool {
	return slices.Equal(slices.Sorted(slices.Values(a)), slices.Sorted(slices.Values(b)))
}

func sortedServers(l []*store.Server) []*store.Server {
	out := slices.Clone(l)
	slices.SortFunc(out, func(a, b *store.Server) int { return strings.Compare(a.Name, b.Name) })
	return out
}

func sortedNamespaces(l []*store.Namespace) []*store.Namespace {
	out := slices.Clone(l)
	slices.SortFunc(out, func(a, b *store.Namespace) int { return strings.Compare(a.Slug, b.Slug) })
	return out
}

// storeOAuth removes OAuth grants in the store, for an apply that runs
// beside the gateway rather than inside it. Connecting is not possible here.
type storeOAuth struct{ st Store }

func (o storeOAuth) Start(context.Context, int64) (*oauth.StartResult, error) {
	return nil, errors.New("not available in an apply")
}

func (o storeOAuth) CompleteManual(context.Context, int64, string) error {
	return errors.New("not available in an apply")
}

func (o storeOAuth) Disconnect(ctx context.Context, serverID int64) error {
	return o.st.DeleteOAuthState(ctx, serverID)
}

func (o storeOAuth) Status(context.Context, *store.Server) oauth.Status { return oauth.Status{} }

// ruleKey identifies a rule for an apply: everything but its note and
// lock.
func ruleKey(target store.RuleTarget, pattern string, conds []store.Condition, namespace string) string {
	b, _ := json.Marshal(conds)
	return string(target) + "\x00" + pattern + "\x00" + string(b) + "\x00" + namespace
}

// planRules compares the file's rules of a server with the stored ones.
func planRules(p *serverPlan, nsWillExist map[string]bool, slugOf map[int64]string) []error {
	if p.rules == nil {
		return nil
	}
	var errs []error
	want := map[string]Rule{}
	for i, r := range *p.rules {
		if r.Target == "" {
			r.Target = store.RuleTool
		}
		sr := store.Rule{Target: r.Target, Pattern: r.Pattern, Conditions: r.Conditions, Note: r.Note}
		if err := sr.Validate(); err != nil {
			errs = append(errs, fmt.Errorf("server %s: rule %d: %s", p.name, i+1, strings.TrimPrefix(err.Error(), store.ErrInvalid.Error()+": ")))
			continue
		}
		if r.Namespace != "" && !nsWillExist[r.Namespace] {
			errs = append(errs, fmt.Errorf("server %s: rule %d: namespace %q does not exist", p.name, i+1, r.Namespace))
			continue
		}
		k := ruleKey(r.Target, r.Pattern, r.Conditions, r.Namespace)
		if _, dup := want[k]; dup {
			errs = append(errs, fmt.Errorf("server %s: rule %d is in the list twice", p.name, i+1))
			continue
		}
		want[k] = r
	}
	have := map[string]bool{}
	if p.existing != nil {
		for _, r := range p.existing.Rules {
			k := ruleKey(r.Target, r.Pattern, r.Conditions, slugOf[r.NamespaceID])
			fr, ok := want[k]
			switch {
			case !ok, fr.Note != r.Note && !r.Locked:
				p.removeRules = append(p.removeRules, r)
			default:
				have[k] = true
				if fr.Locked != nil && *fr.Locked != r.Locked {
					p.lockNotes = append(p.lockNotes, fmt.Sprintf("setting locked=%v on %s (it is %v; locks are set in the admin UI)", *fr.Locked, r.Describe(), r.Locked))
				}
				if r.Locked && fr.Note != r.Note {
					p.lockNotes = append(p.lockNotes, fmt.Sprintf("changing the note of locked %s", r.Describe()))
				}
			}
		}
	}
	for _, r := range *p.rules {
		if r.Target == "" {
			r.Target = store.RuleTool
		}
		k := ruleKey(r.Target, r.Pattern, r.Conditions, r.Namespace)
		if _, ok := want[k]; ok && !have[k] {
			p.addRules = append(p.addRules, r)
			have[k] = true
		}
	}
	return errs
}

// applyRules removes and adds the planned rules through the control layer.
// Locked rules are never touched: their removal is refused there, and a
// rule locked in the file is not added (locks are set in the admin UI).
func applyRules(ctx context.Context, st Store, svc *control.Service, plans []*serverPlan, ids map[string]int64,
	skipped func(error, string) error) error {
	nss, err := st.ListNamespaces(ctx)
	if err != nil {
		return err
	}
	nsID := map[string]int64{}
	for _, ns := range nss {
		nsID[ns.Slug] = ns.ID
	}
	for _, p := range plans {
		id, ok := ids[p.name]
		if !ok {
			continue // its creation was skipped
		}
		for _, n := range p.lockNotes {
			_ = skipped(&control.Error{Kind: control.KindForbidden, Msg: "Locks are changed in the admin UI only."}, "server "+p.name+": "+n)
		}
		for _, r := range p.removeRules {
			if err := svc.RemoveRule(ctx, id, r.ID); err != nil {
				if err := skipped(err, fmt.Sprintf("server %s: removing %s", p.name, r.Describe())); err != nil {
					return fmt.Errorf("server %s: removing rule %d: %w", p.name, r.ID, err)
				}
			}
		}
		for _, r := range p.addRules {
			what := fmt.Sprintf("server %s: adding rule %s %s", p.name, r.Target, r.Pattern)
			if r.Locked != nil && *r.Locked {
				_ = skipped(&control.Error{Kind: control.KindForbidden, Msg: "Locked rules are added in the admin UI only."}, what)
				continue
			}
			in := control.RuleInput{Target: r.Target, Pattern: r.Pattern, Conditions: r.Conditions, Note: r.Note}
			if r.Namespace != "" {
				n, ok := nsID[r.Namespace]
				if !ok {
					_ = skipped(&control.Error{Kind: control.KindForbidden, Msg: "Its namespace was not created."}, what)
					continue
				}
				in.NamespaceID = n
			}
			if _, err := svc.AddRule(ctx, id, in); err != nil {
				if err := skipped(err, what); err != nil {
					return fmt.Errorf("%s: %w", what, err)
				}
			}
		}
	}
	return nil
}
