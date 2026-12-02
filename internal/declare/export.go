package declare

import (
	"context"
	"fmt"
	"maps"
	"net/url"
	"slices"
	"strings"

	"github.com/Fabrimat/CentralMCP/internal/store"
)

// Reader is the part of the store an export reads.
type Reader interface {
	ListServers(ctx context.Context) ([]*store.Server, error)
	ListNamespaces(ctx context.Context) ([]*store.Namespace, error)
	ListNamespaceServers(ctx context.Context, namespaceID int64) ([]*store.Server, error)
	ListNamespaceIdentities(ctx context.Context, namespaceID int64) ([]string, error)
	HumanOnly(ctx context.Context) (bool, error)
}

// ExportOptions configures Export.
type ExportOptions struct {
	// PlainURLs writes server URLs in the clear. A URL with a query or a
	// fragment is still exported by reference.
	PlainURLs bool
}

// EnvVar is an environment variable an exported file refers to.
type EnvVar struct {
	Name string
	// What says what it must hold, without the value.
	What string
}

// Export returns the stored configuration as a file and the environment
// variables it refers to. No secret value is in either.
func Export(ctx context.Context, st Reader, opts ExportOptions) (*File, []EnvVar, error) {
	servers, err := st.ListServers(ctx)
	if err != nil {
		return nil, nil, err
	}
	slices.SortFunc(servers, func(a, b *store.Server) int { return strings.Compare(a.Name, b.Name) })
	f := &File{Version: Version, Servers: []Server{}, Namespaces: []Namespace{}}
	humanOnly, err := st.HumanOnly(ctx)
	if err != nil {
		return nil, nil, err
	}
	f.PermissionsHumanOnly = ptr(humanOnly)
	nss, err := st.ListNamespaces(ctx)
	if err != nil {
		return nil, nil, err
	}
	slugOf := map[int64]string{}
	for _, ns := range nss {
		slugOf[ns.ID] = ns.Slug
	}
	var vars []EnvVar
	taken := map[string]bool{}
	envFor := func(server, part, what string) string {
		// CENTRALMCP_SERVER_ keeps them apart from the gateway's own settings
		// (a server named "webhook" must not become CENTRALMCP_WEBHOOK_URL).
		base := "CENTRALMCP_SERVER_" + envWord(server) + "_" + part
		name := base
		for i := 2; taken[name]; i++ {
			name = fmt.Sprintf("%s_%d", base, i)
		}
		taken[name] = true
		vars = append(vars, EnvVar{Name: name, What: what})
		return name
	}
	for _, sv := range servers {
		out := Server{
			Name: sv.Name, Transport: ptr(sv.Transport), Auth: ptr(sv.AuthMode), Enabled: ptr(sv.Enabled),
			ToolTimeout: ptr(sv.ToolTimeout), RedactResults: ptr(sv.RedactResults),
			ToolsAllow: list(sv.ToolsAllow), ToolsDeny: list(sv.ToolsDeny), RedactKeys: list(sv.RedactKeys),
			BlockKind: ptr(sv.BlockKind), KindExcept: list(sv.KindExcept), KindLocked: ptr(sv.KindLocked),
		}
		rules := []Rule{}
		for _, r := range sv.Rules {
			rules = append(rules, Rule{Target: r.Target, Pattern: r.Pattern, Conditions: r.Conditions,
				Namespace: slugOf[r.NamespaceID], Note: r.Note, Locked: ptr(r.Locked)})
		}
		out.Rules = &rules
		if opts.PlainURLs && clearURL(sv.URL) {
			out.URL = sv.URL
		} else {
			out.URLEnv = envFor(sv.Name, "URL", "URL of server "+sv.Name)
			out.URLOrigin = origin(sv.URL)
		}
		// The secrets of the server's auth mode are always written, "" or
		// {} when there are none, so an apply removes what the file does
		// not have. Those of other modes are dropped by the mode itself.
		if sv.AuthMode == store.AuthStatic {
			out.BearerEnv = ptr("")
			if sv.StaticBearer != "" {
				out.BearerEnv = ptr(envFor(sv.Name, "BEARER", "bearer token of server "+sv.Name))
			}
			headers := map[string]string{}
			for _, h := range sortedKeys(sv.StaticHeaders) {
				headers[h] = envFor(sv.Name, "HEADER_"+envWord(h), "value of header "+h+" of server "+sv.Name)
			}
			out.HeadersEnv = &headers
		}
		if sv.AuthMode == store.AuthOAuth {
			params := map[string]string{}
			maps.Copy(params, sv.OAuthAuthorizeParams)
			o := &OAuth{ClientID: ptr(sv.OAuthClientID), Scopes: ptr(sv.OAuthScopes), RedirectURI: ptr(sv.OAuthRedirectURI),
				AuthorizeParams: &params, ClientSecretEnv: ptr(""), AllowPrivate: ptr(sv.OAuthAllowPrivate)}
			if sv.OAuthClientSecret != "" {
				o.ClientSecretEnv = ptr(envFor(sv.Name, "CLIENT_SECRET", "OAuth client secret of server "+sv.Name))
			}
			out.OAuth = o
		}
		f.Servers = append(f.Servers, out)
	}

	slices.SortFunc(nss, func(a, b *store.Namespace) int { return strings.Compare(a.Slug, b.Slug) })
	for _, ns := range nss {
		members, err := st.ListNamespaceServers(ctx, ns.ID)
		if err != nil {
			return nil, nil, err
		}
		names := []string{}
		for _, m := range members {
			names = append(names, m.Name)
		}
		slices.Sort(names)
		ids, err := st.ListNamespaceIdentities(ctx, ns.ID)
		if err != nil {
			return nil, nil, err
		}
		out := Namespace{Slug: ns.Slug, Name: ptr(ns.Name), Description: ptr(ns.Description),
			LazyTools: ptr(ns.LazyTools), KeepUnavailableTools: ptr(ns.KeepUnavailableTools), Servers: &names,
			TailnetIdentities: list(slices.Sorted(slices.Values(ids)))}
		f.Namespaces = append(f.Namespaces, out)
	}
	return f, vars, nil
}

func ptr[T any](v T) *T { return &v }

// list is l as a present list: empty, never absent.
func list(l []string) *[]string {
	out := append([]string{}, l...)
	return &out
}

// clearURL reports whether a URL may be written in the clear: no user info,
// query or fragment, which is where keys usually travel.
func clearURL(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && u.User == nil && u.RawQuery == "" && !u.ForceQuery && u.Fragment == ""
}

// origin is the scheme and host of a URL, lowercased.
func origin(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return strings.ToLower(u.Scheme + "://" + u.Host)
}

// envWord makes s usable in a variable name: upper case, every other
// character an underscore.
func envWord(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z':
			return r - 'a' + 'A'
		case r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
			return r
		}
		return '_'
	}, s)
}

func sortedKeys(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}
