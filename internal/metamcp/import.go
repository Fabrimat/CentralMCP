// Package metamcp imports servers and namespaces from a MetaMCP export file.
//
// It reads a file only; it never connects to MetaMCP. Two shapes are
// accepted:
//
//   - a database export: one JSON object with the rows of the MetaMCP tables
//     mcp_servers, namespaces, namespace_server_mappings and (optionally)
//     oauth_sessions, as produced by the psql query in docs/metamcp-import.md;
//   - MetaMCP's server list format {"mcpServers": {"<name>": {...}}}, which
//     carries servers only.
//
// The auth mode of each server is decided here, once, and reported: a
// bearer token or headers make it static, a completed OAuth session (whose
// tokens are never read) makes it oauth, otherwise none. OAuth servers arrive
// without tokens and must be connected from the admin UI. STDIO servers are
// skipped.
package metamcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/Fabrimat/CentralMCP/internal/control"
	"github.com/Fabrimat/CentralMCP/internal/store"
)

// Export is the content of an export file.
type Export struct {
	Servers       []Server       `json:"mcp_servers"`
	Namespaces    []Namespace    `json:"namespaces"`
	Mappings      []Mapping      `json:"namespace_server_mappings"`
	OAuthSessions []OAuthSession `json:"oauth_sessions"`

	// MCPServers is the alternative {"mcpServers": {...}} shape.
	MCPServers map[string]ListedServer `json:"mcpServers"`
}

// Server is a row of mcp_servers. Unlisted columns are ignored.
type Server struct {
	UUID        string            `json:"uuid"`
	Name        string            `json:"name"`
	Type        string            `json:"type"`
	URL         *string           `json:"url"`
	BearerToken *string           `json:"bearer_token"`
	Headers     map[string]string `json:"headers"`
}

// Namespace is a row of namespaces.
type Namespace struct {
	UUID string `json:"uuid"`
	Name string `json:"name"`
	// Description is null for namespaces without one.
	Description *string `json:"description"`
}

// Mapping is a row of namespace_server_mappings.
type Mapping struct {
	NamespaceUUID string `json:"namespace_uuid"`
	ServerUUID    string `json:"mcp_server_uuid"`
	Status        string `json:"status"`
}

// OAuthSession describes a row of oauth_sessions: which server it belongs
// to and whether it holds tokens. Token values are never read.
type OAuthSession struct {
	ServerUUID string `json:"mcp_server_uuid"`
	// HasTokens is true when the session completed. A session without
	// tokens is an attempt that never finished and says nothing about how
	// the server authenticates.
	HasTokens bool `json:"has_tokens"`
}

// ListedServer is an entry of the {"mcpServers": {...}} shape.
type ListedServer struct {
	Type        string            `json:"type"`
	URL         string            `json:"url"`
	Headers     map[string]string `json:"headers"`
	BearerToken string            `json:"bearerToken"`
	Command     string            `json:"command"`
}

// Parse reads an export file.
func Parse(r io.Reader) (*Export, error) {
	var e Export
	dec := json.NewDecoder(io.LimitReader(r, 64<<20))
	if err := dec.Decode(&e); err != nil {
		return nil, fmt.Errorf("metamcp: reading the export: %w", err)
	}
	if len(e.Servers) == 0 && len(e.MCPServers) == 0 {
		return nil, errors.New("metamcp: the file has neither mcp_servers rows nor an mcpServers object")
	}
	for name, ls := range e.MCPServers {
		url := ls.URL
		bearer := ls.BearerToken
		e.Servers = append(e.Servers, Server{UUID: "list:" + name, Name: name, Type: ls.Type,
			URL: &url, BearerToken: &bearer, Headers: ls.Headers})
		if ls.Command != "" && ls.URL == "" {
			e.Servers[len(e.Servers)-1].Type = "STDIO"
		}
	}
	return &e, nil
}

// Store is the part of the store the import uses.
type Store interface {
	ListServers(ctx context.Context) ([]*store.Server, error)
	CreateServer(ctx context.Context, sv *store.Server) error
	ListNamespaces(ctx context.Context) ([]*store.Namespace, error)
	CreateNamespace(ctx context.Context, ns *store.Namespace) error
	SetNamespaceServers(ctx context.Context, namespaceID int64, serverIDs []int64) error
	HumanOnly(ctx context.Context) (bool, error)
}

// ErrHumanOnly refuses an import while permissions are human-only: an
// import adds servers and namespace members, which is then reserved to a
// person in the admin UI.
var ErrHumanOnly = errors.New("permissions are set to human-only in the admin UI (Settings): the import is refused; add the servers there, or switch the setting off first")

// Report lists what the import did (or would do), one line per decision.
// It never contains secret values.
type Report struct {
	Lines []string
	// OAuth lists the servers that must be connected in the admin UI.
	OAuth []string
}

func (r *Report) add(format string, args ...any) {
	r.Lines = append(r.Lines, fmt.Sprintf(format, args...))
}

var (
	runOfSeparators = regexp.MustCompile(`[-_]{2,}`)
	notNameChar     = regexp.MustCompile(`[^A-Za-z0-9_-]+`)
	notSlugChar     = regexp.MustCompile(`[^a-z0-9]+`)
)

// serverName turns a MetaMCP name into a valid CentralMCP server name: no
// "__" (the tool separator), no leading or trailing separator, at most 64
// characters.
func serverName(name string) string {
	n := notNameChar.ReplaceAllString(name, "-")
	n = runOfSeparators.ReplaceAllStringFunc(n, func(s string) string { return s[:1] })
	n = strings.Trim(n, "-_")
	if len(n) > 60 {
		n = strings.Trim(n[:60], "-_")
	}
	if n == "" {
		n = "server"
	}
	return n
}

func slug(name string) string {
	s := strings.Trim(notSlugChar.ReplaceAllString(strings.ToLower(name), "-"), "-")
	if len(s) > 60 {
		s = strings.Trim(s[:60], "-")
	}
	if s == "" {
		s = "namespace"
	}
	return s
}

func unique(base string, taken map[string]bool, lower bool) string {
	key := func(s string) string {
		if lower {
			return strings.ToLower(s)
		}
		return s
	}
	n := base
	for i := 2; taken[key(n)]; i++ {
		n = fmt.Sprintf("%s-%d", base, i)
	}
	taken[key(n)] = true
	return n
}

// Import creates the servers and namespaces of an export. Servers and
// namespaces whose name already exists are left alone. With dryRun nothing
// is written.
func Import(ctx context.Context, st Store, e *Export, dryRun bool) (*Report, error) {
	rep := &Report{}
	if on, err := st.HumanOnly(ctx); err != nil || on {
		if err != nil {
			return nil, err
		}
		return nil, ErrHumanOnly
	}
	existingServers, err := st.ListServers(ctx)
	if err != nil {
		return nil, err
	}
	// A server for the same upstream as one with locked rules would offer
	// the locked tools without the rules.
	lockedUpstream := map[string]string{}
	for _, sv := range existingServers {
		if control.HasLocks(sv) {
			lockedUpstream[control.SameUpstream(sv.URL)] = sv.Name
		}
	}
	existingNS, err := st.ListNamespaces(ctx)
	if err != nil {
		return nil, err
	}
	takenNames := map[string]bool{}
	byName := map[string]*store.Server{}
	for _, sv := range existingServers {
		takenNames[sv.Name] = true
		byName[sv.Name] = sv
	}
	takenSlugs := map[string]bool{}
	for _, ns := range existingNS {
		takenSlugs[ns.Slug] = true
	}
	oauth := map[string]bool{}
	unfinished := map[string]bool{}
	for _, o := range e.OAuthSessions {
		if o.HasTokens {
			oauth[o.ServerUUID] = true
		} else {
			unfinished[o.ServerUUID] = true
		}
	}

	servers := append([]Server(nil), e.Servers...)
	sort.Slice(servers, func(i, j int) bool { return servers[i].Name < servers[j].Name })
	imported := map[string]int64{} // MetaMCP uuid -> CentralMCP id
	nextID := int64(-1)            // placeholder IDs in a dry run
	for _, s := range servers {
		var transport store.Transport
		switch strings.ToUpper(strings.ReplaceAll(s.Type, "_", "")) {
		case "SSE":
			transport = store.TransportSSE
		case "STREAMABLEHTTP", "HTTP":
			transport = store.TransportStreamableHTTP
		case "STDIO", "STD", "":
			rep.add("skip server %q: STDIO servers are not supported", s.Name)
			continue
		default:
			rep.add("skip server %q: unknown type %q", s.Name, s.Type)
			continue
		}
		if s.URL == nil || *s.URL == "" {
			rep.add("skip server %q: no URL", s.Name)
			continue
		}

		name := serverName(s.Name)
		if existing, ok := byName[name]; ok {
			rep.add("keep server %q: a server with this name already exists", name)
			imported[s.UUID] = existing.ID
			continue
		}
		name = unique(name, takenNames, false)
		sv := &store.Server{Name: name, URL: *s.URL, Transport: transport, AuthMode: store.AuthNone, Enabled: true, RedactResults: true}

		// Headers the gateway sets itself are dropped. Any other header must
		// pass the same check as in the admin: a server stored with an
		// invalid one would fail every connect.
		headers := map[string]string{}
		var dropped []string
		var badHeader error
		for _, k := range slices.Sorted(maps.Keys(s.Headers)) {
			v := s.Headers[k]
			if store.IsReservedHeader(k) {
				dropped = append(dropped, k)
				continue
			}
			if err := store.CheckHeader(k, v); err != nil && badHeader == nil {
				badHeader = err
			}
			headers[k] = v
		}
		if badHeader != nil {
			rep.add("skip server %q: %v Fix it in MetaMCP or add the server by hand.", s.Name, badHeader)
			delete(takenNames, name)
			continue
		}
		bearer := ""
		if s.BearerToken != nil {
			bearer = strings.TrimSpace(*s.BearerToken)
		}
		switch {
		case bearer != "" || len(headers) > 0:
			sv.AuthMode = store.AuthStatic
			sv.StaticBearer = bearer
			if len(headers) > 0 {
				sv.StaticHeaders = headers
			}
		case oauth[s.UUID]:
			sv.AuthMode = store.AuthOAuth
		}

		if err := sv.Validate(); err != nil {
			rep.add("skip server %q: %v", s.Name, err)
			delete(takenNames, name)
			continue
		}
		if twin, ok := lockedUpstream[control.SameUpstream(sv.URL)]; ok {
			rep.add("skip server %q: server %q reaches the same upstream and has locked rules; add it in the admin UI", s.Name, twin)
			delete(takenNames, name)
			continue
		}
		if !dryRun {
			if err := st.CreateServer(ctx, sv); err != nil {
				rep.add("skip server %q: %v", s.Name, err)
				continue
			}
		} else {
			sv.ID = nextID
			nextID--
		}
		imported[s.UUID] = sv.ID
		line := fmt.Sprintf("server %q as %q (%s, auth %s", s.Name, name, transport, sv.AuthMode)
		switch sv.AuthMode {
		case store.AuthStatic:
			var keys []string
			for k := range headers {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			if bearer != "" {
				line += ", bearer token"
			}
			if len(keys) > 0 {
				line += ", headers " + strings.Join(keys, ", ")
			}
		case store.AuthOAuth:
			line += ", connect it in the admin UI"
			rep.OAuth = append(rep.OAuth, name)
		}
		line += ")"
		if sv.AuthMode == store.AuthNone && unfinished[s.UUID] {
			line += "; it had an unfinished OAuth attempt in MetaMCP: switch it to oauth if it needs it"
		}
		if len(dropped) > 0 {
			sort.Strings(dropped)
			line += "; dropped reserved headers " + strings.Join(dropped, ", ")
		}
		rep.add("%s", line)
	}

	members := map[string][]int64{}
	for _, m := range e.Mappings {
		id, ok := imported[m.ServerUUID]
		if !ok {
			continue
		}
		if m.Status != "" && !strings.EqualFold(m.Status, "ACTIVE") {
			rep.add("skip an inactive mapping in namespace %s", m.NamespaceUUID)
			continue
		}
		members[m.NamespaceUUID] = append(members[m.NamespaceUUID], id)
	}

	nss := append([]Namespace(nil), e.Namespaces...)
	sort.Slice(nss, func(i, j int) bool { return nss[i].Name < nss[j].Name })
	for _, n := range nss {
		base := slug(n.Name)
		if takenSlugs[base] {
			rep.add("keep namespace %q: slug %q already exists", n.Name, base)
			continue
		}
		s := unique(base, takenSlugs, false)
		ns := &store.Namespace{Slug: s, Name: n.Name, KeepUnavailableTools: true}
		if n.Description != nil {
			ns.Description = strings.TrimSpace(*n.Description)
			if r := []rune(ns.Description); len(r) > store.MaxDescriptionChars {
				// An over-long description must not abort the import.
				ns.Description = string(r[:store.MaxDescriptionChars])
				rep.add("namespace %q: description cut to %d characters", n.Name, store.MaxDescriptionChars)
			}
		}
		ids := members[n.UUID]
		if !dryRun {
			if err := st.CreateNamespace(ctx, ns); err != nil {
				rep.add("skip namespace %q: %v", n.Name, err)
				continue
			}
			if err := st.SetNamespaceServers(ctx, ns.ID, ids); err != nil {
				rep.add("namespace %q created, but mapping its servers failed: %v", n.Name, err)
				continue
			}
		}
		rep.add("namespace %q as /n/%s/mcp with %d servers (create an API key in the admin UI)", n.Name, s, len(ids))
	}
	return rep, nil
}
