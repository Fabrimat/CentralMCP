// Package gateway serves the MCP endpoint: /mcp, where the API key selects
// the namespace, and the alias /n/{slug}/mcp.
//
// Each namespace has its own mcp.Server and StreamableHTTPHandler, so a
// session opened in one namespace can never be used through another. The
// server's tools mirror the cached tool lists of the namespace's healthy
// upstream servers, renamed to "<server>__<tool>"; a namespace may also keep
// listing the last-known-good tools of unavailable servers. Keeping them registered
// on the server (rather than answering tools/list by hand) lets the SDK send
// list-changed notifications to connected clients on every protocol version.
package gateway

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/Fabrimat/CentralMCP/internal/store"
	"github.com/Fabrimat/CentralMCP/internal/upstream"
)

// Options configures a Gateway. Zero values select the defaults.
type Options struct {
	Logger *slog.Logger
	// ListTimeout bounds how long tools/list waits for a server that has no
	// session yet. Slower servers join later through list-changed. Default 3s.
	ListTimeout time.Duration
	// SessionTimeout closes client sessions that sent no HTTP request for
	// this long. A client only listening on its event stream counts as
	// idle; after the timeout its next request gets 404 and it starts a new
	// session. Default 2h.
	SessionTimeout time.Duration
	// TouchInterval is how often API key last_used_at values are written.
	// Default 1m.
	TouchInterval time.Duration
	// Version is reported to clients as the server version.
	Version string
	// OnCall, if set, is called once for every tool call made through a
	// namespace, after it finished, on the goroutine that served it. It
	// must be quick and must not block.
	OnCall func(Call)
}

// Store is the part of the store the gateway uses.
type Store interface {
	ListServers(ctx context.Context) ([]*store.Server, error)
	ListNamespaces(ctx context.Context) ([]*store.Namespace, error)
	ListNamespaceServers(ctx context.Context, namespaceID int64) ([]*store.Server, error)
	LookupAPIKey(ctx context.Context, key string) (*store.APIKey, error)
	NamespaceIDsByIdentity(ctx context.Context, identities []string) ([]int64, error)
	TouchAPIKey(ctx context.Context, id int64, t time.Time) error
	PutServerCatalog(ctx context.Context, c *store.ServerCatalog) error
	ListServerCatalogs(ctx context.Context) ([]*store.ServerCatalog, error)
}

// Gateway routes /mcp (by API key) and /n/{slug}/mcp to the namespace's MCP
// server.
type Gateway struct {
	store Store
	pool  *upstream.Pool
	opts  Options
	log   *slog.Logger
	touch *toucher
	cats  *catalogs

	reloadMu sync.Mutex // serialises Reload

	mu       sync.RWMutex
	byID     map[int64]*namespace
	bySlug   map[string]*namespace
	byServer map[int64][]*namespace
	closed   bool
}

// New returns a gateway over pool. Call Reload to load the configuration.
func New(st Store, pool *upstream.Pool, opts Options) *Gateway {
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	if opts.ListTimeout <= 0 {
		opts.ListTimeout = 3 * time.Second
	}
	if opts.SessionTimeout <= 0 {
		opts.SessionTimeout = 2 * time.Hour
	}
	if opts.TouchInterval <= 0 {
		opts.TouchInterval = time.Minute
	}
	if opts.Version == "" {
		opts.Version = "dev"
	}
	g := &Gateway{
		store:    st,
		pool:     pool,
		opts:     opts,
		log:      opts.Logger,
		byID:     map[int64]*namespace{},
		bySlug:   map[string]*namespace{},
		byServer: map[int64][]*namespace{},
	}
	g.touch = newToucher(st, opts.TouchInterval, opts.Logger)
	g.cats = newCatalogs(st, opts.Logger)
	pool.SetOnTools(g.cats.put)
	pool.SetOnChange(g.upstreamChanged)
	return g
}

// upstreamChanged runs on pool goroutines: it only signals the namespace
// workers, never calls back into the pool.
func (g *Gateway) upstreamChanged(serverID int64) {
	g.mu.RLock()
	defer g.mu.RUnlock()
	for _, ns := range g.byServer[serverID] {
		ns.markDirty()
	}
}

// Reload reads servers, namespaces and mappings from the store, syncs the
// upstream pool and updates every namespace. Tools of a server removed from
// a namespace are gone when Reload returns.
func (g *Gateway) Reload(ctx context.Context) error {
	g.reloadMu.Lock()
	defer g.reloadMu.Unlock()

	servers, err := g.store.ListServers(ctx)
	if err != nil {
		return fmt.Errorf("gateway: load servers: %w", err)
	}
	nss, err := g.store.ListNamespaces(ctx)
	if err != nil {
		return fmt.Errorf("gateway: load namespaces: %w", err)
	}
	members := make(map[int64][]member, len(nss))
	for _, ns := range nss {
		svs, err := g.store.ListNamespaceServers(ctx, ns.ID)
		if err != nil {
			return fmt.Errorf("gateway: load namespace %s: %w", ns.Slug, err)
		}
		for _, sv := range svs {
			members[ns.ID] = append(members[ns.ID], member{id: sv.ID, name: sv.Name, url: sv.URL, enabled: sv.Enabled,
				toolTimeout: time.Duration(sv.ToolTimeout) * time.Second,
				allow:       sv.ToolsAllow, deny: sv.ToolsDeny})
		}
	}

	// Before the sync: the last-known-good lists must be known before the
	// first connection attempts report newer ones.
	g.cats.load(ctx, servers)
	g.pool.Sync(servers)

	g.mu.Lock()
	if g.closed {
		g.mu.Unlock()
		return errors.New("gateway: closed")
	}
	var removed []*namespace
	seen := map[int64]bool{}
	for _, row := range nss {
		seen[row.ID] = true
		ns, ok := g.byID[row.ID]
		if !ok {
			ns = g.newNamespace(row.ID, row.Description)
			g.byID[row.ID] = ns
		}
		ns.setConfig(row.Slug, members[row.ID], row.KeepUnavailableTools, row.LazyTools)
		ns.setInstructions(row.Description)
	}
	for id, ns := range g.byID {
		if !seen[id] {
			removed = append(removed, ns)
			delete(g.byID, id)
		}
	}
	g.reindexLocked()
	current := make([]*namespace, 0, len(g.byID))
	for _, ns := range g.byID {
		current = append(current, ns)
	}
	g.mu.Unlock()

	for _, ns := range removed {
		ns.close()
	}
	for _, ns := range current {
		ns.reconcile()
	}
	return nil
}

func (g *Gateway) reindexLocked() {
	g.bySlug = make(map[string]*namespace, len(g.byID))
	g.byServer = map[int64][]*namespace{}
	for _, ns := range g.byID {
		slug, ms, _, _ := ns.config()
		g.bySlug[slug] = ns
		for _, m := range ms {
			g.byServer[m.id] = append(g.byServer[m.id], ns)
		}
	}
}

// Close ends every client session, stops the namespace workers and writes
// pending last_used_at values. Call it before closing the pool and the
// store.
func (g *Gateway) Close() {
	g.mu.Lock()
	if g.closed {
		g.mu.Unlock()
		return
	}
	g.closed = true
	nss := make([]*namespace, 0, len(g.byID))
	for _, ns := range g.byID {
		nss = append(nss, ns)
	}
	g.byID, g.bySlug, g.byServer = map[int64]*namespace{}, map[string]*namespace{}, map[int64][]*namespace{}
	g.mu.Unlock()

	for _, ns := range nss {
		ns.close()
	}
	g.touch.close()
	g.cats.close()
}

// ServeHTTP serves /mcp and its alias /n/{slug}/mcp. On /mcp the API key
// selects the namespace; the alias pattern must define the {slug} wildcard
// and requires the key to belong to that slug.
//
// The API key is checked before the slug is looked at, and every failure
// gets the same 401, so a caller without a valid key for the namespace
// learns nothing about which namespaces exist.
func (g *Gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	g.mu.RLock()
	closed := g.closed
	g.mu.RUnlock()
	if closed {
		// Shutting down: not an authentication problem.
		http.Error(w, "shutting down", http.StatusServiceUnavailable)
		return
	}
	slug := r.PathValue("slug")
	var nsID, keyID int64
	var keyPrefix string
	var caller Caller
	// A request without any Authorization header on the tailnet listener may
	// be identified by its tailnet peer. A header that is present but not a
	// valid key is never second-guessed: it gets the usual 401. The alias
	// always needs a key.
	if len(r.Header.Values("Authorization")) == 0 && slug == "" {
		id, who, ok, err := g.identityNamespace(r)
		if errors.Is(err, errForbidden) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		if err != nil {
			g.log.Error("namespace identity lookup failed", "err", err)
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		if !ok {
			unauthorized(w)
			return
		}
		nsID = id
		caller = Caller{Identity: who}
	} else {
		key, ok := bearerToken(r)
		if !ok {
			unauthorized(w)
			return
		}
		k, err := g.store.LookupAPIKey(r.Context(), key)
		if err != nil {
			if !errors.Is(err, store.ErrNotFound) {
				g.log.Error("api key lookup failed", "err", err)
				http.Error(w, "internal error", http.StatusInternalServerError)
				return
			}
			unauthorized(w)
			return
		}
		nsID, keyID, keyPrefix = k.NamespaceID, k.ID, k.Prefix
		caller = Caller{KeyID: k.ID, KeyPrefix: k.Prefix}
	}

	g.mu.RLock()
	var ns *namespace
	if slug != "" {
		ns = g.bySlug[slug]
	} else {
		// The single endpoint: the key (or tailnet identity) picks the
		// namespace.
		ns = g.byID[nsID]
	}
	g.mu.RUnlock()
	if ns == nil || ns.id != nsID {
		if keyID != 0 {
			g.log.Info("api key used outside its namespace", "key_prefix", keyPrefix, "path", r.URL.Path)
		} else {
			g.log.Info("tailnet identity mapped to a namespace that is not loaded", "path", r.URL.Path)
		}
		unauthorized(w)
		return
	}
	if keyID != 0 {
		g.touch.mark(keyID)
	}
	if g.opts.OnCall != nil {
		r = r.WithContext(withCaller(r.Context(), caller))
	}
	ns.handler.ServeHTTP(w, r)
}

func bearerToken(r *http.Request) (string, bool) {
	h := r.Header.Get("Authorization")
	scheme, token, ok := strings.Cut(h, " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return "", false
	}
	token = strings.TrimSpace(token)
	return token, token != ""
}

func unauthorized(w http.ResponseWriter) {
	w.Header().Set("WWW-Authenticate", `Bearer realm="centralmcp"`)
	http.Error(w, "unauthorized", http.StatusUnauthorized)
}
