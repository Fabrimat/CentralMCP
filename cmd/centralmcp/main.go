// Command centralmcp is a lightweight MCP gateway: it aggregates remote MCP
// servers behind per-namespace endpoints.
package main

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/Fabrimat/CentralMCP/internal/admin"
	"github.com/Fabrimat/CentralMCP/internal/adminmcp"
	"github.com/Fabrimat/CentralMCP/internal/config"
	"github.com/Fabrimat/CentralMCP/internal/control"
	"github.com/Fabrimat/CentralMCP/internal/gateway"
	"github.com/Fabrimat/CentralMCP/internal/httpserver"
	"github.com/Fabrimat/CentralMCP/internal/notify"
	"github.com/Fabrimat/CentralMCP/internal/oauth"
	"github.com/Fabrimat/CentralMCP/internal/store"
	"github.com/Fabrimat/CentralMCP/internal/tailnet"
	"github.com/Fabrimat/CentralMCP/internal/upstream"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

func main() {
	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))
	slog.SetDefault(logger)

	// The runtime image has no shell or curl, so the container health check
	// calls the binary itself.
	if len(os.Args) > 1 && os.Args[1] == "healthcheck" {
		os.Exit(healthcheck())
	}
	if len(os.Args) > 1 && os.Args[1] == "import-metamcp" {
		if err := importMetaMCP(os.Args[2:]); err != nil {
			logger.Error("import failed", "err", err)
			os.Exit(1)
		}
		return
	}

	if err := run(); err != nil {
		logger.Error("centralmcp stopped", "err", err)
		os.Exit(1)
	}
}

func healthcheck() int {
	addr := os.Getenv("CENTRALMCP_ADDR")
	if addr == "" {
		addr = ":8080"
	}
	if strings.HasPrefix(addr, ":") {
		addr = "127.0.0.1" + addr
	}
	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Get("http://" + addr + "/healthz")
	if err != nil {
		return 1
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 1
	}
	return 0
}

func run() error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	db, err := store.Open(ctx, cfg.DataDir, cfg.SecretKey)
	if err != nil {
		return err
	}
	// Runs when run returns, which is after srv.Shutdown below has finished.
	defer func() {
		if err := db.Close(); err != nil {
			slog.Error("closing database", "err", err)
		}
	}()
	slog.Info("database ready", "path", filepath.Join(cfg.DataDir, store.FileName))

	// Deferred after the database close, so these run before it: the
	// gateway first (it flushes API key use to the store), then the pool.
	tokens := oauth.New(db, oauth.Options{
		RedirectURI:       cfg.OAuthRedirectURI(),
		ClientMetadataURL: cimdURL(cfg),
		Version:           version,
	})
	pool := upstream.New(upstream.Options{Version: version, Tokens: tokens, LazyConnect: cfg.LazyConnect})
	defer pool.Close()
	// Before the first sync, so the first connection attempts are seen.
	// The URL is a secret: only the fact that it is set is logged.
	if cfg.WebhookURL != "" {
		watcher := notify.New(notify.Options{
			URL:     cfg.WebhookURL,
			After:   cfg.WebhookAfter,
			Gateway: cfg.PublicURL.String(),
			Health:  pool.Health,
		})
		defer watcher.Close()
		pool.Subscribe(watcher.Events())
		slog.Info("outage webhook enabled", "after", cfg.WebhookAfter)
	}
	tokens.SetOnChange(pool.Restart)
	// Before the first sync, so oauth servers with stored tokens start idle
	// instead of needs_auth.
	servers, err := db.ListServers(ctx)
	if err != nil {
		return err
	}
	if err := tokens.LoadIndex(ctx, servers); err != nil {
		return err
	}
	gw := gateway.New(db, pool, gateway.Options{Version: version})
	defer gw.Close()
	if err := gw.Reload(ctx); err != nil {
		return err
	}
	slog.Info("configuration loaded")

	adminUI, err := admin.New(db, pool, gw, admin.Options{
		Password:         cfg.AdminPassword,
		PublicURL:        cfg.PublicURL.String(),
		Version:          version,
		OAuth:            tokens,
		OAuthRedirectURI: cfg.OAuthRedirectURI(),
		AdminMCP:         cfg.AdminMCP,
	})
	if err != nil {
		return err
	}

	// The admin MCP endpoint is off unless switched on. It writes through
	// the same layer as the web admin.
	var adminMCP *adminmcp.Handler
	if cfg.AdminMCP {
		svc := &control.Service{Store: db, Upstreams: pool, OAuth: tokens, Reloader: gw}
		adminMCP = adminmcp.New(svc, db, adminmcp.Options{Version: version, PublicURL: cfg.PublicURL.String()})
		defer adminMCP.Close()
		slog.Info("admin MCP endpoint enabled", "path", "/admin/mcp")
	}

	deps := httpserver.Deps{
		DB: db, Upstreams: pool, Gateway: gw, Admin: adminUI, AdminMCP: adminMCPHandler(adminMCP), OAuthCallback: tokens.CallbackHandler(),
		OAuthClientMetadata: tokens.ClientMetadataHandler(),
	}
	// The Tailscale node is created (and its state directory made) only when
	// enabled. Creating it does not touch the network.
	var node *tailnet.Node
	ts := httpserver.Tailscale{Enabled: cfg.TSEnable, Funnel: cfg.TSFunnel}
	if cfg.TSEnable {
		node, err = tailnet.New(tailnet.Options{
			StateDir: cfg.TSStateDir(), Hostname: cfg.TSHostname, AuthKey: cfg.TSAuthKey, LogUpload: cfg.TSLogUpload, Logger: slog.Default(),
		})
		if err != nil {
			return err
		}
		ts.WhoIs, ts.Hosts = node.WhoIs, node.Hosts
	}
	set := httpserver.NewSet(deps, ts)

	group := &serverGroup{}
	srv := group.add(cfg.Addr, set.Plain)

	errCh := make(chan error, 1)
	go func() {
		slog.Info("listening", "addr", cfg.Addr, "public_url", cfg.PublicURL.String())
		errCh <- srv.ListenAndServe()
	}()

	if node != nil {
		// The plain listener is already up: bringing the node up may wait for
		// a login, and must not hold it back. A failure here is logged and
		// leaves the plain listener running.
		defer node.Close()
		go func() {
			if err := serveTailnet(ctx, node, group, set, cfg.TSFunnel); err != nil && ctx.Err() == nil {
				slog.Error("tailscale listeners failed", "err", err)
			}
		}()
	}

	select {
	case err := <-errCh:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	case <-ctx.Done():
		// End the MCP sessions first: their event streams would otherwise
		// keep Shutdown waiting until its timeout.
		gw.Close()
		if adminMCP != nil {
			adminMCP.Close()
		}
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		return group.shutdown(shutdownCtx)
	}
}

// serveTailnet brings the node up and serves the tailnet listener and, when
// enabled, the Funnel listener.
func serveTailnet(ctx context.Context, node *tailnet.Node, group *serverGroup, set httpserver.Set, funnel bool) error {
	slog.Info("tailscale: starting")
	if err := node.Up(ctx); err != nil {
		return err
	}
	ln, secure, err := node.Listen()
	if err != nil {
		return err
	}
	scheme := "https"
	if !secure {
		scheme = "http"
	}
	slog.Info("tailscale: listening on the tailnet", "scheme", scheme, "hosts", node.Hosts())
	if !group.serve(ln, set.Tailnet) {
		_ = ln.Close()
		return nil
	}
	if funnel {
		fln, err := node.ListenFunnel()
		if err != nil {
			return err
		}
		slog.Info("tailscale: funnel serves /oauth/callback and /oauth/client-metadata.json")
		if !group.serve(fln, set.Funnel) {
			_ = fln.Close()
		}
	}
	return nil
}

// serverGroup tracks every HTTP server so shutdown closes them all, also
// the ones that start late, after the signal arrived.
type serverGroup struct {
	mu     sync.Mutex
	closed bool
	list   []*http.Server
}

func newServer(addr string, h http.Handler) *http.Server {
	return &http.Server{Addr: addr, Handler: h, ReadHeaderTimeout: 10 * time.Second}
}

// add registers a server without starting it.
func (g *serverGroup) add(addr string, h http.Handler) *http.Server {
	srv := newServer(addr, h)
	g.mu.Lock()
	g.list = append(g.list, srv)
	g.mu.Unlock()
	return srv
}

// serve serves h on ln in the background. It reports false, and serves
// nothing, once shutdown has begun.
func (g *serverGroup) serve(ln net.Listener, h http.Handler) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		return false
	}
	srv := newServer("", h)
	g.list = append(g.list, srv)
	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			slog.Error("listener stopped", "err", err)
		}
	}()
	return true
}

func (g *serverGroup) shutdown(ctx context.Context) error {
	g.mu.Lock()
	g.closed = true
	list := append([]*http.Server(nil), g.list...)
	g.mu.Unlock()
	var errs []error
	for _, s := range list {
		errs = append(errs, s.Shutdown(ctx))
	}
	return errors.Join(errs...)
}

// cimdURL is the client ID metadata document URL, set only when CIMD is
// switched on and the public URL is https.
func cimdURL(cfg *config.Config) string {
	if !cfg.OAuthCIMD {
		return ""
	}
	return oauth.ClientMetadataURL(cfg.PublicURL.String())
}

// adminMCPHandler avoids a non-nil interface holding a nil pointer, which
// would mount the endpoint when it is switched off.
func adminMCPHandler(h *adminmcp.Handler) http.Handler {
	if h == nil {
		return nil
	}
	return h
}
