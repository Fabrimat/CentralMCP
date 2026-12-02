// Command centralmcp is a lightweight MCP gateway: it aggregates remote MCP
// servers behind per-namespace endpoints.
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/Fabrimat/CentralMCP/internal/admin"
	"github.com/Fabrimat/CentralMCP/internal/adminmcp"
	"github.com/Fabrimat/CentralMCP/internal/calllog"
	"github.com/Fabrimat/CentralMCP/internal/config"
	"github.com/Fabrimat/CentralMCP/internal/control"
	"github.com/Fabrimat/CentralMCP/internal/gateway"
	"github.com/Fabrimat/CentralMCP/internal/httpserver"
	"github.com/Fabrimat/CentralMCP/internal/metrics"
	"github.com/Fabrimat/CentralMCP/internal/notify"
	"github.com/Fabrimat/CentralMCP/internal/oauth"
	"github.com/Fabrimat/CentralMCP/internal/status"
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
	if len(os.Args) > 1 && os.Args[1] == "health" {
		os.Exit(runHealth(os.Args[2:], os.Stdout, os.Stderr, os.Getenv, time.Now()))
	}
	if len(os.Args) > 1 && (os.Args[1] == "export" || os.Args[1] == "apply") {
		var err error
		if os.Args[1] == "export" {
			err = exportConfig(os.Args[2:], os.Stdout, os.Stderr)
		} else {
			err = applyConfig(os.Args[2:], os.Stdin, os.Stdout, os.Stderr, os.Getenv)
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "hash-password" {
		if err := hashPassword(os.Stdin, os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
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
	for _, w := range cfg.Warnings {
		slog.Warn(w)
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
		AllowPrivate:      cfg.OAuthAllowPrivate,
		Version:           version,
	})
	if cfg.OAuthAllowPrivate {
		slog.Warn("OAuth flows may reach private and tailnet addresses for every server (CENTRALMCP_OAUTH_ALLOW_PRIVATE)")
	}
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
	// Keeps the tokens of connected servers fresh when nobody calls them;
	// stopped before the pool and the database are closed.
	tokens.StartKeepAlive()
	defer tokens.Close()
	// Metrics are off unless switched on. The token is a secret: only
	// whether it is set is logged.
	var mtr *metrics.Metrics
	var observers []func(gateway.Call)
	if cfg.Metrics {
		mtr = metrics.New(metrics.Sources{
			Servers: db.ListServers, Health: pool.HealthAll, OAuth: tokens.Status,
			Version: version, Started: time.Now(),
		}, cfg.MetricsToken, slog.Default())
		observers = append(observers, func(c gateway.Call) { mtr.ObserveCall(c.Server, string(c.Outcome), c.Duration) })
		slog.Info("metrics enabled", "path", "/metrics", "token", cfg.MetricsToken != "")
	}
	// The tool call log (metadata only) is off unless switched on. Deferred
	// here, so it is flushed after the gateway stops and before the
	// database is closed.
	var calls *calllog.Log
	if cfg.CallLog {
		calls = calllog.New(db, calllog.Options{Retention: time.Duration(cfg.CallLogDays) * 24 * time.Hour})
		defer calls.Close()
		observers = append(observers, calls.Record)
		slog.Info("tool call log enabled", "days", cfg.CallLogDays)
	}
	gwOpts := gateway.Options{Version: version}
	if len(observers) > 0 {
		gwOpts.OnCall = func(c gateway.Call) {
			for _, o := range observers {
				o(c)
			}
		}
	}
	gw := gateway.New(db, pool, gwOpts)
	defer gw.Close()
	if err := gw.Reload(ctx); err != nil {
		return err
	}
	slog.Info("configuration loaded")

	adminUI, err := admin.New(db, pool, gw, admin.Options{
		Password:         cfg.AdminPassword,
		PasswordHash:     cfg.AdminPasswordHash,
		PublicURL:        cfg.PublicURL.String(),
		Version:          version,
		OAuth:            tokens,
		OAuthRedirectURI: cfg.OAuthRedirectURI(),
		AdminMCP:         cfg.AdminMCP,
		Usage:            usageSource(calls, db),
		CallLogDropped:   droppedCounter(calls),
	})
	if err != nil {
		return err
	}

	// The admin MCP endpoint is off unless switched on. It writes through
	// the same layer as the web admin.
	var adminMCP *adminmcp.Handler
	if cfg.AdminMCP {
		svc := &control.Service{Store: db, Upstreams: pool, OAuth: tokens, Reloader: gw, Actor: "admin MCP"}
		adminMCP = adminmcp.New(svc, db, adminmcp.Options{Version: version, PublicURL: cfg.PublicURL.String(), Usage: usageSource(calls, db)})
		defer adminMCP.Close()
		slog.Info("admin MCP endpoint enabled", "path", "/admin/mcp")
	}

	deps := httpserver.Deps{
		DB: db, Upstreams: pool, Gateway: gw, Admin: adminUI, AdminMCP: adminMCPHandler(adminMCP), OAuthCallback: tokens.CallbackHandler(),
		OAuthClientMetadata: tokens.ClientMetadataHandler(),
	}
	if mtr != nil {
		deps.Metrics = mtr
	}
	// The Tailscale node is created (and its state directory made) only when
	// enabled. Creating it does not touch the network.
	var node *tailnet.Node
	ts := httpserver.Tailscale{Enabled: cfg.TSEnable, Funnel: cfg.TSFunnel}
	if cfg.TSEnable {
		node, err = tailnet.New(tailnet.Options{
			StateDir: cfg.TSStateDir(), Hostname: cfg.TSHostname, AuthKey: cfg.TSAuthKey, ControlURL: cfg.TSControlURL, LogUpload: cfg.TSLogUpload, Logger: slog.Default(),
		})
		if err != nil {
			return err
		}
		ts.WhoIs, ts.Hosts = node.WhoIs, node.Hosts
	}
	set := httpserver.NewSet(deps, ts)

	// A local, read-only status socket for `centralmcp health`. Not served on
	// any TCP listener. Failing to create it does not stop the gateway.
	ctl, err := status.Listen(status.SocketPath(cfg.DataDir), status.Sources{
		DB: db, Pool: pool, OAuth: tokens, Version: version, StartedAt: time.Now(),
	})
	if err != nil {
		slog.Error("control socket disabled", "err", err)
	} else {
		defer ctl.Close()
		slog.Info("control socket ready", "path", status.SocketPath(cfg.DataDir))
	}

	group := &serverGroup{}
	srv := newServer(cfg.Addr, set.Plain)
	group.add(srv)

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
			if err := serveTailnet(ctx, nodeListeners(node), group, set, cfg.TSFunnel); err != nil && ctx.Err() == nil {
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

// cimdURL is the client ID metadata document URL, set only when CIMD is
// switched on and the public URL is https.
func cimdURL(cfg *config.Config) string {
	if !cfg.OAuthCIMD {
		return ""
	}
	return oauth.ClientMetadataURL(cfg.PublicURL.String())
}

// usageSource is the store when the call log is on, nil otherwise, so the
// usage views can tell a log that is off from one that is empty. A typed nil
// would not compare equal to nil in the interface.
func usageSource(calls *calllog.Log, db *store.Store) interface {
	admin.Usage
	adminmcp.Usage
} {
	if calls == nil {
		return nil
	}
	return db
}

func droppedCounter(calls *calllog.Log) func() uint64 {
	if calls == nil {
		return nil
	}
	return calls.Dropped
}

// adminMCPHandler avoids a non-nil interface holding a nil pointer, which
// would mount the endpoint when it is switched off.
func adminMCPHandler(h *adminmcp.Handler) http.Handler {
	if h == nil {
		return nil
	}
	return h
}
