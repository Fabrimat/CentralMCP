// Command centralmcp is a lightweight MCP gateway: it aggregates remote MCP
// servers behind per-namespace endpoints.
package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/Fabrimat/CentralMCP/internal/config"
	"github.com/Fabrimat/CentralMCP/internal/httpserver"
	"github.com/Fabrimat/CentralMCP/internal/store"
	"github.com/Fabrimat/CentralMCP/internal/upstream"
)

func main() {
	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))
	slog.SetDefault(logger)

	// The runtime image has no shell or curl, so the container health check
	// calls the binary itself.
	if len(os.Args) > 1 && os.Args[1] == "healthcheck" {
		os.Exit(healthcheck())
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

	servers, err := db.ListServers(ctx)
	if err != nil {
		return err
	}
	pool := upstream.New(upstream.Options{})
	// Deferred after the database close, so it runs before it.
	defer pool.Close()
	pool.Sync(servers)
	slog.Info("upstream servers loaded", "count", len(servers))

	srv := &http.Server{
		Addr:              cfg.Addr,
		Handler:           httpserver.New(httpserver.Deps{DB: db, Upstreams: pool}),
		ReadHeaderTimeout: 10 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		slog.Info("listening", "addr", cfg.Addr, "public_url", cfg.PublicURL.String())
		errCh <- srv.ListenAndServe()
	}()

	select {
	case err := <-errCh:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		return srv.Shutdown(shutdownCtx)
	}
}
