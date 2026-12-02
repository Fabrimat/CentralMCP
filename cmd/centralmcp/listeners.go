package main

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/Fabrimat/CentralMCP/internal/httpserver"
	"github.com/Fabrimat/CentralMCP/internal/tailnet"
)

// Limits of the Funnel server, the only one reachable from the internet. Its
// routes are two small GETs, so connections are short-lived and capped.
const (
	funnelReadTimeout    = 10 * time.Second
	funnelWriteTimeout   = 10 * time.Second
	funnelIdleTimeout    = 30 * time.Second
	funnelMaxHeaderBytes = 8 << 10
	funnelMaxConns       = 64
)

// idleTimeout closes a keep-alive connection that has no request in flight.
const idleTimeout = 2 * time.Minute

// newServer is the server of the plain and tailnet listeners. It sets no
// read or write timeout: MCP clients keep event streams open, and those
// would be cut. The idle timeout only applies between requests, so it ends
// unused keep-alive connections without touching an open stream.
func newServer(addr string, h http.Handler) *http.Server {
	return &http.Server{Addr: addr, Handler: h, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: idleTimeout}
}

// newFunnelServer is the server of the Funnel listener: short timeouts, small
// headers, so idle or slow connections cannot pile up.
func newFunnelServer(h http.Handler) *http.Server {
	return &http.Server{
		Handler:           h,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       funnelReadTimeout,
		WriteTimeout:      funnelWriteTimeout,
		IdleTimeout:       funnelIdleTimeout,
		MaxHeaderBytes:    funnelMaxHeaderBytes,
	}
}

// limitListener returns a listener that closes a connection at once when n
// are already open.
func limitListener(ln net.Listener, n int) net.Listener {
	return &limitedListener{Listener: ln, slots: make(chan struct{}, n)}
}

type limitedListener struct {
	net.Listener
	slots chan struct{}
}

func (l *limitedListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		select {
		case l.slots <- struct{}{}:
			return &limitedConn{Conn: c, release: func() { <-l.slots }}, nil
		default:
			_ = c.Close()
		}
	}
}

type limitedConn struct {
	net.Conn
	once    sync.Once
	release func()
}

func (c *limitedConn) Close() error {
	c.once.Do(c.release)
	return c.Conn.Close()
}

// serverGroup tracks every HTTP server so shutdown closes them all, also
// the ones that start late, after the signal arrived.
type serverGroup struct {
	mu     sync.Mutex
	closed bool
	list   []*http.Server
}

// add registers a server that the caller starts itself.
func (g *serverGroup) add(srv *http.Server) {
	g.mu.Lock()
	g.list = append(g.list, srv)
	g.mu.Unlock()
}

// serve serves srv on ln in the background. It reports false, and serves
// nothing, once shutdown has begun.
func (g *serverGroup) serve(ln net.Listener, srv *http.Server) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		return false
	}
	g.list = append(g.list, srv)
	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			slog.Error("listener stopped", "err", err)
		}
	}()
	return true
}

// shutdown stops every server gracefully until ctx ends. Connections still
// open then (a client keeping a stream or a slow request) are closed: a
// stop that needed to cut them is still a normal stop, not a failure, so it
// does not make the process exit with an error.
func (g *serverGroup) shutdown(ctx context.Context) error {
	g.mu.Lock()
	g.closed = true
	list := append([]*http.Server(nil), g.list...)
	g.mu.Unlock()
	var errs []error
	for _, s := range list {
		err := s.Shutdown(ctx)
		if err != nil && ctx.Err() != nil && errors.Is(err, ctx.Err()) {
			slog.Warn("closing connections still open at the end of the shutdown window", "addr", s.Addr)
			err = s.Close()
		}
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// listeners is what serveTailnet needs from the Tailscale node, so the
// pairing of listener and handler can be tested without one.
type listeners struct {
	Up      func(ctx context.Context) error
	Tailnet func() (ln net.Listener, secure bool, err error)
	Funnel  func() (net.Listener, error)
	Hosts   func() []string
}

func nodeListeners(n *tailnet.Node) listeners {
	return listeners{Up: n.Up, Tailnet: n.Listen, Funnel: n.ListenFunnel, Hosts: n.Hosts}
}

// serveTailnet brings the node up and serves the tailnet listener with the
// tailnet handler and, when enabled, the Funnel listener with the public
// handler only.
func serveTailnet(ctx context.Context, l listeners, group *serverGroup, set httpserver.Set, funnel bool) error {
	slog.Info("tailscale: starting")
	if err := l.Up(ctx); err != nil {
		return err
	}
	ln, secure, err := l.Tailnet()
	if err != nil {
		return err
	}
	scheme := "https"
	if !secure {
		scheme = "http"
	}
	slog.Info("tailscale: listening on the tailnet", "scheme", scheme, "hosts", l.Hosts())
	if !group.serve(ln, newServer("", set.Tailnet)) {
		_ = ln.Close()
		return nil
	}
	if funnel {
		if set.Funnel == nil {
			return errors.New("funnel enabled but no funnel handler")
		}
		fln, err := l.Funnel()
		if err != nil {
			return err
		}
		slog.Info("tailscale: funnel serves /oauth/callback and /oauth/client-metadata.json")
		if !group.serve(limitListener(fln, funnelMaxConns), newFunnelServer(set.Funnel)) {
			_ = fln.Close()
		}
	}
	return nil
}
