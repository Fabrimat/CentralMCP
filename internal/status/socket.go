package status

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

// SocketName is the file name of the control socket in the data directory.
const SocketName = "control.sock"

// SocketPath is where the control socket lives for a data directory.
func SocketPath(dataDir string) string { return filepath.Join(dataDir, SocketName) }

// Server serves GET /status on a unix socket.
type Server struct {
	path string
	ln   net.Listener
	srv  *http.Server
}

// Handler serves GET /status. It is deliberately a separate handler from the
// HTTP routes of the gateway.
func Handler(s Sources) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /status", func(w http.ResponseWriter, r *http.Request) {
		// Shorter than the client's timeout, so a slow database is a
		// database finding and not an unreachable gateway.
		ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
		defer cancel()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(Build(ctx, s))
	})
	return mux
}

// Listen creates the socket at path with mode 0600 and starts serving. A
// leftover socket from a process that is gone is replaced; one that still
// answers is an error.
func Listen(path string, s Sources) (*Server, error) {
	if fi, err := os.Lstat(path); err == nil {
		if fi.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("control socket: %s exists and is not a socket", path)
		}
		c, err := net.DialTimeout("unix", path, time.Second)
		if err == nil {
			_ = c.Close()
			return nil, fmt.Errorf("control socket: %s is in use", path)
		}
		// Only a refused connection (or a vanished file) proves the socket
		// is stale; any other failure leaves it alone.
		if !errors.Is(err, syscall.ECONNREFUSED) && !errors.Is(err, syscall.ENOENT) {
			return nil, fmt.Errorf("control socket: cannot tell whether %s is stale: %w", path, err)
		}
		if err := os.Remove(path); err != nil {
			return nil, fmt.Errorf("control socket: removing stale socket: %w", err)
		}
	}
	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, fmt.Errorf("control socket: %w", err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		_ = ln.Close()
		return nil, fmt.Errorf("control socket: %w", err)
	}
	srv := &http.Server{
		Handler: Handler(s), ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second, IdleTimeout: 30 * time.Second,
	}
	c := &Server{path: path, ln: ln, srv: srv}
	go func() { _ = srv.Serve(ln) }()
	return c, nil
}

// Close stops serving and removes the socket file.
func (c *Server) Close() error {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	// Closing the listener unlinks the socket; the path is not removed again
	// here, as it may by now belong to another process.
	err := c.srv.Shutdown(ctx)
	if err != nil {
		err = c.srv.Close()
	}
	return err
}
