// Package tailnet runs the built-in Tailscale node (tsnet). It is compiled
// in always and used only when CENTRALMCP_TS_ENABLE=true.
//
// Nothing here is exercised by unit tests: starting a node contacts the
// Tailscale control plane. The logic that matters (which handler each
// listener serves, who may use a namespace) lives in internal/httpserver and
// internal/gateway, behind interfaces a test can fake.
package tailnet

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"strings"
	"sync"

	"tailscale.com/client/tailscale/apitype"
	"tailscale.com/envknob"
	"tailscale.com/tsnet"
)

// Options configures a Node.
type Options struct {
	// StateDir holds the node's state. Created by Start.
	StateDir string
	Hostname string
	// AuthKey registers the node on first start. A secret: never logged.
	AuthKey string
	// ControlURL is the coordination server, for a self-hosted one. Empty
	// means Tailscale's own.
	ControlURL string
	// LogUpload lets the node upload its logs to Tailscale's log service.
	// Off unless the operator opts in.
	LogUpload bool
	Logger    *slog.Logger
}

// credentialEnv are the variables tsnet falls back to for credentials. They
// are cleared so that Options.AuthKey is the only source: a stray variable
// in the container environment must not register or change the node.
var credentialEnv = []string{
	"TS_AUTHKEY", "TS_AUTH_KEY", "TS_CONTROL_URL", "TS_CLIENT_SECRET", "TS_CLIENT_ID", "TS_ID_TOKEN", "TS_AUDIENCE",
}

// prepareEnv sets the process-wide knobs tsnet reads from the environment.
// It runs before the node starts.
func prepareEnv(logUpload bool) {
	if !logUpload {
		envknob.SetNoLogsNoSupport()
	}
	for _, k := range credentialEnv {
		_ = os.Unsetenv(k)
	}
}

// Node is a Tailscale node of this process.
type Node struct {
	srv *tsnet.Server
	log *slog.Logger

	mu    sync.Mutex
	hosts []string
}

// New prepares a node. It creates the state directory but does not contact
// the network: that happens in Up.
func New(o Options) (*Node, error) {
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	if err := os.MkdirAll(o.StateDir, 0o700); err != nil {
		return nil, fmt.Errorf("tailnet: state directory: %w", err)
	}
	prepareEnv(o.LogUpload)
	log := o.Logger
	return &Node{
		log: log,
		srv: &tsnet.Server{
			Dir:        o.StateDir,
			Hostname:   o.Hostname,
			AuthKey:    o.AuthKey,
			ControlURL: o.ControlURL,
			// The backend log is very verbose and is discarded (Logf nil). The
			// user log carries status messages and the login URL, never the
			// auth key.
			UserLogf: func(format string, args ...any) {
				log.Info("tailscale: " + strings.TrimSpace(fmt.Sprintf(format, args...)))
			},
		},
	}, nil
}

// Up connects the node to the tailnet and blocks until it is ready or ctx
// ends. Without an auth key and without stored state it waits for an
// interactive login whose URL is logged.
func (n *Node) Up(ctx context.Context) error {
	st, err := n.srv.Up(ctx)
	if err != nil {
		return err
	}
	var hosts []string
	if n.srv.Hostname != "" {
		hosts = append(hosts, n.srv.Hostname)
	}
	if st.Self != nil {
		if st.Self.HostName != "" {
			hosts = append(hosts, st.Self.HostName)
		}
		if st.Self.DNSName != "" {
			hosts = append(hosts, strings.TrimSuffix(st.Self.DNSName, "."))
		}
	}
	for _, ip := range st.TailscaleIPs {
		hosts = append(hosts, ip.String())
	}
	n.mu.Lock()
	n.hosts = hosts
	n.mu.Unlock()
	return nil
}

// Hosts lists the names and addresses clients reach the node by: its
// hostname, MagicDNS name and tailnet IPs. It is empty before Up returns.
func (n *Node) Hosts() []string {
	n.mu.Lock()
	defer n.mu.Unlock()
	return append([]string(nil), n.hosts...)
}

// Listen returns the tailnet listener: HTTPS on :443 with the node's
// certificate. When certificates are not available (HTTPS not enabled for
// the tailnet) it falls back to plain HTTP on :80 of the tailnet and reports
// secure=false. Call Up first.
func (n *Node) Listen() (ln net.Listener, secure bool, err error) {
	ln, err = n.srv.ListenTLS("tcp", ":443")
	if err == nil {
		return ln, true, nil
	}
	n.log.Warn("tailscale: HTTPS is not available, serving plain HTTP on the tailnet (:80)", "err", err)
	ln, err2 := n.srv.Listen("tcp", ":80")
	if err2 != nil {
		return nil, false, errors.Join(err, err2)
	}
	return ln, false, nil
}

// ListenFunnel returns a listener reachable from the internet only, on
// :443, through Tailscale Funnel. It never listens on the tailnet, so it
// does not clash with Listen. Call Up first.
func (n *Node) ListenFunnel() (net.Listener, error) {
	return n.srv.ListenFunnel("tcp", ":443", tsnet.FunnelOnly())
}

// WhoIs resolves a tailnet peer address to its login name and tags. A node
// owned by a user yields a login and no tags. A tagged node yields its tags
// and no login: Tailscale reports a shared placeholder login for those, which
// must never match a mapping.
func (n *Node) WhoIs(ctx context.Context, remoteAddr string) (string, []string, error) {
	lc, err := n.srv.LocalClient()
	if err != nil {
		return "", nil, err
	}
	res, err := lc.WhoIs(ctx, remoteAddr)
	if err != nil {
		return "", nil, err
	}
	return identityOf(res)
}

// identityOf decides which identity a WhoIs answer stands for.
//
//   - A tagged node is identified by its tags only. Tailscale reports a shared
//     placeholder login for those, which must never match a mapping. Tags of
//     a node shared in from another tailnet (Sharer set) are that tailnet's
//     own and mean nothing here: such a node gets no identity.
//   - A node owned by a user is identified by the owner's login name.
//   - An answer without node or profile is an error.
func identityOf(res *apitype.WhoIsResponse) (login string, tags []string, err error) {
	if res == nil || res.Node == nil {
		return "", nil, errors.New("tailnet: no node in the answer")
	}
	if res.Node.IsTagged() {
		if res.Node.Sharer != 0 {
			return "", nil, nil
		}
		return "", append([]string(nil), res.Node.Tags...), nil
	}
	if res.UserProfile == nil {
		return "", nil, errors.New("tailnet: peer has no user profile")
	}
	return res.UserProfile.LoginName, nil, nil
}

// Close stops the node.
func (n *Node) Close() error { return n.srv.Close() }
