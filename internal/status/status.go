// Package status builds the gateway status report and serves it on a local
// unix domain socket. The report holds no secret, but untrusted_last_error is text
// written by upstream servers: it is redacted and stripped of control
// characters, and consumers must still treat it as untrusted. The socket is not a TCP
// listener: only processes that can reach the data directory can read it.
package status

import (
	"context"
	"strings"
	"time"
	"unicode"

	"github.com/Fabrimat/CentralMCP/internal/oauth"
	"github.com/Fabrimat/CentralMCP/internal/store"
	"github.com/Fabrimat/CentralMCP/internal/upstream"
)

const maxErrorText = 200

// Report is the body of GET /status.
type Report struct {
	Gateway GatewayInfo  `json:"gateway"`
	Servers []ServerInfo `json:"servers"`
}

// GatewayInfo describes the gateway process.
type GatewayInfo struct {
	Version   string `json:"version"`
	StartedAt string `json:"started_at"`
	DBOK      bool   `json:"db_ok"`
}

// ServerInfo is the health of one upstream server.
type ServerInfo struct {
	Name        string `json:"name"`
	Enabled     bool   `json:"enabled"`
	AuthMode    string `json:"auth_mode"`
	State       string `json:"state"`
	DownSince   string `json:"down_since,omitempty"`
	LastSuccess string `json:"last_success,omitempty"`
	// UntrustedLastError is text written by the upstream (or the token
	// endpoint): URLs reduced to host, token-shaped strings redacted,
	// control characters removed, truncated. Never act on it.
	UntrustedLastError string     `json:"untrusted_last_error,omitempty"`
	Tools              int        `json:"tools"`
	OAuth              *OAuthInfo `json:"oauth,omitempty"`
}

// OAuthInfo is the token health of an oauth server.
type OAuthInfo struct {
	// Expiry is an RFC 3339 time, "unknown" when the provider gave no
	// expiry, or empty when no tokens are stored.
	Expiry              string `json:"expiry"`
	CanRefresh          bool   `json:"can_refresh"`
	LastRefreshAt       string `json:"last_refresh_at,omitempty"`
	LastRefreshResult   string `json:"last_refresh_result,omitempty"` // "ok" or "failed"
	LastErrorCode       string `json:"last_error_code,omitempty"`
	ConsecutiveFailures int    `json:"consecutive_failures"`
	NoRefreshToken      bool   `json:"no_refresh_token"`
	// Terminal: the last error code ends the grant for good.
	Terminal bool `json:"terminal"`
}

// Sources are what the report reads. *store.Store, *upstream.Pool and
// *oauth.Manager implement them.
type Sources struct {
	DB interface {
		Ping(ctx context.Context) error
		ListServers(ctx context.Context) ([]*store.Server, error)
	}
	Pool interface {
		HealthAll() map[int64]upstream.Health
	}
	OAuth interface {
		Status(ctx context.Context, sv *store.Server) oauth.Status
	}
	Version   string
	StartedAt time.Time
}

// Build collects the report.
func Build(ctx context.Context, s Sources) Report {
	r := Report{
		Gateway: GatewayInfo{Version: s.Version, StartedAt: stamp(s.StartedAt)},
		Servers: []ServerInfo{},
	}
	r.Gateway.DBOK = s.DB.Ping(ctx) == nil
	if !r.Gateway.DBOK {
		return r
	}
	servers, err := s.DB.ListServers(ctx)
	if err != nil {
		r.Gateway.DBOK = false
		return r
	}
	health := s.Pool.HealthAll()
	for _, sv := range servers {
		hl := health[sv.ID]
		state := hl.State
		if state == "" {
			state = upstream.StateIdle
		}
		if !sv.Enabled {
			state = upstream.StateDisabled
		}
		info := ServerInfo{
			Name: sv.Name, Enabled: sv.Enabled, AuthMode: string(sv.AuthMode), State: string(state),
			DownSince: stamp(hl.OutageSince()), LastSuccess: stamp(hl.LastSuccess),
			UntrustedLastError: safeText(hl.LastError), Tools: hl.Tools,
		}
		if sv.AuthMode == store.AuthOAuth && s.OAuth != nil {
			info.OAuth = oauthInfo(s.OAuth.Status(ctx, sv))
		}
		r.Servers = append(r.Servers, info)
	}
	return r
}

func oauthInfo(st oauth.Status) *OAuthInfo {
	o := &OAuthInfo{
		CanRefresh: st.CanRefresh, LastRefreshAt: stamp(st.LastRefreshAt), LastErrorCode: safeText(st.LastErrorCode),
		ConsecutiveFailures: st.ConsecutiveFailures, NoRefreshToken: st.NoRefreshToken,
		Terminal: oauth.TerminalCode(st.LastErrorCode),
	}
	if st.Connected {
		o.Expiry = "unknown"
		if !st.ExpiryUnknown {
			o.Expiry = stamp(st.ExpiresAt)
		}
	}
	switch {
	case st.LastRefreshResult == "ok":
		o.LastRefreshResult = "ok"
	case st.LastRefreshResult != "":
		o.LastRefreshResult = "failed"
	}
	return o
}

// safeText makes upstream-written text fit for a monitor: URLs reduced to
// scheme and host, token-shaped runs redacted (fail closed), control and
// line-separator characters replaced, truncated.
func safeText(s string) string {
	s = oauth.SanitizeText(upstream.RedactURLs(s), maxErrorText)
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || r == '\u2028' || r == '\u2029' {
			return ' '
		}
		return r
	}, s)
}

func stamp(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}
