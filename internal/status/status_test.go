package status

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Fabrimat/CentralMCP/internal/oauth"
	"github.com/Fabrimat/CentralMCP/internal/store"
	"github.com/Fabrimat/CentralMCP/internal/upstream"
)

type fakeDB struct {
	pingErr error
	servers []*store.Server
}

func (f fakeDB) Ping(context.Context) error { return f.pingErr }
func (f fakeDB) ListServers(context.Context) ([]*store.Server, error) {
	return f.servers, nil
}

type fakePool map[int64]upstream.Health

func (f fakePool) HealthAll() map[int64]upstream.Health { return f }

type fakeOAuth map[int64]oauth.Status

func (f fakeOAuth) Status(_ context.Context, sv *store.Server) oauth.Status { return f[sv.ID] }

const (
	secBearer = "SECRET-BEARER-MARKER"
	secHeader = "SECRET-HEADER-MARKER"
	secClient = "SECRET-CLIENT-MARKER"
	secToken  = "SECRET-TOKEN-MARKER"
)

func fixture() Sources {
	now := time.Now()
	return Sources{
		DB: fakeDB{servers: []*store.Server{
			{ID: 1, Name: "static", Enabled: true, AuthMode: store.AuthStatic, URL: "https://x.example/mcp?key=" + secToken,
				StaticBearer: secBearer, StaticHeaders: map[string]string{"X-Key": secHeader}},
			{ID: 2, Name: "oauthy", Enabled: true, AuthMode: store.AuthOAuth, OAuthClientSecret: secClient},
		}},
		Pool: fakePool{
			1: {State: upstream.StateDown, LastError: "dial https://x.example/mcp?key=" + secToken + " failed", DownSince: now.Add(-time.Hour), Tools: 3},
			2: {State: upstream.StateOK, LastSuccess: now, Tools: 5},
		},
		OAuth: fakeOAuth{2: {
			Connected: true, ExpiresAt: now.Add(time.Hour), CanRefresh: true, GrantedScope: secToken,
			LastRefreshAt: now, LastRefreshResult: "refresh failed: " + secToken, LastErrorCode: "http_401", ConsecutiveFailures: 2,
		}},
		Version: "test", StartedAt: now,
	}
}

func TestReportHoldsNoSecretsAndHasOAuthFields(t *testing.T) {
	r := Build(context.Background(), fixture())
	raw, _ := json.Marshal(r)
	for _, m := range []string{secBearer, secHeader, secClient, secToken} {
		if strings.Contains(string(raw), m) {
			t.Errorf("report contains %s: %s", m, raw)
		}
	}
	if !r.Gateway.DBOK || r.Gateway.Version != "test" || len(r.Servers) != 2 {
		t.Fatalf("report = %+v", r)
	}
	o := r.Servers[1].OAuth
	if o == nil || o.Expiry == "" || o.Expiry == "unknown" || !o.CanRefresh || o.LastRefreshResult != "failed" ||
		o.LastErrorCode != "http_401" || o.ConsecutiveFailures != 2 || o.NoRefreshToken {
		t.Fatalf("oauth = %+v", o)
	}
	if r.Servers[0].OAuth != nil || r.Servers[0].State != "down" || r.Servers[0].DownSince == "" {
		t.Fatalf("static server = %+v", r.Servers[0])
	}
	for _, f := range []string{"expiry", "can_refresh", "last_refresh_at", "last_refresh_result", "last_error_code", "consecutive_failures", "no_refresh_token"} {
		if !strings.Contains(string(raw), `"`+f+`"`) {
			t.Errorf("missing field %s", f)
		}
	}
}

func TestLastErrorIsTruncated(t *testing.T) {
	src := fixture()
	src.Pool = fakePool{1: {State: upstream.StateDown, LastError: strings.Repeat("e", 5000)}}
	r := Build(context.Background(), src)
	if n := len(r.Servers[0].UntrustedLastError); n > maxErrorText+3 {
		t.Fatalf("last_error is %d bytes", n)
	}
}

func TestLastErrorIsSanitized(t *testing.T) {
	const tok = "ghp_abcdefghijklmnopqrstuvwxyz0123456789"
	src := fixture()
	src.Pool = fakePool{1: {State: upstream.StateDown, DownSince: time.Now().Add(-time.Hour),
		LastError: "bad token " + tok + "\x1b[31m red\nINJECT\u2028x\u0085y"}}
	r := Build(context.Background(), src)
	raw, _ := json.Marshal(r)
	for _, bad := range []string{tok, "\\u001b", "\\n", "\\u2028", "\\u0085"} {
		if strings.Contains(string(raw), bad) {
			t.Errorf("report still contains %q: %s", bad, raw)
		}
	}
	if !strings.Contains(r.Servers[0].UntrustedLastError, "[redacted]") {
		t.Errorf("not redacted: %q", r.Servers[0].UntrustedLastError)
	}
	for _, f := range Evaluate(r, time.Now()) {
		if strings.Contains(f.Reason, "INJECT") || strings.Contains(f.Reason, "redacted") {
			t.Errorf("upstream text in finding: %+v", f)
		}
	}
}

func TestExpiryUnknown(t *testing.T) {
	src := fixture()
	src.OAuth = fakeOAuth{2: {Connected: true, ExpiryUnknown: true}}
	if got := Build(context.Background(), src).Servers[1].OAuth.Expiry; got != "unknown" {
		t.Fatalf("expiry = %q", got)
	}
}

func TestDBDownReport(t *testing.T) {
	src := fixture()
	src.DB = fakeDB{pingErr: errors.New("locked")}
	r := Build(context.Background(), src)
	if r.Gateway.DBOK || len(r.Servers) != 0 {
		t.Fatalf("report = %+v", r)
	}
}

func shortDir(t *testing.T) string {
	t.Helper()
	d, err := os.MkdirTemp("", "cmcp")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(d) })
	return d
}

func get(t *testing.T, path, url string) (*http.Response, error) {
	t.Helper()
	c := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "unix", path)
	}}, Timeout: 3 * time.Second}
	return c.Get(url)
}

func TestSocketLifecycle(t *testing.T) {
	path := SocketPath(shortDir(t))
	srv, err := Listen(path, fixture())
	if err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode()&os.ModeSocket == 0 || fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %v", fi.Mode())
	}
	resp, err := get(t, path, "http://control/status")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	var r Report
	if resp.StatusCode != 200 || json.Unmarshal(body, &r) != nil || len(r.Servers) != 2 {
		t.Fatalf("%d %s", resp.StatusCode, body)
	}
	for _, p := range []string{"/", "/healthz", "/mcp", "/admin/"} {
		resp, err := get(t, path, "http://control"+p)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != 404 {
			t.Errorf("%s: %d", p, resp.StatusCode)
		}
	}
	if err := srv.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatalf("socket left behind: %v", err)
	}
}

func TestStaleSocketIsReplaced(t *testing.T) {
	path := SocketPath(shortDir(t))
	// A listener that is closed without unlinking leaves a stale socket.
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	ln.(*net.UnixListener).SetUnlinkOnClose(false)
	ln.Close()
	if _, err := os.Lstat(path); err != nil {
		t.Fatal("no stale socket to replace")
	}
	srv, err := Listen(path, fixture())
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	resp, err := get(t, path, "http://control/status")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatal(resp.StatusCode)
	}
}

func TestLiveSocketAndRegularFileAreNotReplaced(t *testing.T) {
	dir := shortDir(t)
	path := SocketPath(dir)
	srv, err := Listen(path, fixture())
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	if _, err := Listen(path, fixture()); err == nil {
		t.Fatal("second Listen on a live socket succeeded")
	}
	file := filepath.Join(dir, "other")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Listen(file, fixture()); err == nil {
		t.Fatal("a regular file was replaced")
	}
}

func TestEvaluateRules(t *testing.T) {
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	ago := func(d time.Duration) string { return now.Add(-d).Format(time.RFC3339) }
	in := func(d time.Duration) string { return now.Add(d).Format(time.RFC3339) }
	oa := func(o OAuthInfo) *OAuthInfo {
		if o.Expiry == "" {
			o.Expiry = in(72 * time.Hour)
		}
		return &o
	}
	tests := []struct {
		name  string
		sv    ServerInfo
		level string // expected levels joined, "" means no finding line at all
	}{
		{"ok", ServerInfo{State: "ok", Enabled: true}, "OK"},
		{"idle", ServerInfo{State: "idle", Enabled: true}, "OK"},
		{"disabled ignored", ServerInfo{State: "down", Enabled: false}, ""},
		{"disabled state ignored", ServerInfo{State: "disabled", Enabled: true}, ""},
		{"down", ServerInfo{State: "down", Enabled: true, DownSince: ago(time.Minute), UntrustedLastError: "boom"}, "FAIL"},
		{"needs_auth", ServerInfo{State: "needs_auth", Enabled: true}, "FAIL"},
		{"degraded short", ServerInfo{State: "degraded", Enabled: true, DownSince: ago(5 * time.Minute)}, "OK"},
		{"degraded long", ServerInfo{State: "degraded", Enabled: true, DownSince: ago(11 * time.Minute)}, "WARN"},
		{"oauth healthy", ServerInfo{State: "ok", Enabled: true, OAuth: oa(OAuthInfo{CanRefresh: true})}, "OK"},
		{"oauth one strike", ServerInfo{State: "ok", Enabled: true, OAuth: oa(OAuthInfo{CanRefresh: true, ConsecutiveFailures: 1, LastErrorCode: "network"})}, "WARN"},
		{"oauth two strikes", ServerInfo{State: "ok", Enabled: true, OAuth: oa(OAuthInfo{CanRefresh: true, ConsecutiveFailures: 2})}, "WARN"},
		{"oauth three strikes", ServerInfo{State: "ok", Enabled: true, OAuth: oa(OAuthInfo{CanRefresh: true, ConsecutiveFailures: 3})}, "FAIL"},
		{"oauth terminal", ServerInfo{State: "ok", Enabled: true, OAuth: oa(OAuthInfo{Terminal: true, LastErrorCode: "invalid_grant", ConsecutiveFailures: 1})}, "FAIL"},
		{"no refresh token, far expiry", ServerInfo{State: "ok", Enabled: true, OAuth: oa(OAuthInfo{NoRefreshToken: true})}, "OK"},
		{"no refresh token, near expiry", ServerInfo{State: "ok", Enabled: true, OAuth: oa(OAuthInfo{NoRefreshToken: true, Expiry: in(2 * time.Hour)})}, "WARN"},
		{"no refresh token, expired", ServerInfo{State: "ok", Enabled: true, OAuth: oa(OAuthInfo{NoRefreshToken: true, Expiry: ago(time.Hour)})}, "WARN"},
		{"near expiry but refreshable", ServerInfo{State: "ok", Enabled: true, OAuth: oa(OAuthInfo{CanRefresh: true, Expiry: in(time.Hour)})}, "OK"},
		{"expiry unknown", ServerInfo{State: "ok", Enabled: true, OAuth: oa(OAuthInfo{Expiry: "unknown"})}, "WARN"},
		{"down and strikes", ServerInfo{State: "down", Enabled: true, OAuth: oa(OAuthInfo{ConsecutiveFailures: 3})}, "FAIL,FAIL"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.sv.Name = "srv"
			fs := Evaluate(Report{Gateway: GatewayInfo{DBOK: true}, Servers: []ServerInfo{tt.sv}}, now)
			var levels []string
			for _, f := range fs {
				levels = append(levels, f.Level)
				if f.Server != "srv" || f.Reason == "" {
					t.Errorf("finding = %+v", f)
				}
			}
			if got := strings.Join(levels, ","); got != tt.level {
				t.Fatalf("levels = %q, want %q (%+v)", got, tt.level, fs)
			}
		})
	}
	fs := Evaluate(Report{Gateway: GatewayInfo{DBOK: false}}, now)
	if len(fs) != 1 || fs[0].Level != LevelFail || fs[0].Server != GatewayName {
		t.Fatalf("db down: %+v", fs)
	}
}
