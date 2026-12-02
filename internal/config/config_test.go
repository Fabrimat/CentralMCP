package config

import (
	"encoding/base64"
	"strings"
	"testing"
	"time"
)

func env(values map[string]string) func(string) string {
	return func(k string) string { return values[k] }
}

var validKey = base64.StdEncoding.EncodeToString(make([]byte, 32))

func TestLoadDefaults(t *testing.T) {
	cfg, err := load(env(map[string]string{
		"CENTRALMCP_SECRET_KEY":     validKey,
		"CENTRALMCP_ADMIN_PASSWORD": "pw",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Addr != ":8080" || cfg.DataDir != "/data" {
		t.Fatalf("unexpected defaults: %+v", cfg)
	}
	if got := cfg.OAuthRedirectURI(); got != "http://localhost:8080/oauth/callback" {
		t.Fatalf("redirect URI = %q", got)
	}
}

func TestLoadOAuthCIMD(t *testing.T) {
	base := map[string]string{"CENTRALMCP_SECRET_KEY": validKey, "CENTRALMCP_ADMIN_PASSWORD": "pw"}
	with := func(v string) map[string]string {
		m := map[string]string{"CENTRALMCP_OAUTH_CIMD": v}
		for k, x := range base {
			m[k] = x
		}
		return m
	}
	for v, want := range map[string]bool{"": false, "false": false, "true": true, "1": true} {
		cfg, err := load(env(with(v)))
		if err != nil || cfg.OAuthCIMD != want {
			t.Errorf("CENTRALMCP_OAUTH_CIMD=%q: %v, %v", v, cfg, err)
		}
	}
	if _, err := load(env(with("maybe"))); err == nil || !strings.Contains(err.Error(), "CENTRALMCP_OAUTH_CIMD") {
		t.Errorf("invalid value: %v", err)
	}
}

func TestLoadAdminMCP(t *testing.T) {
	with := func(v string) map[string]string {
		return map[string]string{"CENTRALMCP_ADMIN_MCP": v, "CENTRALMCP_SECRET_KEY": validKey, "CENTRALMCP_ADMIN_PASSWORD": "pw"}
	}
	for v, want := range map[string]bool{"": false, "false": false, "true": true} {
		cfg, err := load(env(with(v)))
		if err != nil || cfg.AdminMCP != want {
			t.Errorf("CENTRALMCP_ADMIN_MCP=%q: %v, %v", v, cfg, err)
		}
	}
	if _, err := load(env(with("maybe"))); err == nil || !strings.Contains(err.Error(), "CENTRALMCP_ADMIN_MCP") {
		t.Errorf("invalid value: %v", err)
	}
}

func TestLoadTrimsPublicURL(t *testing.T) {
	cfg, err := load(env(map[string]string{
		"CENTRALMCP_PUBLIC_URL":     "https://mcp.example.test/",
		"CENTRALMCP_SECRET_KEY":     validKey,
		"CENTRALMCP_ADMIN_PASSWORD": "pw",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.OAuthRedirectURI(); got != "https://mcp.example.test/oauth/callback" {
		t.Fatalf("redirect URI = %q", got)
	}
}

func TestLoadReportsEveryProblem(t *testing.T) {
	_, err := load(env(map[string]string{
		"CENTRALMCP_PUBLIC_URL": "ftp://nope",
		"CENTRALMCP_SECRET_KEY": "c2hvcnQ=",
	}))
	if err == nil {
		t.Fatal("expected error")
	}
	for _, want := range []string{"CENTRALMCP_PUBLIC_URL", "CENTRALMCP_SECRET_KEY", "CENTRALMCP_ADMIN_PASSWORD"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not mention %s", err, want)
		}
	}
}

func base() map[string]string {
	return map[string]string{"CENTRALMCP_SECRET_KEY": validKey, "CENTRALMCP_ADMIN_PASSWORD": "pw"}
}

func TestLoadObservabilityDefaults(t *testing.T) {
	cfg, err := load(env(base()))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.LazyConnect || cfg.WebhookURL != "" || cfg.WebhookAfter != 5*time.Minute {
		t.Fatalf("defaults = %+v", cfg)
	}
}

func TestLoadObservabilityValues(t *testing.T) {
	v := base()
	v["CENTRALMCP_LAZY_CONNECT"] = "true"
	v["CENTRALMCP_WEBHOOK_URL"] = "http://10.0.0.5:9000/hook?token=abc"
	v["CENTRALMCP_WEBHOOK_AFTER"] = "90s"
	cfg, err := load(env(v))
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.LazyConnect || cfg.WebhookURL != v["CENTRALMCP_WEBHOOK_URL"] || cfg.WebhookAfter != 90*time.Second {
		t.Fatalf("cfg = %+v", cfg)
	}
}

func TestLoadRejectsBadObservabilitySettingsWithoutEchoingTheWebhook(t *testing.T) {
	for name, v := range map[string]map[string]string{
		"lazy":    {"CENTRALMCP_LAZY_CONNECT": "maybe"},
		"after":   {"CENTRALMCP_WEBHOOK_AFTER": "soon"},
		"after 0": {"CENTRALMCP_WEBHOOK_AFTER": "0s"},
		"scheme":  {"CENTRALMCP_WEBHOOK_URL": "ftp://secret-host/token123"},
		"no host": {"CENTRALMCP_WEBHOOK_URL": "https:///token123"},
		"garbage": {"CENTRALMCP_WEBHOOK_URL": "://token123"},
	} {
		all := base()
		for k, x := range v {
			all[k] = x
		}
		_, err := load(env(all))
		if err == nil {
			t.Errorf("%s: expected an error", name)
			continue
		}
		if strings.Contains(err.Error(), "token123") || strings.Contains(err.Error(), "secret-host") {
			t.Errorf("%s: error echoes the webhook URL: %v", name, err)
		}
	}
}

func tsEnv(extra map[string]string) func(string) string {
	m := map[string]string{"CENTRALMCP_SECRET_KEY": validKey, "CENTRALMCP_ADMIN_PASSWORD": "pw"}
	for k, v := range extra {
		m[k] = v
	}
	return env(m)
}

func TestLoadTailscaleDefaults(t *testing.T) {
	cfg, err := load(tsEnv(nil))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.TSLogUpload {
		t.Fatal("log upload must default to off")
	}
	if cfg.TSEnable || cfg.TSFunnel || cfg.TSAuthKey != "" || cfg.TSHostname != "centralmcp" {
		t.Fatalf("tailscale defaults: %+v", cfg)
	}
	if got := cfg.TSStateDir(); got != "/data/tsnet" {
		t.Fatalf("state dir = %q", got)
	}
}

func TestLoadTailscale(t *testing.T) {
	cfg, err := load(tsEnv(map[string]string{
		"CENTRALMCP_TS_ENABLE":   "true",
		"CENTRALMCP_TS_HOSTNAME": "gw-1",
		"CENTRALMCP_TS_AUTHKEY":  "tskey-auth-secret",
		"CENTRALMCP_TS_FUNNEL":   "true",
		"CENTRALMCP_DATA_DIR":    "/var/lib/c",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.TSEnable || !cfg.TSFunnel || cfg.TSHostname != "gw-1" || cfg.TSAuthKey != "tskey-auth-secret" {
		t.Fatalf("tailscale config: %+v", cfg)
	}
	if got := cfg.TSStateDir(); got != "/var/lib/c/tsnet" {
		t.Fatalf("state dir = %q", got)
	}
}

func TestLoadTailscaleErrorsNeverShowTheAuthKey(t *testing.T) {
	const secret = "tskey-auth-very-secret"
	for name, extra := range map[string]map[string]string{
		"bad enable":      {"CENTRALMCP_TS_ENABLE": "maybe", "CENTRALMCP_TS_AUTHKEY": secret},
		"bad funnel":      {"CENTRALMCP_TS_ENABLE": "true", "CENTRALMCP_TS_FUNNEL": "x", "CENTRALMCP_TS_AUTHKEY": secret},
		"funnel alone":    {"CENTRALMCP_TS_FUNNEL": "true", "CENTRALMCP_TS_AUTHKEY": secret},
		"bad hostname":    {"CENTRALMCP_TS_ENABLE": "true", "CENTRALMCP_TS_HOSTNAME": "not a host", "CENTRALMCP_TS_AUTHKEY": secret},
		"bad key and url": {"CENTRALMCP_PUBLIC_URL": "nope", "CENTRALMCP_TS_AUTHKEY": secret},
	} {
		_, err := load(tsEnv(extra))
		if err == nil {
			t.Errorf("%s: no error", name)
			continue
		}
		if strings.Contains(err.Error(), secret) {
			t.Errorf("%s: the error shows the auth key: %v", name, err)
		}
	}
}

func TestLoadTailscaleLogUpload(t *testing.T) {
	for v, want := range map[string]bool{"": false, "false": false, "true": true} {
		cfg, err := load(tsEnv(map[string]string{"CENTRALMCP_TS_LOG_UPLOAD": v}))
		if err != nil || cfg.TSLogUpload != want {
			t.Errorf("CENTRALMCP_TS_LOG_UPLOAD=%q: %v, %v", v, cfg, err)
		}
	}
	if _, err := load(tsEnv(map[string]string{"CENTRALMCP_TS_LOG_UPLOAD": "maybe"})); err == nil || !strings.Contains(err.Error(), "CENTRALMCP_TS_LOG_UPLOAD") {
		t.Errorf("invalid value: %v", err)
	}
}

func TestLoadTailscaleControlURL(t *testing.T) {
	cfg, err := load(tsEnv(nil))
	if err != nil || cfg.TSControlURL != "" {
		t.Fatalf("default: %q, %v", cfg.TSControlURL, err)
	}
	cfg, err = load(tsEnv(map[string]string{"CENTRALMCP_TS_CONTROL_URL": "https://control.example.com"}))
	if err != nil || cfg.TSControlURL != "https://control.example.com" {
		t.Fatalf("set: %q, %v", cfg.TSControlURL, err)
	}
	if _, err := load(tsEnv(map[string]string{"CENTRALMCP_TS_CONTROL_URL": "control.example.com"})); err == nil {
		t.Fatal("relative URL accepted")
	}
}

// A public URL that breaks OAuth redirects is warned about, not refused:
// a gateway without OAuth servers works with it and must keep starting.
func TestLoadPublicURLShape(t *testing.T) {
	for raw, warn := range map[string]string{
		"https://mcp.example.test":              "",
		"https://mcp.example.test/gw":           "",
		"https://mcp.example.test/?a=b":         "query or a fragment",
		"https://mcp.example.test/?":            "query or a fragment",
		"https://mcp.example.test/#top":         "query or a fragment",
		"https://user:hunter2@mcp.example.test": "user name or password",
	} {
		cfg, err := load(env(map[string]string{"CENTRALMCP_PUBLIC_URL": raw, "CENTRALMCP_SECRET_KEY": validKey, "CENTRALMCP_ADMIN_PASSWORD": "pw"}))
		if err != nil {
			t.Fatalf("%q refused: %v", raw, err)
		}
		got := strings.Join(cfg.Warnings, "\n")
		if (warn == "") != (got == "") || !strings.Contains(got, warn) {
			t.Errorf("%q: warnings %q, want %q", raw, got, warn)
		}
		if strings.Contains(got, "hunter2") {
			t.Errorf("a warning shows the password: %q", got)
		}
		if cfg.PublicURL.User != nil || strings.Contains(cfg.OAuthRedirectURI(), "hunter2") {
			t.Errorf("%q: user info kept in %q", raw, cfg.PublicURL)
		}
	}
}

func TestLoadTrimsTheSecretKey(t *testing.T) {
	cfg, err := load(env(map[string]string{"CENTRALMCP_SECRET_KEY": validKey + "\n", "CENTRALMCP_ADMIN_PASSWORD": "pw"}))
	if err != nil || len(cfg.SecretKey) != 32 {
		t.Fatalf("key with a trailing newline: %v", err)
	}
	if _, err := load(env(map[string]string{"CENTRALMCP_SECRET_KEY": " \n", "CENTRALMCP_ADMIN_PASSWORD": "pw"})); err == nil || !strings.Contains(err.Error(), "is required") {
		t.Fatalf("blank key: %v", err)
	}
}

func TestLoadWarnings(t *testing.T) {
	base := func(extra map[string]string) map[string]string {
		m := map[string]string{"CENTRALMCP_SECRET_KEY": validKey, "CENTRALMCP_ADMIN_PASSWORD": "pw"}
		for k, v := range extra {
			m[k] = v
		}
		return m
	}
	for name, tc := range map[string]struct {
		env  map[string]string
		want []string
	}{
		"none":          {base(nil), nil},
		"cimd on https": {base(map[string]string{"CENTRALMCP_OAUTH_CIMD": "true", "CENTRALMCP_PUBLIC_URL": "https://x.test"}), nil},
		"cimd on http":  {base(map[string]string{"CENTRALMCP_OAUTH_CIMD": "true"}), []string{"CENTRALMCP_OAUTH_CIMD is ignored"}},
		"ts settings without ts": {base(map[string]string{"CENTRALMCP_TS_AUTHKEY": "tskey-secret-1", "CENTRALMCP_TS_HOSTNAME": "gw"}),
			[]string{"CENTRALMCP_TS_HOSTNAME, CENTRALMCP_TS_AUTHKEY ignored"}},
		"ts settings with ts": {base(map[string]string{"CENTRALMCP_TS_ENABLE": "true", "CENTRALMCP_TS_HOSTNAME": "gw"}), nil},
	} {
		cfg, err := load(env(tc.env))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if len(cfg.Warnings) != len(tc.want) {
			t.Fatalf("%s: warnings = %q", name, cfg.Warnings)
		}
		for i, w := range tc.want {
			if !strings.HasPrefix(cfg.Warnings[i], w) {
				t.Errorf("%s: warning %q, want prefix %q", name, cfg.Warnings[i], w)
			}
			if strings.Contains(cfg.Warnings[i], "tskey-secret-1") {
				t.Errorf("%s: a warning shows a value", name)
			}
		}
	}
}
