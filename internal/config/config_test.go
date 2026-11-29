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
