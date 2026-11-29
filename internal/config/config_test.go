package config

import (
	"encoding/base64"
	"strings"
	"testing"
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
