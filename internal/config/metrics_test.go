package config

import (
	"strings"
	"testing"
)

func TestLoadMetrics(t *testing.T) {
	base := map[string]string{"CENTRALMCP_SECRET_KEY": validKey, "CENTRALMCP_ADMIN_PASSWORD": "pw"}
	cfg, err := load(env(base))
	if err != nil || cfg.Metrics || cfg.MetricsToken != "" {
		t.Fatalf("default: %+v %v", cfg, err)
	}
	base["CENTRALMCP_METRICS"] = "true"
	base["CENTRALMCP_METRICS_TOKEN"] = " tok-1 "
	cfg, err = load(env(base))
	if err != nil || !cfg.Metrics || cfg.MetricsToken != "tok-1" {
		t.Fatalf("on: %+v %v", cfg, err)
	}
	base["CENTRALMCP_METRICS"] = "maybe"
	if _, err := load(env(base)); err == nil || strings.Contains(err.Error(), "tok-1") {
		t.Fatalf("invalid value: %v", err)
	}
}
