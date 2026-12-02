package config

import "testing"

func TestLoadCallLog(t *testing.T) {
	base := map[string]string{"CENTRALMCP_SECRET_KEY": validKey, "CENTRALMCP_ADMIN_PASSWORD": "pw"}
	cfg, err := load(env(base))
	if err != nil || cfg.CallLog || cfg.CallLogDays != 30 {
		t.Fatalf("default: %+v %v", cfg, err)
	}
	base["CENTRALMCP_CALL_LOG"] = "true"
	base["CENTRALMCP_CALL_LOG_DAYS"] = "7"
	if cfg, err = load(env(base)); err != nil || !cfg.CallLog || cfg.CallLogDays != 7 {
		t.Fatalf("on: %+v %v", cfg, err)
	}
	for _, bad := range []string{"0", "-1", "x", "4000"} {
		base["CENTRALMCP_CALL_LOG_DAYS"] = bad
		if _, err := load(env(base)); err == nil {
			t.Errorf("days %q accepted", bad)
		}
	}
}
