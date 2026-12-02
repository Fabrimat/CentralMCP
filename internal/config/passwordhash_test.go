package config

import (
	"strings"
	"testing"

	"golang.org/x/crypto/bcrypt"
)

func TestAdminPasswordHash(t *testing.T) {
	h, err := HashPassword("correct horse")
	if err != nil {
		t.Fatal(err)
	}
	if !PasswordMatchesHash("correct horse", h) || PasswordMatchesHash("wrong", h) || PasswordMatchesHash(strings.Repeat("x", 80), h) {
		t.Fatal("hash check")
	}
	if c, _ := bcrypt.Cost([]byte(h)); c != PasswordHashCost {
		t.Fatalf("cost = %d", c)
	}
	low, _ := bcrypt.GenerateFromPassword([]byte("pw"), 4)
	for name, tc := range map[string]struct {
		vars map[string]string
		want string // "" means it loads
	}{
		"plain only":   {map[string]string{"CENTRALMCP_ADMIN_PASSWORD": "pw"}, ""},
		"hash only":    {map[string]string{"CENTRALMCP_ADMIN_PASSWORD_HASH": " " + h + "\n"}, ""},
		"both":         {map[string]string{"CENTRALMCP_ADMIN_PASSWORD": "pw", "CENTRALMCP_ADMIN_PASSWORD_HASH": h}, "not both"},
		"neither":      {map[string]string{}, "is required"},
		"not bcrypt":   {map[string]string{"CENTRALMCP_ADMIN_PASSWORD_HASH": "sha256:abc"}, "must be a bcrypt hash"},
		"broken":       {map[string]string{"CENTRALMCP_ADMIN_PASSWORD_HASH": "$2b$12$short"}, "not a valid bcrypt hash"},
		"cost too low": {map[string]string{"CENTRALMCP_ADMIN_PASSWORD_HASH": string(low)}, "cost is too low"},
	} {
		tc.vars["CENTRALMCP_SECRET_KEY"] = validKey
		cfg, err := load(env(tc.vars))
		switch {
		case tc.want == "" && err != nil:
			t.Errorf("%s: %v", name, err)
		case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
			t.Errorf("%s: err = %v, want %q", name, err, tc.want)
		case err != nil && strings.Contains(err.Error(), h):
			t.Errorf("%s: the hash is in the message", name)
		case name == "hash only" && cfg.AdminPasswordHash != h:
			t.Errorf("hash not trimmed: %q", cfg.AdminPasswordHash)
		}
	}
	if _, err := HashPassword(strings.Repeat("x", 73)); err == nil {
		t.Fatal("a password over 72 bytes was hashed")
	}
	if _, err := HashPassword(""); err == nil {
		t.Fatal("an empty password was hashed")
	}
}

func TestOAuthAllowPrivate(t *testing.T) {
	for v, want := range map[string]bool{"": false, "false": false, "true": true} {
		cfg, err := load(env(map[string]string{"CENTRALMCP_SECRET_KEY": validKey, "CENTRALMCP_ADMIN_PASSWORD": "pw", "CENTRALMCP_OAUTH_ALLOW_PRIVATE": v}))
		if err != nil || cfg.OAuthAllowPrivate != want {
			t.Errorf("%q: %v %v", v, cfg, err)
		}
	}
	if _, err := load(env(map[string]string{"CENTRALMCP_SECRET_KEY": validKey, "CENTRALMCP_ADMIN_PASSWORD": "pw", "CENTRALMCP_OAUTH_ALLOW_PRIVATE": "lan"})); err == nil {
		t.Fatal("an invalid value was accepted")
	}
}
