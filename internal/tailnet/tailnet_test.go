package tailnet

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"tailscale.com/client/tailscale/apitype"
	"tailscale.com/tailcfg"

	"tailscale.com/envknob"
)

// New only prepares the node: it does not touch the network.
func TestNewDisablesLogUploadAndIgnoresEnvironmentCredentials(t *testing.T) {
	t.Setenv("TS_AUTHKEY", "tskey-from-env")
	t.Setenv("TS_CLIENT_SECRET", "secret-from-env")
	t.Setenv("TS_CONTROL_URL", "https://control.invalid")
	dir := filepath.Join(t.TempDir(), "tsnet")
	n, err := New(Options{StateDir: dir, Hostname: "x", AuthKey: "explicit", ControlURL: "https://control.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if n.srv.AuthKey != "explicit" {
		t.Error("the explicit auth key was not used")
	}
	if n.srv.ControlURL != "https://control.example.com" {
		t.Errorf("ControlURL = %q", n.srv.ControlURL)
	}
	for _, k := range credentialEnv {
		if v := os.Getenv(k); v != "" {
			t.Errorf("%s still set", k)
		}
	}
	if !envknob.NoLogsNoSupport() {
		t.Error("log upload is not disabled by default")
	}
	if st, err := os.Stat(dir); err != nil || !st.IsDir() {
		t.Errorf("state dir: %v", err)
	}
}

func TestIdentityOf(t *testing.T) {
	user := &tailcfg.UserProfile{LoginName: "alice@example.com"}
	placeholder := &tailcfg.UserProfile{LoginName: "tagged-devices"}
	for _, tt := range []struct {
		name      string
		res       *apitype.WhoIsResponse
		login     string
		tags      []string
		wantError bool
	}{
		{"user node", &apitype.WhoIsResponse{Node: &tailcfg.Node{}, UserProfile: user}, "alice@example.com", nil, false},
		{"tagged node", &apitype.WhoIsResponse{Node: &tailcfg.Node{Tags: []string{"tag:example", "tag:b"}}, UserProfile: placeholder}, "", []string{"tag:example", "tag:b"}, false},
		{"tagged node, no profile", &apitype.WhoIsResponse{Node: &tailcfg.Node{Tags: []string{"tag:example"}}}, "", []string{"tag:example"}, false},
		{"tagged node shared in", &apitype.WhoIsResponse{Node: &tailcfg.Node{Tags: []string{"tag:example"}, Sharer: 7}, UserProfile: placeholder}, "", nil, false},
		{"user node shared in", &apitype.WhoIsResponse{Node: &tailcfg.Node{Sharer: 7}, UserProfile: user}, "alice@example.com", nil, false},
		{"nil response", nil, "", nil, true},
		{"nil node", &apitype.WhoIsResponse{UserProfile: user}, "", nil, true},
		{"nil profile", &apitype.WhoIsResponse{Node: &tailcfg.Node{}}, "", nil, true},
	} {
		login, tags, err := identityOf(tt.res)
		if (err != nil) != tt.wantError || login != tt.login || !slices.Equal(tags, tt.tags) {
			t.Errorf("%s: %q %v %v, want %q %v (error %v)", tt.name, login, tags, err, tt.login, tt.tags, tt.wantError)
		}
	}
}
