package tailnet

import (
	"os"
	"path/filepath"
	"testing"

	"tailscale.com/envknob"
)

// New only prepares the node: it does not touch the network.
func TestNewDisablesLogUploadAndIgnoresEnvironmentCredentials(t *testing.T) {
	t.Setenv("TS_AUTHKEY", "tskey-from-env")
	t.Setenv("TS_CLIENT_SECRET", "secret-from-env")
	dir := filepath.Join(t.TempDir(), "tsnet")
	n, err := New(Options{StateDir: dir, Hostname: "x", AuthKey: "explicit"})
	if err != nil {
		t.Fatal(err)
	}
	if n.srv.AuthKey != "explicit" {
		t.Error("the explicit auth key was not used")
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
