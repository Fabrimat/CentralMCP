package oauth

import (
	"context"
	"crypto/rand"
	"errors"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Fabrimat/CentralMCP/internal/store"
)

func TestCheckDialAddress(t *testing.T) {
	for _, c := range []struct {
		addr          string
		guarded, priv bool // allowed by each client
	}{
		{"127.0.0.1:80", true, true},
		{"[::1]:443", true, true},
		{"93.184.216.34:443", true, true},
		{"10.0.0.5:443", false, true},
		{"192.168.1.10:8443", false, true},
		{"172.16.0.1:443", false, true},
		{"100.101.102.103:443", false, true}, // tailnet
		{"[fd7a:115c:a1e0::1]:443", false, true},
		{"[::ffff:10.0.0.5]:443", false, true},
		{"169.254.169.254:80", false, false}, // cloud metadata
		{"[fe80::1]:443", false, false},
		{"0.0.0.0:80", false, false},
		{"224.0.0.1:80", false, false},
		{"example.test:443", false, false},
	} {
		if got := checkDialAddress(c.addr, false) == nil; got != c.guarded {
			t.Errorf("guarded %s = %v", c.addr, got)
		}
		if got := checkDialAddress(c.addr, true) == nil; got != c.priv {
			t.Errorf("private %s = %v", c.addr, got)
		}
	}
	if err := checkDialAddress("10.0.0.5:443", false); err == nil || !strings.Contains(err.Error(), "allow private addresses") {
		t.Fatalf("message: %v", err)
	}
}

// countingTransport fails every request and counts them.
type countingTransport struct{ n atomic.Int32 }

func (c *countingTransport) RoundTrip(*http.Request) (*http.Response, error) {
	c.n.Add(1)
	return nil, errors.New("no network in this test")
}

// Only a server that opted in, or every server with the global switch, has
// its OAuth requests made by the client that reaches private addresses.
func TestPrivateClientOnlyWhenAllowed(t *testing.T) {
	ctx := context.Background()
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	st, err := store.Open(ctx, t.TempDir(), key)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	plain := &store.Server{Name: "plain", URL: "https://auth.lan/mcp", Transport: store.TransportStreamableHTTP, AuthMode: store.AuthOAuth, Enabled: true}
	opted := &store.Server{Name: "lan", URL: "https://auth.lan/mcp", Transport: store.TransportStreamableHTTP, AuthMode: store.AuthOAuth, Enabled: true, OAuthAllowPrivate: true}
	for _, sv := range []*store.Server{plain, opted} {
		if err := st.CreateServer(ctx, sv); err != nil {
			t.Fatal(err)
		}
	}
	if got, _ := st.GetServer(ctx, opted.ID); !got.OAuthAllowPrivate {
		t.Fatal("the opt-in was not stored")
	}
	for _, global := range []bool{false, true} {
		guarded, private := &countingTransport{}, &countingTransport{}
		m := New(st, Options{RedirectURI: "https://gw.test/oauth/callback", AllowPrivate: global,
			HTTPClient: &http.Client{Transport: guarded}, PrivateHTTPClient: &http.Client{Transport: private}, Logger: quiet()})
		_, _ = m.Start(ctx, plain.ID)
		if global {
			if private.n.Load() == 0 || guarded.n.Load() != 0 {
				t.Fatalf("global: guarded %d, private %d", guarded.n.Load(), private.n.Load())
			}
		} else if guarded.n.Load() == 0 || private.n.Load() != 0 {
			t.Fatalf("plain server: guarded %d, private %d", guarded.n.Load(), private.n.Load())
		}
		before := guarded.n.Load()
		_, _ = m.Start(ctx, opted.ID)
		if guarded.n.Load() != before || private.n.Load() == 0 {
			t.Fatalf("opted-in server: guarded %d, private %d", guarded.n.Load(), private.n.Load())
		}
	}
}
