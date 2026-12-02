package declare

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Fabrimat/CentralMCP/internal/store"
)

// TestExamplesApply keeps the files in docs/examples valid: each one is
// applied onto a store that already has the servers and namespace it
// expects to find, then applied again with no change.
func TestExamplesApply(t *testing.T) {
	paths, err := filepath.Glob(filepath.Join("..", "..", "docs", "examples", "*.json"))
	if err != nil || len(paths) == 0 {
		t.Fatalf("no example files: %v", err)
	}
	// Placeholder values for the variables the examples name.
	getenv := func(k string) string {
		if strings.HasSuffix(k, "_URL") {
			return "https://" + strings.ToLower(strings.ReplaceAll(k, "_", "-")) + ".example.test/mcp"
		}
		return "placeholder"
	}
	for _, p := range paths {
		t.Run(filepath.Base(p), func(t *testing.T) {
			ctx := context.Background()
			st := newStore(t)
			seedExisting(t, st)
			fh, err := os.Open(p)
			if err != nil {
				t.Fatal(err)
			}
			defer fh.Close()
			f, err := Parse(fh)
			if err != nil {
				t.Fatal(err)
			}
			rep, err := Apply(ctx, st, f, ApplyOptions{Getenv: getenv})
			if err != nil {
				t.Fatalf("apply: %v\n%s", err, strings.Join(rep.Lines, "\n"))
			}
			if rep.Changes == 0 {
				t.Fatal("first apply changed nothing")
			}
			rep, err = Apply(ctx, st, f, ApplyOptions{})
			if err != nil || rep.Changes != 0 {
				t.Fatalf("second apply: %d changes, %v\n%s", rep.Changes, err, strings.Join(rep.Lines, "\n"))
			}
		})
	}
}

// seedExisting creates what the examples add to rather than define: a
// "personal" namespace with two servers.
func seedExisting(t *testing.T, st *store.Store) {
	t.Helper()
	ctx := context.Background()
	var ids []int64
	for _, sv := range []*store.Server{
		{Name: "lessmemory", URL: "http://127.0.0.1:8765/mcp", Transport: store.TransportStreamableHTTP, AuthMode: store.AuthNone, Enabled: true, RedactResults: true},
		{Name: "TrackingTime", URL: "https://tt.example.test/mcp", Transport: store.TransportStreamableHTTP, AuthMode: store.AuthStatic,
			StaticBearer: "placeholder", Enabled: true, RedactResults: true},
	} {
		if err := st.CreateServer(ctx, sv); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, sv.ID)
	}
	ns := &store.Namespace{Slug: "personal", Name: "Personal", KeepUnavailableTools: true}
	if err := st.CreateNamespace(ctx, ns); err != nil {
		t.Fatal(err)
	}
	if err := st.SetNamespaceServers(ctx, ns.ID, ids); err != nil {
		t.Fatal(err)
	}
}
