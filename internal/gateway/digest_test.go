package gateway

import (
	"context"
	"io"
	"log/slog"
	"strings"
	"sync"
	"testing"

	"github.com/Fabrimat/CentralMCP/internal/store"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestDigest(t *testing.T) {
	if len(digest("x")) != 32 {
		t.Fatal("not 32 bytes")
	}
	if digest("ab", "c") == digest("a", "bc") || digest("a") == digest("b") {
		t.Fatal("collision between different inputs")
	}
	if digest("u", "j") != digest("u", "j") {
		t.Fatal("not deterministic")
	}
}

type countingCatalogStore struct {
	mu   sync.Mutex
	puts int
}

func (s *countingCatalogStore) PutServerCatalog(context.Context, *store.ServerCatalog) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.puts++
	return nil
}

func (s *countingCatalogStore) ListServerCatalogs(context.Context) ([]*store.ServerCatalog, error) {
	return nil, nil
}

// The writer keeps a digest of what it stored, not a copy of the tool
// JSON, and still skips writing an unchanged list or URL.
func TestCatalogWriterKeepsADigest(t *testing.T) {
	st := &countingCatalogStore{}
	c := &catalogs{st: st, log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		entries: map[int64]catalogEntry{}, written: map[int64]string{}, pending: map[int64]catalogEntry{}}
	big := []*mcp.Tool{{Name: "t", Description: strings.Repeat("d", 100_000)}}
	write := func(url string, tools []*mcp.Tool) {
		c.put(1, url, tools)
		c.flush()
	}
	write("https://a.test/mcp", big)
	write("https://a.test/mcp", big)
	if st.puts != 1 {
		t.Fatalf("unchanged list written %d times", st.puts)
	}
	if n := len(c.written[1]); n != 32 {
		t.Fatalf("written holds %d bytes for a 100 KB list", n)
	}
	write("https://b.test/mcp", big)
	write("https://b.test/mcp", []*mcp.Tool{{Name: "t2"}})
	if st.puts != 3 {
		t.Fatalf("puts = %d, want 3 (URL change, list change)", st.puts)
	}
}
