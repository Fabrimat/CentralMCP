package gateway

import (
	"context"
	"encoding/json"
	"log/slog"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/Fabrimat/CentralMCP/internal/store"
)

// catalogs keeps the last-known-good tool list of every server: in memory
// for the namespace workers, and in the store so it survives a restart.
// Writes to the store happen on a background goroutine, so the pool's
// supervisors never wait for the database.
type catalogs struct {
	st  catalogStore
	log *slog.Logger

	mu      sync.Mutex
	entries map[int64]catalogEntry
	loaded  bool
	// written is a digest of what the store holds per server (URL and tool
	// JSON), so an unchanged list is not written again. A digest, not the
	// JSON itself: the tool lists are already held in entries.
	written map[int64]string
	pending map[int64]catalogEntry

	wake chan struct{}
	done chan struct{}
	stop chan struct{}
}

type catalogStore interface {
	PutServerCatalog(ctx context.Context, c *store.ServerCatalog) error
	ListServerCatalogs(ctx context.Context) ([]*store.ServerCatalog, error)
}

type catalogEntry struct {
	url   string
	tools []*mcp.Tool
}

func newCatalogs(st catalogStore, log *slog.Logger) *catalogs {
	c := &catalogs{
		st:      st,
		log:     log,
		entries: map[int64]catalogEntry{},
		written: map[int64]string{},
		pending: map[int64]catalogEntry{},
		wake:    make(chan struct{}, 1),
		done:    make(chan struct{}),
		stop:    make(chan struct{}),
	}
	go c.writer()
	return c
}

// load reads the stored catalogs, once. Anything already seen live is newer
// than the store and is kept. Catalogs of servers that no longer exist are
// forgotten.
func (c *catalogs) load(ctx context.Context, servers []*store.Server) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.loaded {
		rows, err := c.st.ListServerCatalogs(ctx)
		if err != nil {
			c.log.Warn("loading stored tool lists failed", "err", err)
		} else {
			c.loaded = true
			for _, row := range rows {
				var tools []*mcp.Tool
				if err := json.Unmarshal([]byte(row.ToolsJSON), &tools); err != nil {
					c.log.Warn("ignoring unreadable stored tool list", "server_id", row.ServerID, "err", err)
					continue
				}
				if _, live := c.entries[row.ServerID]; !live {
					c.entries[row.ServerID] = catalogEntry{url: row.URL, tools: tools}
				}
				if _, ok := c.written[row.ServerID]; !ok {
					c.written[row.ServerID] = digest(row.URL, row.ToolsJSON)
				}
			}
		}
	}
	known := make(map[int64]bool, len(servers))
	for _, sv := range servers {
		known[sv.ID] = true
	}
	for id := range c.entries {
		if !known[id] {
			delete(c.entries, id)
			delete(c.written, id)
			delete(c.pending, id)
		}
	}
}

// put records a server's current tool list and schedules it to be stored.
// It is the pool's callback: it must not block.
func (c *catalogs) put(serverID int64, url string, tools []*mcp.Tool) {
	e := catalogEntry{url: url, tools: tools}
	c.mu.Lock()
	c.entries[serverID] = e
	c.pending[serverID] = e
	c.mu.Unlock()
	select {
	case c.wake <- struct{}{}:
	default:
	}
}

// tools returns the last-known-good tools of a server, if they were read
// from url.
func (c *catalogs) tools(serverID int64, url string) ([]*mcp.Tool, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.entries[serverID]
	if !ok || e.url != url {
		return nil, false
	}
	return e.tools, true
}

func (c *catalogs) writer() {
	defer close(c.done)
	for {
		select {
		case <-c.wake:
			c.flush()
		case <-c.stop:
			c.flush()
			return
		}
	}
}

func (c *catalogs) flush() {
	c.mu.Lock()
	batch := c.pending
	c.pending = map[int64]catalogEntry{}
	c.mu.Unlock()
	for id, e := range batch {
		raw, err := json.Marshal(e.tools)
		if err != nil {
			c.log.Warn("tool list not stored", "server_id", id, "err", err)
			continue
		}
		key := digest(e.url, string(raw))
		c.mu.Lock()
		same := c.written[id] == key
		c.mu.Unlock()
		if same {
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		err = c.st.PutServerCatalog(ctx, &store.ServerCatalog{ServerID: id, URL: e.url, ToolsJSON: string(raw)})
		cancel()
		if err != nil {
			// The server may have been deleted meanwhile; either way the
			// next change stores it again.
			c.log.Warn("tool list not stored", "server_id", id, "err", err)
			continue
		}
		c.mu.Lock()
		c.written[id] = key
		c.mu.Unlock()
	}
}

// close writes what is pending and stops the writer.
func (c *catalogs) close() {
	select {
	case <-c.stop:
	default:
		close(c.stop)
	}
	<-c.done
}
