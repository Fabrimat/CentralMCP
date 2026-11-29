package store

import (
	"context"
	"time"
)

// ServerCatalog is the tool list a server last offered. URL is the server
// URL it was read from: it only describes the server while the URL is the
// same.
type ServerCatalog struct {
	ServerID  int64
	URL       string
	ToolsJSON string
	UpdatedAt time.Time
}

// PutServerCatalog stores or replaces a server's catalog. A missing server
// returns ErrNotFound.
func (s *Store) PutServerCatalog(ctx context.Context, c *ServerCatalog) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO server_catalogs (server_id, url, tools_json, updated_at)
		VALUES (?, ?, ?, ?)
		ON CONFLICT(server_id) DO UPDATE SET url = excluded.url, tools_json = excluded.tools_json,
			updated_at = excluded.updated_at`,
		c.ServerID, c.URL, c.ToolsJSON, now())
	return mapErr(err)
}

// GetServerCatalog returns a server's catalog, or ErrNotFound.
func (s *Store) GetServerCatalog(ctx context.Context, serverID int64) (*ServerCatalog, error) {
	var c ServerCatalog
	var updated int64
	err := s.db.QueryRowContext(ctx,
		"SELECT server_id, url, tools_json, updated_at FROM server_catalogs WHERE server_id = ?",
		serverID).Scan(&c.ServerID, &c.URL, &c.ToolsJSON, &updated)
	if err != nil {
		return nil, mapErr(err)
	}
	c.UpdatedAt = fromUnix(updated)
	return &c, nil
}

// ListServerCatalogs returns every catalog ordered by server ID.
func (s *Store) ListServerCatalogs(ctx context.Context) ([]*ServerCatalog, error) {
	rows, err := s.db.QueryContext(ctx,
		"SELECT server_id, url, tools_json, updated_at FROM server_catalogs ORDER BY server_id")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*ServerCatalog
	for rows.Next() {
		var c ServerCatalog
		var updated int64
		if err := rows.Scan(&c.ServerID, &c.URL, &c.ToolsJSON, &updated); err != nil {
			return nil, err
		}
		c.UpdatedAt = fromUnix(updated)
		out = append(out, &c)
	}
	return out, rows.Err()
}
