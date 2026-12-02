package store

import (
	"context"
	"regexp"
	"unicode/utf8"
)

// MaxDescriptionChars is the longest namespace description, in characters.
const MaxDescriptionChars = 4096

// DescriptionHeadChars is how much of the description some clients show:
// the first part should be self-contained.
const DescriptionHeadChars = 512

// Namespace groups servers behind one MCP endpoint.
type Namespace struct {
	ID   int64
	Slug string
	Name string
	// KeepUnavailableTools keeps listing the tools of members that are
	// unavailable, from their last-known-good lists.
	KeepUnavailableTools bool
	// LazyTools exposes search_tools and call_tool instead of every tool.
	LazyTools bool
	// Description is served as the MCP instructions of the namespace.
	Description string
}

const namespaceColumns = "id, slug, name, keep_unavailable_tools, lazy_tools, description"

func (ns *Namespace) scan(row interface{ Scan(...any) error }) error {
	var keep, lazy int
	if err := row.Scan(&ns.ID, &ns.Slug, &ns.Name, &keep, &lazy, &ns.Description); err != nil {
		return err
	}
	ns.KeepUnavailableTools = keep != 0
	ns.LazyTools = lazy != 0
	return nil
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

var slugRE = regexp.MustCompile(`^[a-z0-9]+(?:-[a-z0-9]+)*$`)

// Validate reports whether ns would be accepted by CreateNamespace.
func (ns *Namespace) Validate() error { return ns.validate() }

func (ns *Namespace) validate() error {
	if len(ns.Slug) > 64 || !slugRE.MatchString(ns.Slug) {
		return invalid("namespace slug %q must be 1-64 lowercase letters, digits and single '-'", ns.Slug)
	}
	if ns.Name == "" {
		return invalid("namespace name is required")
	}
	if n := utf8.RuneCountInString(ns.Description); n > MaxDescriptionChars {
		return invalid("namespace description is %d characters, at most %d are allowed", n, MaxDescriptionChars)
	}
	return nil
}

// CreateNamespace inserts ns and sets its ID.
func (s *Store) CreateNamespace(ctx context.Context, ns *Namespace) error {
	if err := ns.validate(); err != nil {
		return err
	}
	res, err := s.db.ExecContext(ctx,
		"INSERT INTO namespaces (slug, name, keep_unavailable_tools, lazy_tools, description) VALUES (?, ?, ?, ?, ?)",
		ns.Slug, ns.Name, boolInt(ns.KeepUnavailableTools), boolInt(ns.LazyTools), ns.Description)
	if err != nil {
		return mapErr(err)
	}
	ns.ID, err = res.LastInsertId()
	return err
}

// UpdateNamespace writes the slug, name and options of the row with ns.ID.
func (s *Store) UpdateNamespace(ctx context.Context, ns *Namespace) error {
	if err := ns.validate(); err != nil {
		return err
	}
	return affected(s.db.ExecContext(ctx,
		"UPDATE namespaces SET slug = ?, name = ?, keep_unavailable_tools = ?, lazy_tools = ?, description = ? WHERE id = ?",
		ns.Slug, ns.Name, boolInt(ns.KeepUnavailableTools), boolInt(ns.LazyTools), ns.Description, ns.ID))
}

// DeleteNamespace removes a namespace together with its server mappings,
// API keys and the access rules scoped to it, in one transaction.
func (s *Store) DeleteNamespace(ctx context.Context, id int64) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, "DELETE FROM access_rules WHERE namespace_id = ?", id); err != nil {
		return err
	}
	if err := affected(tx.ExecContext(ctx, "DELETE FROM namespaces WHERE id = ?", id)); err != nil {
		return err
	}
	return tx.Commit()
}

// GetNamespace returns the namespace with the given ID.
func (s *Store) GetNamespace(ctx context.Context, id int64) (*Namespace, error) {
	var ns Namespace
	err := ns.scan(s.db.QueryRowContext(ctx,
		"SELECT "+namespaceColumns+" FROM namespaces WHERE id = ?", id))
	if err != nil {
		return nil, mapErr(err)
	}
	return &ns, nil
}

// GetNamespaceBySlug returns the namespace with the given slug.
func (s *Store) GetNamespaceBySlug(ctx context.Context, slug string) (*Namespace, error) {
	var ns Namespace
	err := ns.scan(s.db.QueryRowContext(ctx,
		"SELECT "+namespaceColumns+" FROM namespaces WHERE slug = ?", slug))
	if err != nil {
		return nil, mapErr(err)
	}
	return &ns, nil
}

// ListNamespaces returns every namespace ordered by slug.
func (s *Store) ListNamespaces(ctx context.Context) ([]*Namespace, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT "+namespaceColumns+" FROM namespaces ORDER BY slug")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Namespace
	for rows.Next() {
		var ns Namespace
		if err := ns.scan(rows); err != nil {
			return nil, err
		}
		out = append(out, &ns)
	}
	return out, rows.Err()
}

// AddNamespaceServer maps a server into a namespace. Adding an existing
// mapping is a no-op; a missing namespace or server returns ErrNotFound.
func (s *Store) AddNamespaceServer(ctx context.Context, namespaceID, serverID int64) error {
	_, err := s.db.ExecContext(ctx,
		"INSERT OR IGNORE INTO namespace_servers (namespace_id, server_id) VALUES (?, ?)",
		namespaceID, serverID)
	return mapErr(err)
}

// RemoveNamespaceServer removes a mapping. It returns ErrNotFound when the
// mapping does not exist.
func (s *Store) RemoveNamespaceServer(ctx context.Context, namespaceID, serverID int64) error {
	return affected(s.db.ExecContext(ctx,
		"DELETE FROM namespace_servers WHERE namespace_id = ? AND server_id = ?",
		namespaceID, serverID))
}

// SetNamespaceServers replaces the servers of a namespace with serverIDs in
// one transaction.
func (s *Store) SetNamespaceServers(ctx context.Context, namespaceID int64, serverIDs []int64) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	var exists int
	if err := tx.QueryRowContext(ctx,
		"SELECT COUNT(*) FROM namespaces WHERE id = ?", namespaceID).Scan(&exists); err != nil {
		return err
	}
	if exists == 0 {
		return ErrNotFound
	}
	if _, err := tx.ExecContext(ctx,
		"DELETE FROM namespace_servers WHERE namespace_id = ?", namespaceID); err != nil {
		return err
	}
	for _, id := range serverIDs {
		if _, err := tx.ExecContext(ctx,
			"INSERT OR IGNORE INTO namespace_servers (namespace_id, server_id) VALUES (?, ?)",
			namespaceID, id); err != nil {
			return mapErr(err)
		}
	}
	return tx.Commit()
}

// ListNamespaceServers returns the servers of a namespace ordered by name.
func (s *Store) ListNamespaceServers(ctx context.Context, namespaceID int64) ([]*Server, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT "+serverColumns+` FROM servers s
		JOIN namespace_servers ns ON ns.server_id = s.id
		WHERE ns.namespace_id = ? ORDER BY s.name`, namespaceID)
	if err != nil {
		return nil, err
	}
	return s.scanServers(ctx, rows)
}
