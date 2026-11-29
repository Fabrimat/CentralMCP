package store

import (
	"context"
	"regexp"
	"strings"
)

var tagRE = regexp.MustCompile(`^tag:[a-z][a-z0-9-]*$`)

// NormalizeIdentity validates and lower-cases a tailnet identity: a login
// name (user@example.com) or a tag (tag:example).
func NormalizeIdentity(s string) (string, error) {
	id := strings.ToLower(strings.TrimSpace(s))
	switch {
	case id == "":
		return "", invalid("identity is required")
	case len(id) > 254:
		return "", invalid("identity is too long")
	case strings.HasPrefix(id, "tag:"):
		if !tagRE.MatchString(id) {
			return "", invalid("tag %q must look like tag:name (a letter, then letters, digits and '-')", id)
		}
		return id, nil
	}
	user, host, ok := strings.Cut(id, "@")
	if !ok || user == "" || host == "" || strings.ContainsAny(id, " \t\r\n") || strings.Count(id, "@") != 1 {
		return "", invalid("identity %q must be a login name (user@example.com) or a tag (tag:name)", id)
	}
	return id, nil
}

// AddNamespaceIdentity lets a tailnet identity use the namespace without a
// key. Adding an identity that is already mapped changes nothing.
func (s *Store) AddNamespaceIdentity(ctx context.Context, namespaceID int64, identity string) error {
	id, err := NormalizeIdentity(identity)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx,
		"INSERT OR IGNORE INTO namespace_identities (namespace_id, identity) VALUES (?, ?)", namespaceID, id)
	return mapErr(err)
}

// RemoveNamespaceIdentity removes a mapping. It is ErrNotFound when the
// identity was not mapped to the namespace.
func (s *Store) RemoveNamespaceIdentity(ctx context.Context, namespaceID int64, identity string) error {
	id := strings.ToLower(strings.TrimSpace(identity))
	return affected(s.db.ExecContext(ctx,
		"DELETE FROM namespace_identities WHERE namespace_id = ? AND identity = ?", namespaceID, id))
}

// ListNamespaceIdentities returns the identities mapped to a namespace,
// sorted.
func (s *Store) ListNamespaceIdentities(ctx context.Context, namespaceID int64) ([]string, error) {
	rows, err := s.db.QueryContext(ctx,
		"SELECT identity FROM namespace_identities WHERE namespace_id = ? ORDER BY identity", namespaceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// NamespaceIDsByIdentity returns the IDs of the namespaces any of the given
// identities is mapped to, sorted and without duplicates. Identities are
// compared in lower case.
func (s *Store) NamespaceIDsByIdentity(ctx context.Context, identities []string) ([]int64, error) {
	if len(identities) == 0 {
		return nil, nil
	}
	args := make([]any, 0, len(identities))
	marks := make([]string, 0, len(identities))
	for _, id := range identities {
		args = append(args, strings.ToLower(strings.TrimSpace(id)))
		marks = append(marks, "?")
	}
	rows, err := s.db.QueryContext(ctx,
		"SELECT DISTINCT namespace_id FROM namespace_identities WHERE identity IN ("+strings.Join(marks, ",")+") ORDER BY namespace_id", args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}
