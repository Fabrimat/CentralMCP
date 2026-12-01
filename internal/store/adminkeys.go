package store

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"strings"
	"time"
)

// AdminKeyPrefix starts every admin API key. It differs from APIKeyPrefix so
// the two kinds are easy to tell apart.
const AdminKeyPrefix = "cmcpa_"

const adminDisplayPrefixLen = len(AdminKeyPrefix) + 8

// AdminKey grants access to the admin MCP endpoint. Like APIKey, only its
// hash and a display prefix are stored.
type AdminKey struct {
	ID     int64
	Name   string
	Prefix string
	// CreatedAt and LastUsedAt (zero when never used).
	CreatedAt  time.Time
	LastUsedAt time.Time
}

// GenerateAdminKey returns a new random admin key: "cmcpa_" followed by 32
// random bytes in unpadded base64url.
func GenerateAdminKey() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return AdminKeyPrefix + base64.RawURLEncoding.EncodeToString(b), nil
}

// CreateAdminKey generates an admin key and returns its record and the
// plaintext, which is not stored and cannot be retrieved again.
func (s *Store) CreateAdminKey(ctx context.Context, name string) (*AdminKey, string, error) {
	if strings.TrimSpace(name) == "" {
		return nil, "", invalid("admin key name is required")
	}
	key, err := GenerateAdminKey()
	if err != nil {
		return nil, "", err
	}
	k := &AdminKey{Name: name, Prefix: key[:adminDisplayPrefixLen]}
	ts := now()
	res, err := s.db.ExecContext(ctx,
		"INSERT INTO admin_api_keys (name, prefix, hash, created_at) VALUES (?, ?, ?, ?)",
		name, k.Prefix, HashAPIKey(key), ts)
	if err != nil {
		return nil, "", mapErr(err)
	}
	if k.ID, err = res.LastInsertId(); err != nil {
		return nil, "", err
	}
	k.CreatedAt = fromUnix(ts)
	return k, key, nil
}

const adminKeyColumns = "id, name, prefix, created_at, last_used_at"

func scanAdminKey(row rowScanner, extra ...any) (*AdminKey, error) {
	var (
		k        AdminKey
		created  int64
		lastUsed sql.NullInt64
	)
	dest := append([]any{&k.ID, &k.Name, &k.Prefix, &created, &lastUsed}, extra...)
	if err := row.Scan(dest...); err != nil {
		return nil, mapErr(err)
	}
	k.CreatedAt = fromUnix(created)
	if lastUsed.Valid {
		k.LastUsedAt = fromUnix(lastUsed.Int64)
	}
	return &k, nil
}

// GetAdminKey returns the admin key record with the given ID.
func (s *Store) GetAdminKey(ctx context.Context, id int64) (*AdminKey, error) {
	return scanAdminKey(s.db.QueryRowContext(ctx,
		"SELECT "+adminKeyColumns+" FROM admin_api_keys WHERE id = ?", id))
}

// LookupAdminKey returns the record of a presented plaintext admin key, or
// ErrNotFound. The stored hash is compared in constant time.
func (s *Store) LookupAdminKey(ctx context.Context, key string) (*AdminKey, error) {
	want := HashAPIKey(key)
	var got []byte
	k, err := scanAdminKey(s.db.QueryRowContext(ctx,
		"SELECT "+adminKeyColumns+", hash FROM admin_api_keys WHERE hash = ?", want), &got)
	if err != nil {
		return nil, err
	}
	if subtle.ConstantTimeCompare(got, want) != 1 {
		return nil, ErrNotFound
	}
	return k, nil
}

// ListAdminKeys returns every admin key ordered by ID.
func (s *Store) ListAdminKeys(ctx context.Context) ([]*AdminKey, error) {
	rows, err := s.db.QueryContext(ctx,
		"SELECT "+adminKeyColumns+" FROM admin_api_keys ORDER BY id")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*AdminKey
	for rows.Next() {
		k, err := scanAdminKey(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	return out, rows.Err()
}

// TouchAdminKey records that an admin key was used at t.
func (s *Store) TouchAdminKey(ctx context.Context, id int64, t time.Time) error {
	return affected(s.db.ExecContext(ctx,
		"UPDATE admin_api_keys SET last_used_at = ? WHERE id = ?", t.Unix(), id))
}

// DeleteAdminKey revokes an admin key.
func (s *Store) DeleteAdminKey(ctx context.Context, id int64) error {
	return affected(s.db.ExecContext(ctx, "DELETE FROM admin_api_keys WHERE id = ?", id))
}
