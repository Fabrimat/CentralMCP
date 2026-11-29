package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"strings"
	"time"
)

// APIKeyPrefix starts every API key, so keys are easy to recognise in
// configs and secret scanners.
const APIKeyPrefix = "cmcp_"

// displayPrefixLen is how much of a key is kept in clear for display: the
// "cmcp_" marker plus 8 characters (48 bits) of the random part.
const displayPrefixLen = len(APIKeyPrefix) + 8

// APIKey grants access to one namespace. The key itself is never stored:
// only its SHA-256 hash and a short prefix for display.
type APIKey struct {
	ID          int64
	NamespaceID int64
	Name        string
	// Prefix is the start of the key, e.g. "cmcp_Ab3dEf9h", for display.
	Prefix    string
	CreatedAt time.Time
	// LastUsedAt is zero when the key was never used.
	LastUsedAt time.Time
}

// GenerateAPIKey returns a new random key: "cmcp_" followed by 32 random
// bytes in unpadded base64url.
func GenerateAPIKey() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return APIKeyPrefix + base64.RawURLEncoding.EncodeToString(b), nil
}

// HashAPIKey returns the SHA-256 of a key. Keys carry 256 bits of entropy, so
// a fast hash is enough.
func HashAPIKey(key string) []byte {
	h := sha256.Sum256([]byte(key))
	return h[:]
}

// CreateAPIKey generates a key for a namespace and returns its record and
// the plaintext key. The plaintext is not stored and cannot be retrieved
// again.
func (s *Store) CreateAPIKey(ctx context.Context, namespaceID int64, name string) (*APIKey, string, error) {
	if strings.TrimSpace(name) == "" {
		return nil, "", invalid("api key name is required")
	}
	key, err := GenerateAPIKey()
	if err != nil {
		return nil, "", err
	}
	k := &APIKey{NamespaceID: namespaceID, Name: name, Prefix: key[:displayPrefixLen]}
	ts := now()
	res, err := s.db.ExecContext(ctx,
		"INSERT INTO api_keys (namespace_id, name, prefix, hash, created_at) VALUES (?, ?, ?, ?, ?)",
		namespaceID, name, k.Prefix, HashAPIKey(key), ts)
	if err != nil {
		return nil, "", mapErr(err)
	}
	if k.ID, err = res.LastInsertId(); err != nil {
		return nil, "", err
	}
	k.CreatedAt = fromUnix(ts)
	return k, key, nil
}

const apiKeyColumns = "id, namespace_id, name, prefix, created_at, last_used_at"

func scanAPIKey(row rowScanner, extra ...any) (*APIKey, error) {
	var (
		k        APIKey
		created  int64
		lastUsed sql.NullInt64
	)
	dest := append([]any{&k.ID, &k.NamespaceID, &k.Name, &k.Prefix, &created, &lastUsed}, extra...)
	if err := row.Scan(dest...); err != nil {
		return nil, mapErr(err)
	}
	k.CreatedAt = fromUnix(created)
	if lastUsed.Valid {
		k.LastUsedAt = fromUnix(lastUsed.Int64)
	}
	return &k, nil
}

// GetAPIKey returns the key record with the given ID.
func (s *Store) GetAPIKey(ctx context.Context, id int64) (*APIKey, error) {
	return scanAPIKey(s.db.QueryRowContext(ctx,
		"SELECT "+apiKeyColumns+" FROM api_keys WHERE id = ?", id))
}

// LookupAPIKey returns the record of a presented plaintext key, or
// ErrNotFound. The lookup goes through the hash index; the stored hash is
// then compared in constant time.
func (s *Store) LookupAPIKey(ctx context.Context, key string) (*APIKey, error) {
	want := HashAPIKey(key)
	var got []byte
	k, err := scanAPIKey(s.db.QueryRowContext(ctx,
		"SELECT "+apiKeyColumns+", hash FROM api_keys WHERE hash = ?", want), &got)
	if err != nil {
		return nil, err
	}
	if subtle.ConstantTimeCompare(got, want) != 1 {
		return nil, ErrNotFound
	}
	return k, nil
}

// ListAPIKeys returns the keys of a namespace ordered by ID.
func (s *Store) ListAPIKeys(ctx context.Context, namespaceID int64) ([]*APIKey, error) {
	rows, err := s.db.QueryContext(ctx,
		"SELECT "+apiKeyColumns+" FROM api_keys WHERE namespace_id = ? ORDER BY id", namespaceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*APIKey
	for rows.Next() {
		k, err := scanAPIKey(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	return out, rows.Err()
}

// RenameAPIKey changes the display name of a key.
func (s *Store) RenameAPIKey(ctx context.Context, id int64, name string) error {
	if strings.TrimSpace(name) == "" {
		return invalid("api key name is required")
	}
	return affected(s.db.ExecContext(ctx, "UPDATE api_keys SET name = ? WHERE id = ?", name, id))
}

// TouchAPIKey records that a key was used at t.
func (s *Store) TouchAPIKey(ctx context.Context, id int64, t time.Time) error {
	return affected(s.db.ExecContext(ctx,
		"UPDATE api_keys SET last_used_at = ? WHERE id = ?", t.Unix(), id))
}

// DeleteAPIKey revokes a key.
func (s *Store) DeleteAPIKey(ctx context.Context, id int64) error {
	return affected(s.db.ExecContext(ctx, "DELETE FROM api_keys WHERE id = ?", id))
}
