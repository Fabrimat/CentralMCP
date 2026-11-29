// Package store persists CentralMCP state in SQLite.
//
// The database lives at <data dir>/centralmcp.db and is opened with the pure
// Go driver modernc.org/sqlite, in WAL mode with foreign keys enforced. The
// schema is managed by the numbered SQL files in migrations/, applied in
// order at startup.
//
// Secret columns (*_enc) are sealed and opened inside the repositories, so
// callers only ever handle plaintext structs and the database only ever holds
// sealed bytes.
package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"time"

	"modernc.org/sqlite"
	sqlite3 "modernc.org/sqlite/lib"

	"github.com/Fabrimat/CentralMCP/internal/secrets"
)

// FileName is the database file name inside the data directory.
const FileName = "centralmcp.db"

// maxOpenConns keeps the pool small: every SQLite connection carries its own
// page cache, and a single process does not need many writers.
const maxOpenConns = 4

var (
	// ErrNotFound is returned when a row does not exist.
	ErrNotFound = errors.New("store: not found")
	// ErrConflict is returned when a unique value (server name, namespace
	// slug) is already taken.
	ErrConflict = errors.New("store: already exists")
	// ErrInvalid is returned, wrapped with details, when a value fails
	// validation before reaching the database.
	ErrInvalid = errors.New("store: invalid value")
)

// Store is the handle to the database. It is safe for concurrent use.
type Store struct {
	db  *sql.DB
	box *secrets.Box
}

// Open creates dataDir if needed, opens the database in it and applies any
// pending migrations. key is the 32-byte secret key used to seal secret
// columns.
func Open(ctx context.Context, dataDir string, key []byte) (*Store, error) {
	box, err := secrets.New(key)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, fmt.Errorf("store: create data dir: %w", err)
	}
	path := filepath.Join(dataDir, FileName)

	// Pragmas in the DSN run on every new connection of the pool, which
	// matters for the per-connection settings foreign_keys and busy_timeout.
	// _txlock=immediate takes the write lock at BEGIN, so concurrent write
	// transactions wait on busy_timeout instead of failing on upgrade.
	q := url.Values{}
	q.Add("_pragma", "busy_timeout(5000)")
	q.Add("_pragma", "foreign_keys(1)")
	q.Add("_pragma", "journal_mode(WAL)")
	q.Add("_pragma", "synchronous(NORMAL)")
	q.Set("_txlock", "immediate")
	dsn := (&url.URL{Scheme: "file", OmitHost: true, Path: path, RawQuery: q.Encode()}).String()

	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("store: open: %w", err)
	}
	db.SetMaxOpenConns(maxOpenConns)
	db.SetMaxIdleConns(maxOpenConns)

	s := &Store{db: db, box: box}
	if err := s.Ping(ctx); err != nil {
		db.Close()
		return nil, fmt.Errorf("store: open: %w", err)
	}
	if err := s.Migrate(ctx); err != nil {
		db.Close()
		return nil, err
	}
	return s, nil
}

// Close closes the database.
func (s *Store) Close() error {
	return s.db.Close()
}

// Ping checks that the database answers queries.
func (s *Store) Ping(ctx context.Context) error {
	var one int
	return s.db.QueryRowContext(ctx, "SELECT 1").Scan(&one)
}

// sealString seals a secret string. An empty string is stored as NULL.
func (s *Store) sealString(v string) (any, error) {
	if v == "" {
		return nil, nil
	}
	return s.box.Seal([]byte(v))
}

// openString opens a column sealed by sealString. NULL opens to "".
func (s *Store) openString(sealed []byte) (string, error) {
	if sealed == nil {
		return "", nil
	}
	v, err := s.box.Open(sealed)
	if err != nil {
		return "", err
	}
	return string(v), nil
}

func now() int64 { return time.Now().Unix() }

func fromUnix(v int64) time.Time { return time.Unix(v, 0).UTC() }

func sqliteCode(err error) int {
	var se *sqlite.Error
	if errors.As(err, &se) {
		return se.Code()
	}
	return 0
}

// mapErr turns driver errors into the package sentinels.
func mapErr(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, sql.ErrNoRows):
		return ErrNotFound
	}
	switch sqliteCode(err) {
	case sqlite3.SQLITE_CONSTRAINT_UNIQUE, sqlite3.SQLITE_CONSTRAINT_PRIMARYKEY:
		return fmt.Errorf("%w: %v", ErrConflict, err)
	case sqlite3.SQLITE_CONSTRAINT_FOREIGNKEY:
		return fmt.Errorf("%w: referenced row does not exist", ErrNotFound)
	}
	return err
}

// affected returns ErrNotFound when an update or delete touched no row.
func affected(res sql.Result, err error) error {
	if err != nil {
		return mapErr(err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

func invalid(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, args...))
}
