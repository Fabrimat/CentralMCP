package store

import (
	"context"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"testing/fstest"
)

func testKey(t *testing.T) []byte {
	t.Helper()
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	return key
}

func newTestStore(t *testing.T) *Store {
	t.Helper()
	s, err := Open(context.Background(), t.TempDir(), testKey(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func appliedVersions(t *testing.T, s *Store) []int {
	t.Helper()
	rows, err := s.db.Query("SELECT version FROM schema_migrations ORDER BY version")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []int
	for rows.Next() {
		var v int
		if err := rows.Scan(&v); err != nil {
			t.Fatal(err)
		}
		out = append(out, v)
	}
	return out
}

func TestOpenCreatesDataDirAndFile(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "nested", "data")
	s, err := Open(context.Background(), dir, testKey(t))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.Ping(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, FileName)); err != nil {
		t.Fatal(err)
	}
}

func TestOpenRejectsBadKey(t *testing.T) {
	if _, err := Open(context.Background(), t.TempDir(), make([]byte, 16)); err == nil {
		t.Fatal("expected error for a 16-byte key")
	}
}

func TestPragmas(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()

	// Hold several connections at once so the checks run on more than one
	// pooled connection.
	var held []func() error
	for i := 0; i < maxOpenConns; i++ {
		c, err := s.db.Conn(ctx)
		if err != nil {
			t.Fatal(err)
		}
		held = append(held, c.Close)

		var mode string
		if err := c.QueryRowContext(ctx, "PRAGMA journal_mode").Scan(&mode); err != nil {
			t.Fatal(err)
		}
		if mode != "wal" {
			t.Errorf("conn %d: journal_mode = %q, want wal", i, mode)
		}
		var fk, busy int
		if err := c.QueryRowContext(ctx, "PRAGMA foreign_keys").Scan(&fk); err != nil {
			t.Fatal(err)
		}
		if err := c.QueryRowContext(ctx, "PRAGMA busy_timeout").Scan(&busy); err != nil {
			t.Fatal(err)
		}
		if fk != 1 || busy != 5000 {
			t.Errorf("conn %d: foreign_keys = %d, busy_timeout = %d", i, fk, busy)
		}
		if _, err := c.ExecContext(ctx,
			"INSERT INTO namespace_servers (namespace_id, server_id) VALUES (999, 999)"); err == nil {
			t.Errorf("conn %d: foreign key violation was accepted", i)
		}
	}
	for _, closeConn := range held {
		closeConn()
	}
}

func TestMigrateIsIdempotent(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	key := testKey(t)

	s, err := Open(ctx, dir, key)
	if err != nil {
		t.Fatal(err)
	}
	first := appliedVersions(t, s)
	if len(first) == 0 {
		t.Fatal("no migration applied")
	}
	if err := s.Migrate(ctx); err != nil {
		t.Fatalf("second Migrate: %v", err)
	}
	ns := &Namespace{Slug: "keep", Name: "Keep"}
	if err := s.CreateNamespace(ctx, ns); err != nil {
		t.Fatal(err)
	}
	s.Close()

	// Reopening runs Migrate again on an up-to-date database.
	s, err = Open(ctx, dir, key)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer s.Close()
	if got := appliedVersions(t, s); len(got) != len(first) {
		t.Fatalf("versions after reopen = %v, want %v", got, first)
	}
	if _, err := s.GetNamespaceBySlug(ctx, "keep"); err != nil {
		t.Fatalf("data lost across reopen: %v", err)
	}
}

func TestMigrateConcurrent(t *testing.T) {
	s := newTestStore(t)
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs <- s.Migrate(context.Background())
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
}

func TestMigrateAppliesInOrderAndRollsBackFailures(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	base := len(appliedVersions(t, s))

	fsys := fstest.MapFS{
		"migrations/0001_init.sql":   {Data: []byte("SELECT 1;")},
		"migrations/0100_extra.sql":  {Data: []byte("CREATE TABLE extra (id INTEGER PRIMARY KEY);")},
		"migrations/0101_broken.sql": {Data: []byte("CREATE TABLE half (id INTEGER); THIS IS NOT SQL;")},
		"migrations/README.txt":      {Data: []byte("ignored")},
	}
	if err := s.migrate(ctx, fsys); err == nil {
		t.Fatal("expected the broken migration to fail")
	}
	if got := appliedVersions(t, s); len(got) != base+1 || got[len(got)-1] != 100 {
		t.Fatalf("versions = %v, want 0100 applied and 0101 not", got)
	}
	var n int
	if err := s.db.QueryRow(
		"SELECT COUNT(*) FROM sqlite_master WHERE name = 'half'").Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatal("failed migration left a partial table behind")
	}
}

func TestMigrateRejectsNewerDatabase(t *testing.T) {
	s := newTestStore(t)
	if _, err := s.db.Exec(
		"INSERT INTO schema_migrations (version, name, applied_at) VALUES (9999, 'future.sql', 0)"); err != nil {
		t.Fatal(err)
	}
	if err := s.Migrate(context.Background()); err == nil {
		t.Fatal("expected an error for a schema newer than the binary")
	}
}

func TestLoadMigrationsRejectsBadNames(t *testing.T) {
	for name, fsys := range map[string]fstest.MapFS{
		"no number": {"migrations/init.sql": {Data: []byte("")}},
		"duplicate": {
			"migrations/0001_a.sql": {Data: []byte("")},
			"migrations/1_b.sql":    {Data: []byte("")},
		},
	} {
		if _, err := loadMigrations(fsys); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
}

func TestEmbeddedSchemaHasEveryTable(t *testing.T) {
	s := newTestStore(t)
	for _, table := range []string{
		"servers", "oauth_credentials", "oauth_pending",
		"namespaces", "namespace_servers", "api_keys", "server_catalogs", "schema_migrations",
	} {
		var n int
		if err := s.db.QueryRow(
			"SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?", table).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n != 1 {
			t.Errorf("table %s missing", table)
		}
	}
}

func isErr(t *testing.T, err, want error) {
	t.Helper()
	if !errors.Is(err, want) {
		t.Fatalf("err = %v, want %v", err, want)
	}
}

func TestMigrateAppliesMissingOlderVersions(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	if _, err := s.db.Exec("DELETE FROM schema_migrations"); err != nil {
		t.Fatal(err)
	}
	for _, v := range []int{1, 2, 3, 4, 6} {
		if _, err := s.db.Exec("INSERT INTO schema_migrations (version, name, applied_at) VALUES (?, 'x', 0)", v); err != nil {
			t.Fatal(err)
		}
	}
	fsys := fstest.MapFS{
		"migrations/0001_a.sql":   {Data: []byte("SELECT 1;")},
		"migrations/0002_a.sql":   {Data: []byte("SELECT 1;")},
		"migrations/0003_a.sql":   {Data: []byte("SELECT 1;")},
		"migrations/0004_a.sql":   {Data: []byte("SELECT 1;")},
		"migrations/0005_gap.sql": {Data: []byte("CREATE TABLE gap (id INTEGER PRIMARY KEY);")},
		"migrations/0006_a.sql":   {Data: []byte("SELECT 1;")},
	}
	if err := s.migrate(ctx, fsys); err != nil {
		t.Fatal(err)
	}
	if got := appliedVersions(t, s); !slices.Equal(got, []int{1, 2, 3, 4, 5, 6}) {
		t.Fatalf("versions = %v", got)
	}
	var n int
	if err := s.db.QueryRow("SELECT COUNT(*) FROM sqlite_master WHERE name = 'gap'").Scan(&n); err != nil || n != 1 {
		t.Fatalf("gap table: %d %v", n, err)
	}
	if err := s.migrate(ctx, fsys); err != nil {
		t.Fatal(err)
	}
}
