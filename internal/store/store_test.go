package store

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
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
	setApplied(t, s, 1, 2, 3, 4, 6) // the fake tree below has no 0005
	base := len(appliedVersions(t, s))

	// The versions already applied must all be known to the binary.
	fsys := numberedFS(6, nil)
	delete(fsys, "migrations/0005_m.sql") // this tree has no 0005
	for name, sql := range map[string]string{
		"0100_extra.sql":  "CREATE TABLE extra (id INTEGER PRIMARY KEY);",
		"0101_broken.sql": "CREATE TABLE half (id INTEGER); THIS IS NOT SQL;",
	} {
		fsys["migrations/"+name] = &fstest.MapFile{Data: []byte(sql)}
	}
	fsys["migrations/README.txt"] = &fstest.MapFile{Data: []byte("ignored")}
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
		"namespaces", "namespace_servers", "namespace_identities", "api_keys", "server_catalogs", "schema_migrations",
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

func setApplied(t *testing.T, s *Store, versions ...int) {
	t.Helper()
	if _, err := s.db.Exec("DELETE FROM schema_migrations"); err != nil {
		t.Fatal(err)
	}
	for _, v := range versions {
		if _, err := s.db.Exec("INSERT INTO schema_migrations (version, name, applied_at) VALUES (?, 'x', 0)", v); err != nil {
			t.Fatal(err)
		}
	}
}

func numberedFS(n int, override map[string]string) fstest.MapFS {
	fsys := fstest.MapFS{}
	for i := 1; i <= n; i++ {
		fsys[fmt.Sprintf("migrations/%04d_m.sql", i)] = &fstest.MapFile{Data: []byte("SELECT 1;")}
	}
	for name, sql := range override {
		fsys["migrations/"+name] = &fstest.MapFile{Data: []byte(sql)}
	}
	return fsys
}

func TestMigrateRefusesAnUnknownAppliedVersion(t *testing.T) {
	s := newTestStore(t)
	// Applied {1-5}, embedded {1-4, 6}: version 5 is unknown to this build.
	setApplied(t, s, 1, 2, 3, 4, 5)
	fsys := numberedFS(6, nil)
	delete(fsys, "migrations/0005_m.sql") // this tree has no 0005
	delete(fsys, "migrations/0005_m.sql")
	err := s.migrate(context.Background(), fsys)
	if err == nil || !strings.Contains(err.Error(), "version 5") {
		t.Fatalf("err = %v, want a refusal naming version 5", err)
	}
	if got := appliedVersions(t, s); !slices.Equal(got, []int{1, 2, 3, 4, 5}) {
		t.Fatalf("versions changed to %v", got)
	}
}

func TestMigrateLateMigrationFailureRollsBackAndRetries(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	setApplied(t, s, 1, 2, 3, 4, 6) // a database that has 0006 but not 0005
	// 0005 conflicts with the column 0006 already added: all of it rolls back.
	bad := numberedFS(6, map[string]string{
		"0005_m.sql": "CREATE TABLE half (id INTEGER); ALTER TABLE namespaces ADD COLUMN lazy_tools INTEGER;",
	})
	if err := s.migrate(ctx, bad); err == nil {
		t.Fatal("expected the conflicting migration to fail")
	}
	var n int
	if err := s.db.QueryRow("SELECT COUNT(*) FROM sqlite_master WHERE name = 'half'").Scan(&n); err != nil || n != 0 {
		t.Fatalf("partial table left behind: %d %v", n, err)
	}
	if got := appliedVersions(t, s); slices.Contains(got, 5) {
		t.Fatalf("failed migration recorded: %v", got)
	}
	// A fixed 0005 applies on the next start.
	good := numberedFS(6, map[string]string{"0005_m.sql": "CREATE TABLE five (id INTEGER);"})
	if err := s.migrate(ctx, good); err != nil {
		t.Fatal(err)
	}
	if got := appliedVersions(t, s); !slices.Contains(got, 5) {
		t.Fatalf("versions = %v", got)
	}
}

func TestMigrateAppliesSeveralMissingVersionsInOrder(t *testing.T) {
	s := newTestStore(t)
	setApplied(t, s, 1, 2, 4, 6)
	fsys := numberedFS(6, map[string]string{
		"0003_m.sql": "CREATE TABLE three (id INTEGER);",
		"0005_m.sql": "CREATE TABLE five (id INTEGER, three_id INTEGER REFERENCES three(id));",
	})
	if err := s.migrate(context.Background(), fsys); err != nil {
		t.Fatal(err)
	}
	if got := appliedVersions(t, s); !slices.Equal(got, []int{1, 2, 3, 4, 5, 6}) {
		t.Fatalf("versions = %v", got)
	}
}
