package store

import (
	"context"
	"slices"
	"testing"
)

func TestNormalizeIdentity(t *testing.T) {
	for in, want := range map[string]string{
		"Alice@Example.com":   "alice@example.com",
		"  tag:Example  ":     "tag:example",
		"tag:lab-1":           "tag:lab-1",
		"first.last@ex.co.uk": "first.last@ex.co.uk",
	} {
		got, err := NormalizeIdentity(in)
		if err != nil || got != want {
			t.Errorf("NormalizeIdentity(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, in := range []string{"", " ", "alice", "@example.com", "alice@", "a@b@c", "tag:", "tag:1x", "tag:a b", "a b@example.com", "tagged-devices", "tag:a@b"} {
		if _, err := NormalizeIdentity(in); err == nil {
			t.Errorf("NormalizeIdentity(%q) accepted", in)
		}
	}
}

func TestNamespaceIdentities(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	a := &Namespace{Slug: "a", Name: "A"}
	b := &Namespace{Slug: "b", Name: "B"}
	for _, ns := range []*Namespace{a, b} {
		if err := s.CreateNamespace(ctx, ns); err != nil {
			t.Fatal(err)
		}
	}

	if err := s.AddNamespaceIdentity(ctx, a.ID, "Alice@Example.com"); err != nil {
		t.Fatal(err)
	}
	// Adding again is a no-op.
	if err := s.AddNamespaceIdentity(ctx, a.ID, "alice@example.com"); err != nil {
		t.Fatal(err)
	}
	if err := s.AddNamespaceIdentity(ctx, a.ID, "tag:example"); err != nil {
		t.Fatal(err)
	}
	if err := s.AddNamespaceIdentity(ctx, b.ID, "tag:example"); err != nil {
		t.Fatal(err)
	}
	isErr(t, s.AddNamespaceIdentity(ctx, a.ID, "nobody"), ErrInvalid)
	isErr(t, s.AddNamespaceIdentity(ctx, 999, "x@example.com"), ErrNotFound)

	got, err := s.ListNamespaceIdentities(ctx, a.ID)
	if err != nil || !slices.Equal(got, []string{"alice@example.com", "tag:example"}) {
		t.Fatalf("list = %v, %v", got, err)
	}

	ids, err := s.NamespaceIDsByIdentity(ctx, []string{"alice@example.com"})
	if err != nil || !slices.Equal(ids, []int64{a.ID}) {
		t.Fatalf("by login = %v, %v", ids, err)
	}
	ids, err = s.NamespaceIDsByIdentity(ctx, []string{"Alice@Example.com", "tag:example"})
	if err != nil || !slices.Equal(ids, []int64{a.ID, b.ID}) {
		t.Fatalf("by login and tag = %v, %v", ids, err)
	}
	ids, err = s.NamespaceIDsByIdentity(ctx, []string{"bob@example.com"})
	if err != nil || len(ids) != 0 {
		t.Fatalf("unmapped = %v, %v", ids, err)
	}
	ids, err = s.NamespaceIDsByIdentity(ctx, nil)
	if err != nil || len(ids) != 0 {
		t.Fatalf("none = %v, %v", ids, err)
	}

	if err := s.RemoveNamespaceIdentity(ctx, a.ID, "TAG:example"); err != nil {
		t.Fatal(err)
	}
	isErr(t, s.RemoveNamespaceIdentity(ctx, a.ID, "tag:example"), ErrNotFound)

	// Deleting the namespace drops its mappings.
	if err := s.DeleteNamespace(ctx, a.ID); err != nil {
		t.Fatal(err)
	}
	ids, err = s.NamespaceIDsByIdentity(ctx, []string{"alice@example.com"})
	if err != nil || len(ids) != 0 {
		t.Fatalf("after delete = %v, %v", ids, err)
	}
}

// A database at 0006 gets 0007 on the next start and keeps its data.
func TestIdentitiesMigrationAppliesOn0006(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	for _, q := range []string{"DROP TABLE namespace_identities", "DELETE FROM schema_migrations WHERE version = 7"} {
		if _, err := s.db.ExecContext(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.CreateNamespace(ctx, &Namespace{Slug: "keep", Name: "Keep"}); err != nil {
		t.Fatal(err)
	}
	if got := appliedVersions(t, s); slices.Contains(got, 7) {
		t.Fatalf("setup: versions %v", got)
	}
	if err := s.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if got := appliedVersions(t, s); !slices.Contains(got, 7) {
		t.Fatalf("versions after: %v", got)
	}
	ns, err := s.GetNamespaceBySlug(ctx, "keep")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.AddNamespaceIdentity(ctx, ns.ID, "a@example.com"); err != nil {
		t.Fatal(err)
	}
}
