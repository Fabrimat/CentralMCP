package store

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestAdminKeys(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()

	if _, _, err := s.CreateAdminKey(ctx, " "); !errors.Is(err, ErrInvalid) {
		t.Fatalf("blank name: %v", err)
	}
	k, plain, err := s.CreateAdminKey(ctx, "ci")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(plain, AdminKeyPrefix) || len(plain) != len(AdminKeyPrefix)+43 {
		t.Fatalf("key = %q", plain)
	}
	if k.Prefix != plain[:len(AdminKeyPrefix)+8] || strings.Contains(k.Prefix, plain[len(k.Prefix):]) {
		t.Fatalf("prefix = %q", k.Prefix)
	}

	got, err := s.LookupAdminKey(ctx, plain)
	if err != nil || got.ID != k.ID || got.Name != "ci" || !got.LastUsedAt.IsZero() {
		t.Fatalf("lookup = %+v, %v", got, err)
	}
	if _, err := s.LookupAdminKey(ctx, plain+"x"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("wrong key: %v", err)
	}

	at := time.Now().Add(-time.Minute).Truncate(time.Second)
	if err := s.TouchAdminKey(ctx, k.ID, at); err != nil {
		t.Fatal(err)
	}
	if got, _ = s.GetAdminKey(ctx, k.ID); !got.LastUsedAt.Equal(at) {
		t.Fatalf("last used = %v", got.LastUsedAt)
	}
	if list, _ := s.ListAdminKeys(ctx); len(list) != 1 {
		t.Fatalf("list = %v", list)
	}

	// A namespace key is not an admin key and the other way round.
	ns := &Namespace{Slug: "n", Name: "N"}
	if err := s.CreateNamespace(ctx, ns); err != nil {
		t.Fatal(err)
	}
	_, nsKey, _ := s.CreateAPIKey(ctx, ns.ID, "k")
	if _, err := s.LookupAdminKey(ctx, nsKey); !errors.Is(err, ErrNotFound) {
		t.Fatalf("namespace key opened as admin key: %v", err)
	}
	if _, err := s.LookupAPIKey(ctx, plain); !errors.Is(err, ErrNotFound) {
		t.Fatalf("admin key opened as namespace key: %v", err)
	}

	if err := s.DeleteAdminKey(ctx, k.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.LookupAdminKey(ctx, plain); !errors.Is(err, ErrNotFound) {
		t.Fatalf("revoked key: %v", err)
	}
	if err := s.DeleteAdminKey(ctx, k.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("second delete: %v", err)
	}
}
