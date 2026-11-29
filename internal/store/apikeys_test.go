package store

import (
	"bytes"
	"context"
	"encoding/base64"
	"strings"
	"testing"
	"time"
)

func TestGenerateAPIKey(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 100; i++ {
		k, err := GenerateAPIKey()
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(k, APIKeyPrefix) {
			t.Fatalf("key %q lacks prefix", k)
		}
		raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(k, APIKeyPrefix))
		if err != nil || len(raw) != 32 {
			t.Fatalf("key %q is not base64url of 32 bytes: %v", k, err)
		}
		if seen[k] {
			t.Fatal("duplicate key")
		}
		seen[k] = true
	}
}

func TestAPIKeyLifecycle(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	ns := &Namespace{Slug: "dev", Name: "Dev"}
	if err := s.CreateNamespace(ctx, ns); err != nil {
		t.Fatal(err)
	}

	k, plain, err := s.CreateAPIKey(ctx, ns.ID, "laptop")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(plain, APIKeyPrefix) || !strings.HasPrefix(plain, k.Prefix) || len(k.Prefix) != 13 {
		t.Fatalf("key %q, prefix %q", plain, k.Prefix)
	}
	if k.ID == 0 || k.NamespaceID != ns.ID || k.CreatedAt.IsZero() || !k.LastUsedAt.IsZero() {
		t.Fatalf("record = %+v", k)
	}

	// The plaintext is never stored.
	var hash []byte
	if err := s.db.QueryRow("SELECT hash FROM api_keys WHERE id = ?", k.ID).Scan(&hash); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(hash, HashAPIKey(plain)) {
		t.Fatal("stored hash is not SHA-256 of the key")
	}
	secretPart := strings.TrimPrefix(plain, k.Prefix)
	var hits int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM api_keys
		WHERE instr(name, ?) > 0 OR instr(prefix, ?) > 0 OR instr(CAST(hash AS TEXT), ?) > 0`,
		secretPart, secretPart, secretPart).Scan(&hits); err != nil {
		t.Fatal(err)
	}
	if hits != 0 {
		t.Fatal("plaintext key found in the database")
	}

	got, err := s.LookupAPIKey(ctx, plain)
	if err != nil {
		t.Fatal(err)
	}
	if *got != *k {
		t.Fatalf("LookupAPIKey = %+v, want %+v", got, k)
	}
	for _, wrong := range []string{"", plain + "x", plain[:len(plain)-1], strings.ToUpper(plain), "cmcp_nope"} {
		_, err := s.LookupAPIKey(ctx, wrong)
		isErr(t, err, ErrNotFound)
	}

	byID, err := s.GetAPIKey(ctx, k.ID)
	if err != nil || *byID != *k {
		t.Fatalf("GetAPIKey = %+v, %v", byID, err)
	}

	used := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	if err := s.TouchAPIKey(ctx, k.ID, used); err != nil {
		t.Fatal(err)
	}
	if err := s.RenameAPIKey(ctx, k.ID, "desktop"); err != nil {
		t.Fatal(err)
	}
	byID, err = s.GetAPIKey(ctx, k.ID)
	if err != nil {
		t.Fatal(err)
	}
	if byID.Name != "desktop" || !byID.LastUsedAt.Equal(used) {
		t.Fatalf("after touch/rename = %+v", byID)
	}
	isErr(t, s.RenameAPIKey(ctx, k.ID, " "), ErrInvalid)
	isErr(t, s.RenameAPIKey(ctx, 999, "x"), ErrNotFound)
	isErr(t, s.TouchAPIKey(ctx, 999, used), ErrNotFound)

	k2, _, err := s.CreateAPIKey(ctx, ns.ID, "phone")
	if err != nil {
		t.Fatal(err)
	}
	list, err := s.ListAPIKeys(ctx, ns.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 2 || list[0].ID != k.ID || list[1].ID != k2.ID {
		t.Fatalf("ListAPIKeys = %+v", list)
	}

	if err := s.DeleteAPIKey(ctx, k.ID); err != nil {
		t.Fatal(err)
	}
	_, err = s.LookupAPIKey(ctx, plain)
	isErr(t, err, ErrNotFound)
	isErr(t, s.DeleteAPIKey(ctx, k.ID), ErrNotFound)
	_, err = s.GetAPIKey(ctx, k.ID)
	isErr(t, err, ErrNotFound)
}

func TestAPIKeyNamespaceRules(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()

	_, _, err := s.CreateAPIKey(ctx, 999, "orphan")
	isErr(t, err, ErrNotFound)

	ns := &Namespace{Slug: "dev", Name: "Dev"}
	if err := s.CreateNamespace(ctx, ns); err != nil {
		t.Fatal(err)
	}
	_, _, err = s.CreateAPIKey(ctx, ns.ID, "")
	isErr(t, err, ErrInvalid)

	_, plain, err := s.CreateAPIKey(ctx, ns.ID, "laptop")
	if err != nil {
		t.Fatal(err)
	}
	// Deleting the namespace revokes its keys.
	if err := s.DeleteNamespace(ctx, ns.ID); err != nil {
		t.Fatal(err)
	}
	_, err = s.LookupAPIKey(ctx, plain)
	isErr(t, err, ErrNotFound)
}
