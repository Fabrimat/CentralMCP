package store

import (
	"context"
	"strings"
	"testing"
)

func TestNamespaceCRUD(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()

	ns := &Namespace{Slug: "work", Name: "Work"}
	if err := s.CreateNamespace(ctx, ns); err != nil {
		t.Fatal(err)
	}
	if ns.ID == 0 {
		t.Fatal("no ID")
	}
	got, err := s.GetNamespace(ctx, ns.ID)
	if err != nil || *got != *ns {
		t.Fatalf("GetNamespace = %+v, %v", got, err)
	}

	ns.Slug, ns.Name = "job", "Job"
	if err := s.UpdateNamespace(ctx, ns); err != nil {
		t.Fatal(err)
	}
	got, err = s.GetNamespaceBySlug(ctx, "job")
	if err != nil || *got != *ns {
		t.Fatalf("GetNamespaceBySlug = %+v, %v", got, err)
	}
	_, err = s.GetNamespaceBySlug(ctx, "work")
	isErr(t, err, ErrNotFound)

	if err := s.CreateNamespace(ctx, &Namespace{Slug: "home", Name: "Home"}); err != nil {
		t.Fatal(err)
	}
	list, err := s.ListNamespaces(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 2 || list[0].Slug != "home" || list[1].Slug != "job" {
		t.Fatalf("ListNamespaces = %+v", list)
	}

	isErr(t, s.CreateNamespace(ctx, &Namespace{Slug: "home", Name: "Again"}), ErrConflict)
	ns.Slug = "home"
	isErr(t, s.UpdateNamespace(ctx, ns), ErrConflict)

	if err := s.DeleteNamespace(ctx, list[0].ID); err != nil {
		t.Fatal(err)
	}
	_, err = s.GetNamespace(ctx, list[0].ID)
	isErr(t, err, ErrNotFound)
	isErr(t, s.DeleteNamespace(ctx, list[0].ID), ErrNotFound)
	isErr(t, s.UpdateNamespace(ctx, &Namespace{ID: 999, Slug: "x", Name: "X"}), ErrNotFound)
}

func TestNamespaceValidation(t *testing.T) {
	s := newTestStore(t)
	for _, ns := range []*Namespace{
		{Slug: "", Name: "x"},
		{Slug: "Upper", Name: "x"},
		{Slug: "with space", Name: "x"},
		{Slug: "-lead", Name: "x"},
		{Slug: "a/b", Name: "x"},
		{Slug: "ok", Name: ""},
	} {
		isErr(t, s.CreateNamespace(context.Background(), ns), ErrInvalid)
	}
}

func TestNamespaceServers(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()

	ns := &Namespace{Slug: "dev", Name: "Dev"}
	if err := s.CreateNamespace(ctx, ns); err != nil {
		t.Fatal(err)
	}
	var ids []int64
	for _, name := range []string{"c-server", "a-server", "b-server"} {
		sv := staticServer(name)
		if err := s.CreateServer(ctx, sv); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, sv.ID)
	}

	names := func() []string {
		t.Helper()
		list, err := s.ListNamespaceServers(ctx, ns.ID)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, sv := range list {
			out = append(out, sv.Name)
		}
		return out
	}
	eq := func(got []string, want ...string) {
		t.Helper()
		if len(got) != len(want) {
			t.Fatalf("servers = %v, want %v", got, want)
		}
		for i := range got {
			if got[i] != want[i] {
				t.Fatalf("servers = %v, want %v", got, want)
			}
		}
	}

	eq(names())
	if err := s.AddNamespaceServer(ctx, ns.ID, ids[0]); err != nil {
		t.Fatal(err)
	}
	if err := s.AddNamespaceServer(ctx, ns.ID, ids[1]); err != nil {
		t.Fatal(err)
	}
	// Adding twice is a no-op.
	if err := s.AddNamespaceServer(ctx, ns.ID, ids[1]); err != nil {
		t.Fatal(err)
	}
	eq(names(), "a-server", "c-server")

	// Listed servers carry their opened secrets.
	list, _ := s.ListNamespaceServers(ctx, ns.ID)
	if list[0].StaticBearer != "bearer-a-server" {
		t.Fatalf("secret not opened: %+v", list[0])
	}

	isErr(t, s.AddNamespaceServer(ctx, ns.ID, 999), ErrNotFound)
	isErr(t, s.AddNamespaceServer(ctx, 999, ids[0]), ErrNotFound)

	if err := s.RemoveNamespaceServer(ctx, ns.ID, ids[0]); err != nil {
		t.Fatal(err)
	}
	eq(names(), "a-server")
	isErr(t, s.RemoveNamespaceServer(ctx, ns.ID, ids[0]), ErrNotFound)

	if err := s.SetNamespaceServers(ctx, ns.ID, []int64{ids[2], ids[0], ids[2]}); err != nil {
		t.Fatal(err)
	}
	eq(names(), "b-server", "c-server")

	// A bad ID rolls the whole replacement back.
	isErr(t, s.SetNamespaceServers(ctx, ns.ID, []int64{ids[1], 999}), ErrNotFound)
	eq(names(), "b-server", "c-server")
	isErr(t, s.SetNamespaceServers(ctx, 999, nil), ErrNotFound)

	// Deleting a server removes its mappings.
	if err := s.DeleteServer(ctx, ids[2]); err != nil {
		t.Fatal(err)
	}
	eq(names(), "c-server")

	if err := s.SetNamespaceServers(ctx, ns.ID, nil); err != nil {
		t.Fatal(err)
	}
	eq(names())

	// Deleting a namespace removes its mappings.
	if err := s.AddNamespaceServer(ctx, ns.ID, ids[0]); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteNamespace(ctx, ns.ID); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := s.db.QueryRow("SELECT COUNT(*) FROM namespace_servers").Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatalf("%d mappings left after namespace delete", n)
	}
}

func TestNamespaceKeepUnavailableTools(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	on := &Namespace{Slug: "on", Name: "On", KeepUnavailableTools: true}
	off := &Namespace{Slug: "off", Name: "Off"}
	for _, ns := range []*Namespace{on, off} {
		if err := s.CreateNamespace(ctx, ns); err != nil {
			t.Fatal(err)
		}
	}
	for _, want := range []*Namespace{on, off} {
		got, err := s.GetNamespace(ctx, want.ID)
		if err != nil || got.KeepUnavailableTools != want.KeepUnavailableTools {
			t.Fatalf("GetNamespace(%s) = %+v, %v", want.Slug, got, err)
		}
	}
	off.KeepUnavailableTools = true
	if err := s.UpdateNamespace(ctx, off); err != nil {
		t.Fatal(err)
	}
	list, _ := s.ListNamespaces(ctx)
	for _, ns := range list {
		if !ns.KeepUnavailableTools {
			t.Fatalf("%s: keep = false after update", ns.Slug)
		}
	}
	got, _ := s.GetNamespaceBySlug(ctx, "off")
	if !got.KeepUnavailableTools {
		t.Fatal("GetNamespaceBySlug lost the flag")
	}
}

func TestNamespaceLazyTools(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	lazy := &Namespace{Slug: "lazy", Name: "Lazy", LazyTools: true}
	plain := &Namespace{Slug: "plain", Name: "Plain"}
	for _, ns := range []*Namespace{lazy, plain} {
		if err := s.CreateNamespace(ctx, ns); err != nil {
			t.Fatal(err)
		}
	}
	for _, want := range []*Namespace{lazy, plain} {
		got, err := s.GetNamespace(ctx, want.ID)
		if err != nil || got.LazyTools != want.LazyTools {
			t.Fatalf("GetNamespace(%s) = %+v, %v", want.Slug, got, err)
		}
	}
	plain.LazyTools = true
	lazy.LazyTools = false
	for _, ns := range []*Namespace{lazy, plain} {
		if err := s.UpdateNamespace(ctx, ns); err != nil {
			t.Fatal(err)
		}
	}
	got, _ := s.GetNamespaceBySlug(ctx, "plain")
	if !got.LazyTools {
		t.Fatal("update lost the flag")
	}
	list, _ := s.ListNamespaces(ctx)
	for _, ns := range list {
		if ns.LazyTools != (ns.Slug == "plain") {
			t.Fatalf("%s: lazy = %v", ns.Slug, ns.LazyTools)
		}
	}
}

func TestNamespaceDescription(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	ns := &Namespace{Slug: "d", Name: "D", Description: "Use me for notes."}
	if err := s.CreateNamespace(ctx, ns); err != nil {
		t.Fatal(err)
	}
	got, _ := s.GetNamespaceBySlug(ctx, "d")
	if got.Description != "Use me for notes." {
		t.Fatalf("got %q", got.Description)
	}
	got.Description = "Changed."
	if err := s.UpdateNamespace(ctx, got); err != nil {
		t.Fatal(err)
	}
	if got, _ = s.GetNamespace(ctx, got.ID); got.Description != "Changed." {
		t.Fatalf("after update %q", got.Description)
	}
	// The limit counts characters, not bytes.
	got.Description = strings.Repeat("é", MaxDescriptionChars)
	if err := s.UpdateNamespace(ctx, got); err != nil {
		t.Fatalf("exactly the limit: %v", err)
	}
	got.Description += "é"
	isErr(t, s.UpdateNamespace(ctx, got), ErrInvalid)
	isErr(t, s.CreateNamespace(ctx, &Namespace{Slug: "e", Name: "E", Description: strings.Repeat("x", MaxDescriptionChars+1)}), ErrInvalid)
}
