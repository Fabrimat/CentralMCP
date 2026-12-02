package store

import (
	"context"
	"testing"
)

func TestServerCatalogs(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	sv := &Server{Name: "one", URL: "https://one.test/mcp", Transport: TransportStreamableHTTP, AuthMode: AuthNone, Enabled: true}
	if err := s.CreateServer(ctx, sv); err != nil {
		t.Fatal(err)
	}
	_, err := s.GetServerCatalog(ctx, sv.ID)
	isErr(t, err, ErrNotFound)

	if err := s.PutServerCatalog(ctx, &ServerCatalog{ServerID: sv.ID, URL: sv.URL, ToolsJSON: `[{"name":"a"}]`}); err != nil {
		t.Fatal(err)
	}
	// Putting again replaces it.
	if err := s.PutServerCatalog(ctx, &ServerCatalog{ServerID: sv.ID, URL: "https://other.test/mcp", ToolsJSON: `[]`}); err != nil {
		t.Fatal(err)
	}
	got, err := s.GetServerCatalog(ctx, sv.ID)
	if err != nil || got.URL != "https://other.test/mcp" || got.ToolsJSON != "[]" || got.UpdatedAt.IsZero() {
		t.Fatalf("got %+v, %v", got, err)
	}
	list, err := s.ListServerCatalogs(ctx)
	if err != nil || len(list) != 1 {
		t.Fatalf("list = %v, %v", list, err)
	}
	isErr(t, s.PutServerCatalog(ctx, &ServerCatalog{ServerID: 999, URL: "x", ToolsJSON: "[]"}), ErrNotFound)

	// Deleting the server deletes its catalog.
	if err := s.DeleteServer(ctx, sv.ID); err != nil {
		t.Fatal(err)
	}
	if list, _ := s.ListServerCatalogs(ctx); len(list) != 0 {
		t.Fatalf("catalog survived its server: %v", list)
	}
}
