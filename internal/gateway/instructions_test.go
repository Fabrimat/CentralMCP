package gateway

import (
	"context"
	"testing"
)

func TestNamespaceDescriptionIsServedAsInstructions(t *testing.T) {
	e := newEnv(t)
	e.addServer("a", newFakeUpstream(t, "a:"))
	ctx := context.Background()
	e.addNamespace("n", "a")
	ns, _ := e.st.GetNamespaceBySlug(ctx, "n")
	ns.Description = "Use this namespace for notes."
	if err := e.st.UpdateNamespace(ctx, ns); err != nil {
		t.Fatal(err)
	}
	e.reload()

	first, err := e.connect("n", e.keys["n"], "")
	if err != nil {
		t.Fatal(err)
	}
	if got := first.cs.InitializeResult().Instructions; got != "Use this namespace for notes." {
		t.Fatalf("instructions = %q", got)
	}

	// A changed description reaches new sessions; the open one keeps its
	// text and keeps working.
	ns.Description = "Changed text."
	if err := e.st.UpdateNamespace(ctx, ns); err != nil {
		t.Fatal(err)
	}
	e.reload()
	second, err := e.connect("n", e.keys["n"], "")
	if err != nil {
		t.Fatal(err)
	}
	if got := second.cs.InitializeResult().Instructions; got != "Changed text." {
		t.Fatalf("new session instructions = %q", got)
	}
	if got := first.cs.InitializeResult().Instructions; got != "Use this namespace for notes." {
		t.Fatalf("open session instructions changed to %q", got)
	}
	if names := first.toolNames(t); len(names) != 1 {
		t.Fatalf("open session tools = %v", names)
	}

	// Removing the description removes the instructions.
	ns.Description = ""
	if err := e.st.UpdateNamespace(ctx, ns); err != nil {
		t.Fatal(err)
	}
	e.reload()
	third, err := e.connect("n", e.keys["n"], "")
	if err != nil {
		t.Fatal(err)
	}
	if got := third.cs.InitializeResult().Instructions; got != "" {
		t.Fatalf("instructions = %q, want none", got)
	}
}
