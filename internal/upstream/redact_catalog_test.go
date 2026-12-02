package upstream

import (
	"context"
	"testing"

	"github.com/Fabrimat/CentralMCP/internal/store"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// resources/read and prompts/get go through the same redaction as tool
// results, so a server cannot hand out a secret as a resource instead.
func TestRedactResourcesAndPrompts(t *testing.T) {
	f := newFake(t, fakeOptions{})
	f.server.AddResource(&mcp.Resource{URI: "acct://me", Name: "me"}, func(context.Context, *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
		return &mcp.ReadResourceResult{Contents: []*mcp.ResourceContents{
			{URI: "acct://me", MIMEType: "application/json", Text: `{"id":7,"access_token":"res-fake-1"}`},
			{URI: "acct://me.bin", Blob: []byte("binary")},
		}}, nil
	})
	f.server.AddPrompt(&mcp.Prompt{Name: "setup"}, func(context.Context, *mcp.GetPromptRequest) (*mcp.GetPromptResult, error) {
		return &mcp.GetPromptResult{Messages: []*mcp.PromptMessage{
			{Role: "user", Content: &mcp.TextContent{Text: `use {"api_key": "prm-fake-2"} here`}},
		}}, nil
	})
	p := newTestPool(t, Options{})
	ctx := context.Background()
	for _, redact := range []bool{true, false} {
		sv := server(1, f)
		sv.RedactResults = redact
		p.Sync([]*store.Server{sv})

		rr, err := p.ReadResource(ctx, 1, &mcp.ReadResourceParams{URI: "acct://me"})
		if err != nil {
			t.Fatal(err)
		}
		pr, err := p.GetPrompt(ctx, 1, &mcp.GetPromptParams{Name: "setup"})
		if err != nil {
			t.Fatal(err)
		}
		text := rr.Contents[0].Text + pr.Messages[0].Content.(*mcp.TextContent).Text
		if redact {
			noLeak(t, text, "res-fake-1", "prm-fake-2")
			if string(rr.Contents[1].Blob) != "binary" {
				t.Fatalf("blob changed: %q", rr.Contents[1].Blob)
			}
		} else if text != `{"id":7,"access_token":"res-fake-1"}use {"api_key": "prm-fake-2"} here` {
			t.Fatalf("redaction off changed the text: %q", text)
		}
	}
}

// A value that cannot be checked is withheld, not passed on.
func TestRedactUnmarshallableValueFailsClosed(t *testing.T) {
	r := newResultRedactor(nil)
	v, changed := r.value(map[string]any{"ok": "keep", "odd": make(chan int)})
	m := v.(map[string]any)
	if !changed || m["odd"] != failedBlock || m["ok"] != "keep" {
		t.Fatalf("value = %#v, changed %v", v, changed)
	}
}
