package gateway

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/Fabrimat/CentralMCP/internal/store"
)

// Rules hide single prompts, resources and resource templates, and refuse
// reads and gets of what they cover, also when a template would match.
func TestRulesBlockPromptsAndResources(t *testing.T) {
	f := newFakeUpstream(t, "")
	addCatalog(f, "alpha")
	e := newEnv(t)
	e.addServer("alpha", f)
	e.addNamespace("dev", "alpha")
	e.reload()
	mc := mcp.NewClient(&mcp.Implementation{Name: "c", Version: "1"}, nil)
	cs, err := mc.Connect(context.Background(), &mcp.StreamableClientTransport{Endpoint: e.url("dev"),
		HTTPClient: &http.Client{Transport: headerTransport{key: e.keys["dev"], base: http.DefaultTransport}}, MaxRetries: -1}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer cs.Close()
	ctx := context.Background()
	if _, err := cs.ListPrompts(ctx, nil); err != nil { // warms the member up
		t.Fatal(err)
	}

	e.addRule("alpha", store.Rule{Target: store.RulePrompt, Pattern: "greet"})
	e.addRule("alpha", store.Rule{Target: store.RuleResource, Pattern: "file:///alpha.txt"})
	e.addRule("alpha", store.Rule{Target: store.RuleResource, Pattern: "alpha://items/7"})

	prompts, err := cs.ListPrompts(ctx, nil)
	if err != nil || len(prompts.Prompts) != 0 {
		t.Fatalf("prompts = %+v, %v", prompts, err)
	}
	if _, err := cs.GetPrompt(ctx, &mcp.GetPromptParams{Name: "alpha__greet"}); err == nil {
		t.Fatal("a blocked prompt answered")
	}
	res, err := cs.ListResources(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	var uris []string
	for _, r := range res.Resources {
		uris = append(uris, r.URI)
	}
	if !slices.Equal(uris, []string{"file:///shared.txt"}) {
		t.Fatalf("resources = %v", uris)
	}
	tpls, err := cs.ListResourceTemplates(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	// The template's URI template does not match the URI rule, so it is
	// listed; reads of URIs the rule covers are still refused.
	if len(tpls.ResourceTemplates) != 1 {
		t.Fatalf("templates = %+v", tpls.ResourceTemplates)
	}
	for _, uri := range []string{"file:///alpha.txt", "alpha://items/7"} {
		if _, err := cs.ReadResource(ctx, &mcp.ReadResourceParams{URI: uri}); err == nil {
			t.Fatalf("read of blocked %s succeeded", uri)
		}
	}
	for _, uri := range []string{"file:///shared.txt", "alpha://items/8"} {
		if r, err := cs.ReadResource(ctx, &mcp.ReadResourceParams{URI: uri}); err != nil || r.Contents[0].Text != "alpha:"+uri {
			t.Fatalf("%s = %+v, %v", uri, r, err)
		}
	}
	// A pattern that matches the URI template hides the template itself.
	e.addRule("alpha", store.Rule{Target: store.RuleResource, Pattern: "alpha://items/*"})
	tpls, _ = cs.ListResourceTemplates(ctx, nil)
	if len(tpls.ResourceTemplates) != 0 {
		t.Fatalf("templates after the template rule = %+v", tpls.ResourceTemplates)
	}
}

// The pool refuses blocked prompts and resources itself.
func TestPoolRefusesBlockedPromptsAndResources(t *testing.T) {
	f := newFakeUpstream(t, "")
	addCatalog(f, "alpha")
	e := newEnv(t)
	e.addServer("alpha", f)
	e.addNamespace("dev", "alpha")
	e.addRule("alpha", store.Rule{Target: store.RulePrompt, Pattern: "gr*"})
	e.addRule("alpha", store.Rule{Target: store.RuleResource, Pattern: "file:///*"})
	ctx := context.Background()
	id := e.svIDs["alpha"]
	if _, err := e.pool.GetPrompt(ctx, id, &mcp.GetPromptParams{Name: "greet"}); err == nil || !strings.Contains(err.Error(), "blocked") {
		t.Fatalf("prompt: %v", err)
	}
	if _, err := e.pool.ReadResource(ctx, id, &mcp.ReadResourceParams{URI: "file:///shared.txt"}); err == nil || !strings.Contains(err.Error(), "blocked") {
		t.Fatalf("resource: %v", err)
	}
	if _, err := e.pool.ReadResource(ctx, id, &mcp.ReadResourceParams{URI: "alpha://items/1"}); err != nil {
		t.Fatalf("allowed read: %v", err)
	}
}
