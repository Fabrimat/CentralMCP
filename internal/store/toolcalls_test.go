package store

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestToolCallLog(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Millisecond)
	calls := []ToolCall{
		{At: now.Add(-2 * time.Hour), Namespace: "dev", Server: "gh", Tool: "search", Duration: 100 * time.Millisecond, Outcome: "ok", KeyID: 1, KeyPrefix: "cmcp_ab"},
		{At: now.Add(-time.Hour), Namespace: "dev", Server: "gh", Tool: "search", Duration: 300 * time.Millisecond, Outcome: "timeout", KeyID: 1, KeyPrefix: "cmcp_ab"},
		{At: now, Namespace: "dev", Server: "gh", Tool: "search", Duration: 200 * time.Millisecond, Outcome: "ok", Identity: "tag:bot"},
		{At: now, Namespace: "ops", Server: "db", Tool: strings.Repeat("x", 300), Duration: time.Second, Outcome: "ok", KeyID: 2, KeyPrefix: "cmcp_cd"},
		{At: now.Add(-48 * time.Hour), Namespace: "dev", Server: "gh", Tool: "old", Outcome: "ok", KeyID: 1, KeyPrefix: "cmcp_ab"},
	}
	if err := st.InsertToolCalls(ctx, calls); err != nil {
		t.Fatal(err)
	}

	tools, err := st.ToolUsageSince(ctx, now.Add(-24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if len(tools) != 2 {
		t.Fatalf("tools = %+v", tools)
	}
	gh := tools[0]
	if gh.Server != "gh" || gh.Tool != "search" || gh.Calls != 3 || gh.Failed != 1 || gh.Outcomes["timeout"] != 1 ||
		gh.AvgMs != 200 || gh.MaxMs != 300 || !gh.Last.Equal(now) {
		t.Fatalf("gh = %+v", gh)
	}
	if n := len([]rune(tools[1].Tool)); n != MaxToolNameLen {
		t.Fatalf("tool name kept %d characters", n)
	}

	callers, err := st.CallerUsageSince(ctx, now.Add(-24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if len(callers) != 3 || callers[0].KeyPrefix != "cmcp_ab" || callers[0].Calls != 2 || callers[0].Failed != 1 {
		t.Fatalf("callers = %+v", callers[0])
	}

	// Pruning: by age first, then down to the row limit, oldest first.
	n, err := st.PruneToolCalls(ctx, now.Add(-24*time.Hour), 2)
	if err != nil || n != 3 {
		t.Fatalf("pruned %d, %v", n, err)
	}
	if c, _ := st.CountToolCalls(ctx); c != 2 {
		t.Fatalf("%d rows left", c)
	}
	tools, _ = st.ToolUsageSince(ctx, time.Time{})
	for _, u := range tools {
		if !u.Last.Equal(now) {
			t.Fatalf("a newer call was pruned before an older one: %+v", u)
		}
	}
}
