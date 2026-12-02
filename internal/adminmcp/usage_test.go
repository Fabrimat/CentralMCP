package adminmcp

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/Fabrimat/CentralMCP/internal/store"
)

func TestToolUsage(t *testing.T) {
	off := newEnv(t)
	var out usageOut
	ok(t, off.connect(off.key), "tool_usage", nil, &out)
	if out.Enabled || len(out.Tools) != 0 {
		t.Fatalf("log off: %+v", out)
	}

	e := newEnvWith(t, func(o *Options, st *store.Store) { o.Usage = st })
	now := time.Now()
	long := strings.Repeat("t", 300)
	if err := e.st.InsertToolCalls(context.Background(), []store.ToolCall{
		{At: now, Namespace: "dev", Server: "gh", Tool: long, Duration: 10 * time.Millisecond, Outcome: "ok", KeyID: 1, KeyPrefix: "cmcp_ab"},
		{At: now, Namespace: "dev", Server: "gh", Tool: long, Duration: 30 * time.Millisecond, Outcome: "error", KeyID: 1, KeyPrefix: "cmcp_ab"},
		{At: now.Add(-3 * time.Hour), Namespace: "dev", Server: "gh", Tool: "older", Outcome: "ok", Identity: "tag:bot"},
	}); err != nil {
		t.Fatal(err)
	}
	cs := e.connect(e.key)
	out = usageOut{}
	ok(t, cs, "tool_usage", map[string]any{"hours": 1}, &out)
	if !out.Enabled || out.Hours != 1 || len(out.Tools) != 1 || len(out.Callers) != 1 {
		t.Fatalf("1 hour: %+v", out)
	}
	u := out.Tools[0]
	if u.Calls != 2 || u.NotOK != 1 || u.Outcomes["error"] != 1 || u.AvgMs != 20 || len([]rune(u.Tool)) > maxNameText+3 {
		t.Fatalf("tool row: %+v", u)
	}
	out = usageOut{}
	ok(t, cs, "tool_usage", map[string]any{"hours": 100000}, &out)
	if out.Hours != 720 || len(out.Tools) != 2 || len(out.Callers) != 2 {
		t.Fatalf("capped period: %+v", out)
	}
}
