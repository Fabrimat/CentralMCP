package admin

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/Fabrimat/CentralMCP/internal/store"
)

func TestUsagePage(t *testing.T) {
	off := newEnv(t)
	off.login()
	if resp, body := off.get("/admin/usage"); resp.StatusCode != 200 || !strings.Contains(body, "CENTRALMCP_CALL_LOG=true") {
		t.Fatalf("log off: %d\n%s", resp.StatusCode, body)
	}

	e := newEnvWith(t, func(o *Options, st *store.Store) {
		o.Usage = st
		o.CallLogDropped = func() uint64 { return 7 }
	})
	e.login()
	now := time.Now()
	err := e.st.InsertToolCalls(context.Background(), []store.ToolCall{
		{At: now, Namespace: "dev", Server: "gh", Tool: "<script>alert(1)</script>", Duration: 40 * time.Millisecond, Outcome: "ok", KeyID: 1, KeyPrefix: "cmcp_ab12"},
		{At: now, Namespace: "dev", Server: "gh", Tool: "<script>alert(1)</script>", Duration: 60 * time.Millisecond, Outcome: "timeout", Identity: "tag:bot"},
		{At: now.Add(-48 * time.Hour), Namespace: "dev", Server: "old", Tool: "gone", Outcome: "ok"},
	})
	if err != nil {
		t.Fatal(err)
	}
	resp, body := e.get("/admin/usage")
	if resp.StatusCode != 200 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	for _, want := range []string{"2 calls, 1 not ok.", "7 calls were not recorded", "&lt;script&gt;alert(1)&lt;/script&gt;", "50 ms", "cmcp_ab12...", "tag:bot", "timeout 1"} {
		if !strings.Contains(body, want) {
			t.Errorf("missing %q", want)
		}
	}
	if strings.Contains(body, "<script>alert") || strings.Contains(body, ">gone<") {
		t.Fatalf("unescaped tool name or a call outside the period:\n%s", body)
	}
	if _, body := e.get("/admin/usage?period=7d"); !strings.Contains(body, "gone") {
		t.Fatal("7 day period misses the older call")
	}
}
