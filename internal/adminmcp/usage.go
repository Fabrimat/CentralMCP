package adminmcp

import (
	"context"
	"fmt"
	"time"
)

type usageIn struct {
	Hours int `json:"hours,omitempty" jsonschema:"the period, in hours back from now: 1 to 720, default 24"`
}

type toolUsageInfo struct {
	Server   string           `json:"server"`
	Tool     string           `json:"untrusted_upstream_name" jsonschema:"tool name as called, truncated"`
	Calls    int64            `json:"calls"`
	NotOK    int64            `json:"not_ok" jsonschema:"calls whose outcome was not ok"`
	Outcomes map[string]int64 `json:"outcomes" jsonschema:"calls per outcome: ok, tool_error, error, unavailable, timeout, disabled, canceled"`
	AvgMs    int64            `json:"avg_ms"`
	MaxMs    int64            `json:"max_ms"`
	Last     string           `json:"last_call"`
}

type callerUsageInfo struct {
	Namespace string `json:"namespace"`
	KeyPrefix string `json:"key_prefix,omitempty" jsonschema:"display prefix of the namespace API key"`
	Identity  string `json:"tailnet_identity,omitempty"`
	Calls     int64  `json:"calls"`
	NotOK     int64  `json:"not_ok"`
	Last      string `json:"last_call"`
}

type usageOut struct {
	Enabled bool              `json:"enabled" jsonschema:"false when the tool call log is off (CENTRALMCP_CALL_LOG)"`
	Hours   int               `json:"hours"`
	Tools   []toolUsageInfo   `json:"tools"`
	Callers []callerUsageInfo `json:"callers"`
}

const maxUsageRows = 200

func (h *Handler) registerUsageTools() {
	tool(h, "tool_usage",
		"Summarise the tool call log: calls per server and tool (with outcomes and durations) and per caller, over the last hours (default 24). Only metadata is logged, never arguments or results."+untrustedNote,
		true, func(ctx context.Context, in usageIn) (usageOut, string, error) {
			hours := in.Hours
			if hours <= 0 {
				hours = 24
			}
			hours = min(hours, 720)
			out := usageOut{Enabled: h.opts.Usage != nil, Hours: hours, Tools: []toolUsageInfo{}, Callers: []callerUsageInfo{}}
			if !out.Enabled {
				return out, "The tool call log is off: set CENTRALMCP_CALL_LOG=true and restart.", nil
			}
			since := time.Now().Add(-time.Duration(hours) * time.Hour)
			tools, err := h.opts.Usage.ToolUsageSince(ctx, since)
			if err != nil {
				return out, "", err
			}
			callers, err := h.opts.Usage.CallerUsageSince(ctx, since)
			if err != nil {
				return out, "", err
			}
			var total int64
			for i, u := range tools {
				total += u.Calls
				if i >= maxUsageRows {
					continue
				}
				out.Tools = append(out.Tools, toolUsageInfo{
					Server: u.Server, Tool: cut(u.Tool, maxNameText), Calls: u.Calls, NotOK: u.Failed,
					Outcomes: u.Outcomes, AvgMs: u.AvgMs, MaxMs: u.MaxMs, Last: stamp(u.Last),
				})
			}
			for i, c := range callers {
				if i >= maxUsageRows {
					break
				}
				out.Callers = append(out.Callers, callerUsageInfo{
					Namespace: c.Namespace, KeyPrefix: c.KeyPrefix, Identity: c.Identity,
					Calls: c.Calls, NotOK: c.Failed, Last: stamp(c.Last),
				})
			}
			return out, fmt.Sprintf("%d calls in the last %d hours, %d tools.", total, hours, len(tools)), nil
		})
}
