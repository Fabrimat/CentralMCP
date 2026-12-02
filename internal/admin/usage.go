package admin

import (
	"net/http"
	"time"

	"github.com/Fabrimat/CentralMCP/internal/store"
)

// usagePeriods are the periods the usage page offers, in display order.
var usagePeriods = []struct {
	Key   string
	Label string
	Span  time.Duration
}{
	{"24h", "Last 24 hours", 24 * time.Hour},
	{"7d", "Last 7 days", 7 * 24 * time.Hour},
	{"30d", "Last 30 days", 30 * 24 * time.Hour},
}

type usageView struct {
	Enabled bool
	Period  string
	Periods []struct{ Key, Label string }
	Tools   []*store.ToolUsage
	Callers []*store.CallerUsage
	Total   int64
	Failed  int64
	Dropped uint64
}

// usage shows the tool call log: calls per server and tool, and per caller.
// Tool names are upstream text; html/template escapes them.
func (a *Admin) usage(w http.ResponseWriter, r *http.Request) {
	v := &usageView{Enabled: a.opts.Usage != nil, Period: "24h"}
	span := usagePeriods[0].Span
	for _, p := range usagePeriods {
		v.Periods = append(v.Periods, struct{ Key, Label string }{p.Key, p.Label})
		if r.URL.Query().Get("period") == p.Key {
			v.Period, span = p.Key, p.Span
		}
	}
	if v.Enabled {
		since := time.Now().Add(-span)
		var err error
		if v.Tools, err = a.opts.Usage.ToolUsageSince(r.Context(), since); err != nil {
			a.fail(w, r, err)
			return
		}
		if v.Callers, err = a.opts.Usage.CallerUsageSince(r.Context(), since); err != nil {
			a.fail(w, r, err)
			return
		}
		for _, u := range v.Tools {
			v.Total += u.Calls
			v.Failed += u.Failed
		}
		if a.opts.CallLogDropped != nil {
			v.Dropped = a.opts.CallLogDropped()
		}
	}
	a.render(w, r, http.StatusOK, "usage", page{Title: "Usage", Nav: "usage", Data: v})
}
