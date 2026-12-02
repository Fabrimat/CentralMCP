// Package metrics serves the gateway's metrics in the Prometheus text
// format, with the standard library only.
//
// Labels are bounded on purpose: series are labelled by server name (the
// configured servers) and by a fixed set of outcomes and states, never by
// tool name or caller, which are unbounded or upstream text. Series of a
// server that no longer exists are dropped at the next scrape.
package metrics

import (
	"context"
	"crypto/subtle"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/http"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Fabrimat/CentralMCP/internal/oauth"
	"github.com/Fabrimat/CentralMCP/internal/store"
	"github.com/Fabrimat/CentralMCP/internal/upstream"
)

// Buckets are the upper bounds, in seconds, of the call duration histogram.
var Buckets = []float64{0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30, 60, 120}

// Sources are read at every scrape.
type Sources struct {
	Servers func(ctx context.Context) ([]*store.Server, error)
	Health  func() map[int64]upstream.Health
	// OAuth, if set, gives the token health of oauth servers.
	OAuth   func(ctx context.Context, sv *store.Server) oauth.Status
	Version string
	Started time.Time
}

// Metrics holds the call counters and serves the metrics page.
type Metrics struct {
	src   Sources
	token string
	log   *slog.Logger

	mu    sync.Mutex
	calls map[string]*serverCalls // by server name
}

type serverCalls struct {
	outcomes map[string]uint64
	buckets  []uint64 // cumulative counts per bucket, then +Inf
	sum      float64
	count    uint64
}

// New returns metrics over src. A non-empty token is required as
// "Authorization: Bearer <token>" on every scrape.
func New(src Sources, token string, log *slog.Logger) *Metrics {
	if log == nil {
		log = slog.Default()
	}
	return &Metrics{src: src, token: token, log: log, calls: map[string]*serverCalls{}}
}

// ObserveCall counts one tool call of server, its outcome (a fixed word
// such as "ok" or "timeout") and how long it took. It never blocks on I/O.
func (m *Metrics) ObserveCall(server, outcome string, d time.Duration) {
	m.mu.Lock()
	defer m.mu.Unlock()
	c := m.calls[server]
	if c == nil {
		c = &serverCalls{outcomes: map[string]uint64{}, buckets: make([]uint64, len(Buckets)+1)}
		m.calls[server] = c
	}
	c.outcomes[outcome]++
	s := d.Seconds()
	for i, b := range Buckets {
		if s <= b {
			c.buckets[i]++
		}
	}
	c.buckets[len(Buckets)]++
	c.sum += s
	c.count++
}

// ServeHTTP writes the metrics page.
func (m *Metrics) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if m.token != "" {
		got, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok || subtle.ConstantTimeCompare([]byte(strings.TrimSpace(got)), []byte(m.token)) != 1 {
			w.Header().Set("WWW-Authenticate", `Bearer realm="centralmcp-metrics"`)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	if err := m.write(ctx, w); err != nil {
		m.log.Warn("metrics: scrape incomplete", "err", err)
	}
}

func (m *Metrics) write(ctx context.Context, w io.Writer) error {
	p := &printer{w: w}
	p.help("centralmcp_build_info", "gauge", "Build information.")
	p.sample("centralmcp_build_info", labels("version", m.src.Version), 1)
	if !m.src.Started.IsZero() {
		p.help("centralmcp_start_time_seconds", "gauge", "Start time of the process, Unix seconds.")
		p.sample("centralmcp_start_time_seconds", "", float64(m.src.Started.Unix()))
	}
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	p.help("centralmcp_heap_alloc_bytes", "gauge", "Bytes of allocated heap objects.")
	p.sample("centralmcp_heap_alloc_bytes", "", float64(ms.HeapAlloc))
	p.help("centralmcp_sys_bytes", "gauge", "Bytes of memory obtained from the OS.")
	p.sample("centralmcp_sys_bytes", "", float64(ms.Sys))
	p.help("centralmcp_goroutines", "gauge", "Number of goroutines.")
	p.sample("centralmcp_goroutines", "", float64(runtime.NumGoroutine()))

	servers, err := m.src.Servers(ctx)
	if err != nil {
		p.help("centralmcp_database_up", "gauge", "Whether the database could be read for this scrape.")
		p.sample("centralmcp_database_up", "", 0)
		return fmt.Errorf("listing servers: %w", err)
	}
	p.help("centralmcp_database_up", "gauge", "Whether the database could be read for this scrape.")
	p.sample("centralmcp_database_up", "", 1)
	slices.SortFunc(servers, func(a, b *store.Server) int { return strings.Compare(a.Name, b.Name) })
	health := m.src.Health()

	p.help("centralmcp_upstream_state", "gauge", "1 for the current state of each server, 0 for the others.")
	for _, sv := range servers {
		state := health[sv.ID].State
		if !sv.Enabled {
			state = upstream.StateDisabled
		} else if state == "" {
			state = upstream.StateIdle
		}
		for _, s := range upstream.AllStates {
			v := 0.0
			if s == state {
				v = 1
			}
			p.sample("centralmcp_upstream_state", labels("server", sv.Name, "state", string(s)), v)
		}
	}
	p.help("centralmcp_upstream_tools", "gauge", "Tools in the cached list of each server.")
	for _, sv := range servers {
		p.sample("centralmcp_upstream_tools", labels("server", sv.Name), float64(health[sv.ID].Tools))
	}
	p.help("centralmcp_upstream_last_success_seconds", "gauge", "Last successful connect, call or refresh of each server, Unix seconds; absent when there was none.")
	for _, sv := range servers {
		if t := health[sv.ID].LastSuccess; !t.IsZero() {
			p.sample("centralmcp_upstream_last_success_seconds", labels("server", sv.Name), float64(t.Unix()))
		}
	}

	if m.src.OAuth != nil {
		type tok struct {
			name string
			st   oauth.Status
		}
		var toks []tok
		for _, sv := range servers {
			if sv.AuthMode == store.AuthOAuth {
				toks = append(toks, tok{sv.Name, m.src.OAuth(ctx, sv)})
			}
		}
		p.help("centralmcp_oauth_connected", "gauge", "Whether an oauth server holds tokens.")
		for _, t := range toks {
			p.sample("centralmcp_oauth_connected", labels("server", t.name), b2f(t.st.Connected))
		}
		p.help("centralmcp_oauth_token_expiry_seconds", "gauge", "When the access token expires, Unix seconds; absent when unknown or not connected.")
		for _, t := range toks {
			if t.st.Connected && !t.st.ExpiryUnknown && !t.st.ExpiresAt.IsZero() {
				p.sample("centralmcp_oauth_token_expiry_seconds", labels("server", t.name), float64(t.st.ExpiresAt.Unix()))
			}
		}
		p.help("centralmcp_oauth_refresh_failures", "gauge", "Consecutive failed token refreshes.")
		for _, t := range toks {
			p.sample("centralmcp_oauth_refresh_failures", labels("server", t.name), float64(t.st.ConsecutiveFailures))
		}
	}

	// Call series exist only for servers that exist now: the others are
	// dropped, so renames and deletes do not leave series behind.
	known := make(map[string]bool, len(servers))
	for _, sv := range servers {
		known[sv.Name] = true
	}
	m.mu.Lock()
	for name := range m.calls {
		if !known[name] {
			delete(m.calls, name)
		}
	}
	type snap struct {
		name string
		c    serverCalls
	}
	var snaps []snap
	for name, c := range m.calls {
		cp := serverCalls{outcomes: make(map[string]uint64, len(c.outcomes)), buckets: slices.Clone(c.buckets), sum: c.sum, count: c.count}
		for k, v := range c.outcomes {
			cp.outcomes[k] = v
		}
		snaps = append(snaps, snap{name, cp})
	}
	m.mu.Unlock()
	slices.SortFunc(snaps, func(a, b snap) int { return strings.Compare(a.name, b.name) })

	p.help("centralmcp_tool_calls_total", "counter", "Tool calls made through namespaces, by server and outcome.")
	for _, s := range snaps {
		outs := make([]string, 0, len(s.c.outcomes))
		for o := range s.c.outcomes {
			outs = append(outs, o)
		}
		slices.Sort(outs)
		for _, o := range outs {
			p.sample("centralmcp_tool_calls_total", labels("server", s.name, "outcome", o), float64(s.c.outcomes[o]))
		}
	}
	p.help("centralmcp_tool_call_duration_seconds", "histogram", "Duration of tool calls made through namespaces, by server.")
	for _, s := range snaps {
		for i, b := range Buckets {
			p.sample("centralmcp_tool_call_duration_seconds_bucket", labels("server", s.name, "le", strconv.FormatFloat(b, 'g', -1, 64)), float64(s.c.buckets[i]))
		}
		p.sample("centralmcp_tool_call_duration_seconds_bucket", labels("server", s.name, "le", "+Inf"), float64(s.c.buckets[len(Buckets)]))
		p.sample("centralmcp_tool_call_duration_seconds_sum", labels("server", s.name), s.c.sum)
		p.sample("centralmcp_tool_call_duration_seconds_count", labels("server", s.name), float64(s.c.count))
	}
	return p.err
}

func b2f(b bool) float64 {
	if b {
		return 1
	}
	return 0
}

// labels formats name/value pairs as {a="x",b="y"}, escaping values as the
// text format requires.
func labels(kv ...string) string {
	var b strings.Builder
	b.WriteByte('{')
	for i := 0; i+1 < len(kv); i += 2 {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(kv[i])
		b.WriteString(`="`)
		b.WriteString(labelEscaper.Replace(kv[i+1]))
		b.WriteByte('"')
	}
	b.WriteByte('}')
	return b.String()
}

var labelEscaper = strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`)

type printer struct {
	w   io.Writer
	err error
}

func (p *printer) help(name, typ, text string) {
	p.printf("# HELP %s %s\n# TYPE %s %s\n", name, text, name, typ)
}

func (p *printer) sample(name, lbls string, v float64) {
	p.printf("%s%s %s\n", name, lbls, formatValue(v))
}

func (p *printer) printf(format string, args ...any) {
	if p.err == nil {
		_, p.err = fmt.Fprintf(p.w, format, args...)
	}
}

func formatValue(v float64) string {
	switch {
	case math.IsInf(v, 1):
		return "+Inf"
	case math.IsInf(v, -1):
		return "-Inf"
	case math.IsNaN(v):
		return "NaN"
	}
	return strconv.FormatFloat(v, 'g', -1, 64)
}
