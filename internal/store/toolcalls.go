package store

import (
	"cmp"
	"context"
	"database/sql"
	"slices"
	"time"
)

// MaxToolNameLen is how much of a tool name the call log keeps.
const MaxToolNameLen = 128

// ToolCall is one row of the tool call log: metadata only, never
// arguments or results.
type ToolCall struct {
	At        time.Time
	Namespace string
	Server    string
	Tool      string
	Duration  time.Duration
	Outcome   string
	KeyID     int64 // 0: no key (a tailnet identity)
	KeyPrefix string
	Identity  string
}

// InsertToolCalls writes calls in one transaction.
func (s *Store) InsertToolCalls(ctx context.Context, calls []ToolCall) error {
	if len(calls) == 0 {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	stmt, err := tx.PrepareContext(ctx, `INSERT INTO tool_calls
		(at, namespace, server, tool, duration_ms, outcome, key_id, key_prefix, identity)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`)
	if err != nil {
		return err
	}
	defer stmt.Close()
	for _, c := range calls {
		var key sql.NullInt64
		if c.KeyID != 0 {
			key = sql.NullInt64{Int64: c.KeyID, Valid: true}
		}
		if _, err := stmt.ExecContext(ctx, c.At.UnixMilli(), c.Namespace, c.Server, cutRunes(c.Tool, MaxToolNameLen),
			c.Duration.Milliseconds(), c.Outcome, key, c.KeyPrefix, c.Identity); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// PruneToolCalls deletes calls that started before before, then the oldest
// calls beyond maxRows. It returns how many rows it deleted.
func (s *Store) PruneToolCalls(ctx context.Context, before time.Time, maxRows int) (int64, error) {
	res, err := s.db.ExecContext(ctx, "DELETE FROM tool_calls WHERE at < ?", before.UnixMilli())
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	if maxRows > 0 {
		res, err = s.db.ExecContext(ctx, `DELETE FROM tool_calls WHERE id <=
			(SELECT id FROM tool_calls ORDER BY id DESC LIMIT 1 OFFSET ?)`, maxRows)
		if err != nil {
			return n, err
		}
		m, _ := res.RowsAffected()
		n += m
	}
	return n, nil
}

// ToolUsage is the use of one tool of one server in a period.
type ToolUsage struct {
	Server   string
	Tool     string
	Calls    int64
	Failed   int64 // every outcome other than ok
	Outcomes map[string]int64
	AvgMs    int64
	MaxMs    int64
	Last     time.Time
}

// CallerUsage is the use of the gateway by one key or tailnet identity in a
// period.
type CallerUsage struct {
	Namespace string
	KeyPrefix string
	Identity  string
	Calls     int64
	Failed    int64
	Last      time.Time
}

// ToolUsageSince aggregates the calls since a time, most called first.
func (s *Store) ToolUsageSince(ctx context.Context, since time.Time) ([]*ToolUsage, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT server, tool, outcome, COUNT(*),
		CAST(TOTAL(duration_ms) AS INTEGER), MAX(duration_ms), MAX(at)
		FROM tool_calls WHERE at >= ? GROUP BY server, tool, outcome`, since.UnixMilli())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	type key struct{ server, tool string }
	byKey := map[key]*ToolUsage{}
	var order []*ToolUsage
	sums := map[*ToolUsage]int64{}
	for rows.Next() {
		var server, tool, outcome string
		var n, sum, maxMs, last int64
		if err := rows.Scan(&server, &tool, &outcome, &n, &sum, &maxMs, &last); err != nil {
			return nil, err
		}
		u := byKey[key{server, tool}]
		if u == nil {
			u = &ToolUsage{Server: server, Tool: tool, Outcomes: map[string]int64{}}
			byKey[key{server, tool}] = u
			order = append(order, u)
		}
		u.Calls += n
		u.Outcomes[outcome] += n
		if outcome != "ok" {
			u.Failed += n
		}
		sums[u] += sum
		u.MaxMs = max(u.MaxMs, maxMs)
		if t := time.UnixMilli(last).UTC(); t.After(u.Last) {
			u.Last = t
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for _, u := range order {
		if u.Calls > 0 {
			u.AvgMs = sums[u] / u.Calls
		}
	}
	sortUsage(order)
	return order, nil
}

// CallerUsageSince aggregates the calls since a time by caller, most
// active first.
func (s *Store) CallerUsageSince(ctx context.Context, since time.Time) ([]*CallerUsage, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT namespace, key_prefix, identity, COUNT(*),
		SUM(outcome <> 'ok'), MAX(at)
		FROM tool_calls WHERE at >= ? GROUP BY namespace, key_id, key_prefix, identity
		ORDER BY COUNT(*) DESC, namespace, key_prefix, identity`, since.UnixMilli())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*CallerUsage
	for rows.Next() {
		var u CallerUsage
		var last int64
		if err := rows.Scan(&u.Namespace, &u.KeyPrefix, &u.Identity, &u.Calls, &u.Failed, &last); err != nil {
			return nil, err
		}
		u.Last = time.UnixMilli(last).UTC()
		out = append(out, &u)
	}
	return out, rows.Err()
}

// CountToolCalls returns how many calls the log holds.
func (s *Store) CountToolCalls(ctx context.Context) (int64, error) {
	var n int64
	err := s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM tool_calls").Scan(&n)
	return n, err
}

func cutRunes(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n])
}

func sortUsage(us []*ToolUsage) {
	slices.SortFunc(us, func(a, b *ToolUsage) int {
		if c := cmp.Compare(b.Calls, a.Calls); c != 0 {
			return c
		}
		if c := cmp.Compare(a.Server, b.Server); c != 0 {
			return c
		}
		return cmp.Compare(a.Tool, b.Tool)
	})
}
