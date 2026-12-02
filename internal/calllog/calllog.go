// Package calllog writes the tool call log: one row of metadata per tool
// call (never arguments or results), batched by a single writer, off the
// call path, and pruned by age and row count.
package calllog

import (
	"context"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Fabrimat/CentralMCP/internal/gateway"
	"github.com/Fabrimat/CentralMCP/internal/store"
)

// Store is the part of the store the log writes to.
type Store interface {
	InsertToolCalls(ctx context.Context, calls []store.ToolCall) error
	PruneToolCalls(ctx context.Context, before time.Time, maxRows int) (int64, error)
}

// Options configures a Log. Zero values select the defaults.
type Options struct {
	// Retention is how long calls are kept. Default 30 days.
	Retention time.Duration
	// MaxRows bounds the table; the oldest calls go first. Default 100000.
	MaxRows int
	// Queue is how many calls wait for the writer before new ones are
	// dropped (and counted). Default 4096.
	Queue int
	// FlushEvery is how often waiting calls are written. Default 2s.
	FlushEvery time.Duration
	// PruneEvery is how often old calls are deleted. Default 10m.
	PruneEvery time.Duration
	Logger     *slog.Logger
}

// Log is the tool call log writer. It is safe for concurrent use.
type Log struct {
	st   Store
	opts Options
	log  *slog.Logger

	queue   chan store.ToolCall
	dropped atomic.Uint64
	stop    chan struct{}
	done    chan struct{}
	once    sync.Once
}

// New starts the writer.
func New(st Store, opts Options) *Log {
	if opts.Retention <= 0 {
		opts.Retention = 30 * 24 * time.Hour
	}
	if opts.MaxRows <= 0 {
		opts.MaxRows = 100_000
	}
	if opts.Queue <= 0 {
		opts.Queue = 4096
	}
	if opts.FlushEvery <= 0 {
		opts.FlushEvery = 2 * time.Second
	}
	if opts.PruneEvery <= 0 {
		opts.PruneEvery = 10 * time.Minute
	}
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	l := &Log{st: st, opts: opts, log: opts.Logger,
		queue: make(chan store.ToolCall, opts.Queue), stop: make(chan struct{}), done: make(chan struct{})}
	go l.writer()
	return l
}

// Record queues one call. It never blocks: when the queue is full the call
// is dropped and counted.
func (l *Log) Record(c gateway.Call) {
	tc := store.ToolCall{
		At: c.Start, Namespace: c.Namespace, Server: c.Server, Tool: c.Tool,
		Duration: c.Duration, Outcome: string(c.Outcome),
		KeyID: c.Caller.KeyID, KeyPrefix: c.Caller.KeyPrefix, Identity: c.Caller.Identity,
	}
	select {
	case <-l.stop:
		l.dropped.Add(1)
		return
	default:
	}
	select {
	case l.queue <- tc:
	default:
		l.dropped.Add(1)
	}
}

// Dropped is how many calls were not logged because the queue was full or
// the log was closing.
func (l *Log) Dropped() uint64 { return l.dropped.Load() }

// Close writes what is queued and stops the writer. Call it before the
// store is closed.
func (l *Log) Close() {
	l.once.Do(func() { close(l.stop) })
	<-l.done
}

func (l *Log) writer() {
	defer close(l.done)
	flush := time.NewTicker(l.opts.FlushEvery)
	defer flush.Stop()
	prune := time.NewTicker(l.opts.PruneEvery)
	defer prune.Stop()
	l.prune()
	for {
		select {
		case <-flush.C:
			l.flush()
		case <-prune.C:
			l.prune()
		case <-l.stop:
			l.flush()
			return
		}
	}
}

// flush writes every queued call, in batches.
func (l *Log) flush() {
	const batch = 500
	buf := make([]store.ToolCall, 0, batch)
	for {
		buf = buf[:0]
	fill:
		for len(buf) < batch {
			select {
			case c := <-l.queue:
				buf = append(buf, c)
			default:
				break fill
			}
		}
		if len(buf) == 0 {
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		err := l.st.InsertToolCalls(ctx, buf)
		cancel()
		if err != nil {
			l.dropped.Add(uint64(len(buf)))
			l.log.Warn("tool call log: calls not written", "calls", len(buf), "err", err)
			return
		}
		if len(buf) < batch {
			return
		}
	}
}

func (l *Log) prune() {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if _, err := l.st.PruneToolCalls(ctx, time.Now().Add(-l.opts.Retention), l.opts.MaxRows); err != nil {
		l.log.Warn("tool call log: pruning failed", "err", err)
	}
}
