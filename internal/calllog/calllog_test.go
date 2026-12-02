package calllog

import (
	"context"
	"crypto/rand"
	"errors"
	"io"
	"log/slog"
	"sync"
	"testing"
	"time"

	"github.com/Fabrimat/CentralMCP/internal/gateway"
	"github.com/Fabrimat/CentralMCP/internal/store"
)

func quiet() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func call(i int) gateway.Call {
	return gateway.Call{Namespace: "dev", Server: "gh", Tool: "search", Start: time.Now(),
		Duration: time.Duration(i) * time.Millisecond, Outcome: gateway.OutcomeOK,
		Caller: gateway.Caller{KeyID: 1, KeyPrefix: "cmcp_ab"}}
}

func TestWritesInBatchesAndFlushesOnClose(t *testing.T) {
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	st, err := store.Open(context.Background(), t.TempDir(), key)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	l := New(st, Options{FlushEvery: time.Hour, Logger: quiet()})
	for i := range 1200 {
		l.Record(call(i))
	}
	l.Close()
	if n, _ := st.CountToolCalls(context.Background()); n != 1200 {
		t.Fatalf("%d calls written, want 1200", n)
	}
	l.Record(call(1)) // after Close: dropped, never blocks
	if l.Dropped() != 1 {
		t.Fatalf("dropped = %d", l.Dropped())
	}
}

// blockingStore holds every insert until released.
type blockingStore struct {
	mu      sync.Mutex
	release chan struct{}
	rows    int
}

func (b *blockingStore) InsertToolCalls(ctx context.Context, calls []store.ToolCall) error {
	<-b.release
	b.mu.Lock()
	defer b.mu.Unlock()
	b.rows += len(calls)
	return nil
}

func (b *blockingStore) PruneToolCalls(context.Context, time.Time, int) (int64, error) { return 0, nil }

// A slow store never slows a call: past the queue, calls are dropped and
// counted.
func TestFullQueueDropsWithoutBlocking(t *testing.T) {
	b := &blockingStore{release: make(chan struct{})}
	l := New(b, Options{Queue: 10, FlushEvery: time.Millisecond, Logger: quiet()})
	start := time.Now()
	for i := range 1000 {
		l.Record(call(i))
	}
	if d := time.Since(start); d > time.Second {
		t.Fatalf("recording took %v", d)
	}
	if l.Dropped() == 0 {
		t.Fatal("nothing dropped with a stuck store")
	}
	close(b.release)
	l.Close()
	if got := uint64(b.rows) + l.Dropped(); got != 1000 {
		t.Fatalf("written %d + dropped %d != 1000", b.rows, l.Dropped())
	}
}

type failingStore struct{ blockingStore }

func (f *failingStore) InsertToolCalls(context.Context, []store.ToolCall) error {
	return errors.New("disk full")
}

func TestFailedWritesAreCounted(t *testing.T) {
	l := New(&failingStore{}, Options{FlushEvery: time.Hour, Logger: quiet()})
	l.Record(call(1))
	l.Record(call(2))
	l.Close()
	if l.Dropped() != 2 {
		t.Fatalf("dropped = %d", l.Dropped())
	}
}
