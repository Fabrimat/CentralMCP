package gateway

import (
	"context"
	"log/slog"
	"sync"
	"time"
)

type touchStore interface {
	TouchAPIKey(ctx context.Context, id int64, t time.Time) error
}

// toucher records API key use and writes last_used_at in the background, at
// most once per key per interval. Its memory is bounded by the number of
// keys.
type toucher struct {
	st  touchStore
	log *slog.Logger

	mu      sync.Mutex
	pending map[int64]time.Time

	stop chan struct{}
	done chan struct{}
	once sync.Once
}

func newToucher(st touchStore, interval time.Duration, log *slog.Logger) *toucher {
	t := &toucher{
		st:      st,
		log:     log,
		pending: map[int64]time.Time{},
		stop:    make(chan struct{}),
		done:    make(chan struct{}),
	}
	go t.loop(interval)
	return t
}

func (t *toucher) mark(id int64) {
	t.mu.Lock()
	t.pending[id] = time.Now()
	t.mu.Unlock()
}

func (t *toucher) loop(interval time.Duration) {
	defer close(t.done)
	tick := time.NewTicker(interval)
	defer tick.Stop()
	for {
		select {
		case <-tick.C:
			t.flush()
		case <-t.stop:
			t.flush()
			return
		}
	}
}

func (t *toucher) flush() {
	t.mu.Lock()
	batch := t.pending
	t.pending = map[int64]time.Time{}
	t.mu.Unlock()
	for id, at := range batch {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		err := t.st.TouchAPIKey(ctx, id, at)
		cancel()
		if err != nil {
			// A key revoked meanwhile is not an error worth more than a debug line.
			t.log.Debug("updating api key last use", "key_id", id, "err", err)
		}
	}
}

// close writes what is pending and stops the loop.
func (t *toucher) close() {
	t.once.Do(func() { close(t.stop) })
	<-t.done
}
