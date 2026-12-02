package upstream

import (
	"context"
	"testing"

	"github.com/Fabrimat/CentralMCP/internal/store"
)

// Restart must not read the fresh upstream's state while another goroutine
// can already have started its supervisor. Run with -race.
func TestRestartWhileInUse(t *testing.T) {
	f := newFake(t, fakeOptions{})
	p := newTestPool(t, Options{})
	p.Sync([]*store.Server{server(1, f)})
	ctx := context.Background()
	done := make(chan struct{})
	go func() {
		defer close(done)
		for range 50 {
			_, _ = p.Tools(ctx, 1)
		}
	}()
	for range 50 {
		p.Restart(1)
	}
	<-done
	if _, err := p.Tools(ctx, 1); err != nil {
		t.Fatal(err)
	}
}
