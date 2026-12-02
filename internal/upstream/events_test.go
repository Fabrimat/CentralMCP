package upstream

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/Fabrimat/CentralMCP/internal/store"
)

func TestEventLogIsBoundedAndNewestFirst(t *testing.T) {
	l := newEventLog(4)
	for i := 1; i <= 10; i++ {
		l.add(Event{ServerID: int64(i), Kind: EventState})
	}
	got := l.list(0)
	if len(got) != 4 {
		t.Fatalf("len = %d, want 4", len(got))
	}
	for i, want := range []int64{10, 9, 8, 7} {
		if got[i].ServerID != want {
			t.Fatalf("events[%d] = %d, want %d (all %v)", i, got[i].ServerID, want, got)
		}
	}
	if got := l.list(2); len(got) != 2 || got[0].ServerID != 10 || got[1].ServerID != 9 {
		t.Fatalf("limited list = %v", got)
	}
	// The returned slice is a copy.
	l.list(0)[0].ServerID = 99
	if l.list(1)[0].ServerID != 10 {
		t.Fatal("list leaked the internal buffer")
	}
}

func TestEventMessageIsTruncated(t *testing.T) {
	l := newEventLog(4)
	l.add(Event{Message: strings.Repeat("x", 1000)})
	if n := len([]rune(l.list(1)[0].Message)); n > 301 {
		t.Fatalf("message length = %d", n)
	}
}

func TestPoolRecordsStateAndErrorEvents(t *testing.T) {
	f := newFake(t, fakeOptions{})
	p := newTestPool(t, Options{})
	p.Sync([]*store.Server{server(1, f)})
	if _, err := p.Tools(context.Background(), 1); err != nil {
		t.Fatal(err)
	}
	f.down.Store(true)
	f.http.CloseClientConnections()
	waitFor(t, "state to leave ok", func() bool { h, _ := p.Health(1); return h.State != StateOK })

	var sawOK, sawBad, sawErr bool
	for _, e := range p.Events(0) {
		switch {
		case e.Kind == EventState && e.To == StateOK && e.From == StateIdle:
			sawOK = true
		case e.Kind == EventState && (e.To == StateDegraded || e.To == StateDown):
			sawBad = e.From == StateOK || sawBad
		case e.Kind == EventError && e.Message != "":
			sawErr = true
		}
		if e.Name != "srv" || e.ServerID != 1 || e.Time.IsZero() {
			t.Fatalf("event = %+v", e)
		}
	}
	if !sawOK || !sawBad || !sawErr {
		t.Fatalf("ok=%v bad=%v err=%v events=%+v", sawOK, sawBad, sawErr, p.Events(0))
	}
	evs := p.Events(0)
	for i := 1; i < len(evs); i++ {
		if evs[i].Time.After(evs[i-1].Time) {
			t.Fatal("events not newest first")
		}
	}
}

func TestDownSinceSetAndCleared(t *testing.T) {
	f := newFake(t, fakeOptions{})
	p := newTestPool(t, Options{DownAfter: 2})
	p.Sync([]*store.Server{server(1, f)})
	if _, err := p.Tools(context.Background(), 1); err != nil {
		t.Fatal(err)
	}
	if h, _ := p.Health(1); !h.DownSince.IsZero() {
		t.Fatalf("DownSince = %v while ok", h.DownSince)
	}
	f.down.Store(true)
	f.http.CloseClientConnections()
	waitFor(t, "down", func() bool { h, _ := p.Health(1); return h.State == StateDown })
	h, _ := p.Health(1)
	if h.DownSince.IsZero() {
		t.Fatal("DownSince not set")
	}
	first := h.DownSince
	time.Sleep(150 * time.Millisecond) // more failed attempts: it must not move
	if h, _ = p.Health(1); h.DownSince != first {
		t.Fatalf("DownSince moved from %v to %v", first, h.DownSince)
	}
	f.down.Store(false)
	waitFor(t, "ok", func() bool { h, _ := p.Health(1); return h.State == StateOK })
	if h, _ = p.Health(1); !h.DownSince.IsZero() {
		t.Fatalf("DownSince = %v after recovery", h.DownSince)
	}
}

func TestPreconnectConnectsWithoutTraffic(t *testing.T) {
	f := newFake(t, fakeOptions{})
	p := newPool(t, Options{}, false)
	p.Sync([]*store.Server{server(1, f)})
	waitFor(t, "ok without any client traffic", func() bool { h, _ := p.Health(1); return h.State == StateOK })
	if h, _ := p.Health(1); h.Tools != 2 {
		t.Fatalf("tools = %d", h.Tools)
	}
}

func TestPreconnectSkipsDisabledAndAppliesToChanges(t *testing.T) {
	f := newFake(t, fakeOptions{})
	p := newPool(t, Options{}, false)
	off := server(2, f)
	off.Enabled = false
	p.Sync([]*store.Server{off})
	time.Sleep(100 * time.Millisecond)
	if h, _ := p.Health(2); h.State != StateDisabled {
		t.Fatalf("state = %s", h.State)
	}
	// Enabling it replaces the upstream and connects it.
	on := server(2, f)
	p.Sync([]*store.Server{on})
	waitFor(t, "ok after enabling", func() bool { h, _ := p.Health(2); return h.State == StateOK })
}

func TestLazyConnectStaysIdle(t *testing.T) {
	f := newFake(t, fakeOptions{})
	p := newPool(t, Options{LazyConnect: true}, false)
	p.Sync([]*store.Server{server(1, f)})
	time.Sleep(200 * time.Millisecond)
	if h, _ := p.Health(1); h.State != StateIdle {
		t.Fatalf("state = %s, want idle", h.State)
	}
}

func TestFirstFailureWithPreconnectIsDown(t *testing.T) {
	f := newFake(t, fakeOptions{})
	f.down.Store(true)
	p := newPool(t, Options{}, false)
	p.Sync([]*store.Server{server(1, f)})
	waitFor(t, "down", func() bool { h, _ := p.Health(1); return h.State == StateDown })
	if h, _ := p.Health(1); h.DownSince.IsZero() {
		t.Fatal("DownSince not set for a server that never connected")
	}
}

func TestSubscriberGetsEventsAndNeverBlocks(t *testing.T) {
	f := newFake(t, fakeOptions{})
	p := newPool(t, Options{}, false)
	full := make(chan Event) // unbuffered and never read: always full
	p.Subscribe(full)
	got := make(chan Event, 64)
	p.Subscribe(got)
	p.Sync([]*store.Server{server(1, f)})
	waitFor(t, "ok", func() bool { h, _ := p.Health(1); return h.State == StateOK })
	var sawOK bool
	deadline := time.After(2 * time.Second)
	for !sawOK {
		select {
		case e := <-got:
			sawOK = e.Kind == EventState && e.To == StateOK
		case <-deadline:
			t.Fatal("subscriber saw no ok event")
		}
	}
	// Removal is reported as a move to disabled.
	p.Sync(nil)
	for {
		select {
		case e := <-got:
			if e.To == StateDisabled && e.ServerID == 1 {
				return
			}
		case <-time.After(2 * time.Second):
			t.Fatal("no removal event")
		}
	}
}

func TestToolsCallback(t *testing.T) {
	f := newFake(t, fakeOptions{})
	p := newPool(t, Options{}, false)
	type got struct {
		id    int64
		url   string
		tools int
	}
	ch := make(chan got, 8)
	p.SetOnTools(func(id int64, url string, tools []*mcp.Tool) { ch <- got{id, url, len(tools)} })
	p.Sync([]*store.Server{server(1, f)})
	select {
	case g := <-ch:
		if g.id != 1 || g.url != f.http.URL || g.tools != 2 {
			t.Fatalf("got %+v", g)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no callback")
	}
}
