package upstream

import (
	"sync"
	"time"
)

// EventKind says what an Event records.
type EventKind string

const (
	// EventState is a change of a server's state.
	EventState EventKind = "state"
	// EventError is a failed connect, refresh or call.
	EventError EventKind = "error"
)

const (
	// eventLogSize bounds the in-memory event history.
	eventLogSize = 256
	// maxEventMessage bounds the text kept per event, in runes.
	maxEventMessage = 300
)

// Event is one entry of the pool's event history. Message never carries
// secrets: it is redacted before it is recorded.
type Event struct {
	Time     time.Time
	ServerID int64
	Name     string
	Kind     EventKind
	// From and To are set for state events.
	From, To State
	Message  string
}

// eventLog is a bounded ring of events. Its lock is only held for a copy,
// so recording never blocks the supervisors.
type eventLog struct {
	mu   sync.Mutex
	buf  []Event
	next int
	full bool
}

func newEventLog(size int) *eventLog { return &eventLog{buf: make([]Event, size)} }

func (l *eventLog) add(e Event) {
	e.Message = truncate(e.Message, maxEventMessage)
	l.mu.Lock()
	l.buf[l.next] = e
	l.next = (l.next + 1) % len(l.buf)
	if l.next == 0 {
		l.full = true
	}
	l.mu.Unlock()
}

// list returns up to limit events, newest first. A limit of 0 or less means
// all of them.
func (l *eventLog) list(limit int) []Event {
	l.mu.Lock()
	defer l.mu.Unlock()
	n := l.next
	if l.full {
		n = len(l.buf)
	}
	if limit <= 0 || limit > n {
		limit = n
	}
	out := make([]Event, 0, limit)
	for i := 1; i <= limit; i++ {
		out = append(out, l.buf[(l.next-i+len(l.buf))%len(l.buf)])
	}
	return out
}

func truncate(s string, max int) string {
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max]) + "…"
}

// Events returns the most recent events, newest first. A limit of 0 or less
// returns everything kept (at most 256).
func (p *Pool) Events(limit int) []Event { return p.events.list(limit) }

// Subscribe delivers every future event to ch. Delivery never blocks the
// pool: when ch is full the event is dropped and logged, so use a buffered
// channel.
func (p *Pool) Subscribe(ch chan<- Event) {
	p.subMu.Lock()
	p.subs = append(p.subs[:len(p.subs):len(p.subs)], ch)
	p.subMu.Unlock()
}

// emit records an event and hands it to the subscribers.
func (p *Pool) emit(e Event) {
	if e.Time.IsZero() {
		e.Time = time.Now()
	}
	e.Message = truncate(e.Message, maxEventMessage)
	p.events.add(e)
	p.subMu.Lock()
	subs := p.subs
	p.subMu.Unlock()
	for _, ch := range subs {
		select {
		case ch <- e:
		default:
			p.log.Warn("event subscriber is full, dropping an event", "server", e.Name, "kind", e.Kind)
		}
	}
}
