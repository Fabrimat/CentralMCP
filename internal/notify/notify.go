// Package notify tells the owner, through a webhook, when an upstream server
// has been down for a while and when it is back.
//
// A Watcher follows the pool's events. A server that stays in down or
// needs_auth for the configured time triggers one "server_down" message per
// outage; when it returns to ok after such a message, one "server_recovered"
// message follows. A brief blip, or a server that is disabled or removed,
// sends nothing.
//
// The webhook URL is owner-configured and often carries a token, so it is a
// secret: it is never logged or put in an error. It may also point at a
// private network, so the HTTP client is deliberately a plain one with no
// address guard.
package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/Fabrimat/CentralMCP/internal/upstream"
)

// Options configures a Watcher. Zero values select the defaults.
type Options struct {
	// URL is the webhook endpoint. Required, and secret.
	URL string
	// After is how long a server must stay down before the first message.
	// Default 5m.
	After time.Duration
	// Gateway is the public URL of this gateway, sent in every message.
	Gateway string
	// Health reports the current health of a server. It is checked before
	// a message is sent, so a lost event cannot produce a wrong message.
	// Optional.
	Health func(serverID int64) (upstream.Health, bool)
	// Client sends the requests. Default: a plain client with a 10s timeout.
	Client *http.Client
	// Attempts is how many times a message is tried. Default 3.
	Attempts int
	// RetryDelay is the wait before the second attempt, doubled for each
	// further one. Default 2s.
	RetryDelay time.Duration
	// QueueSize bounds the messages waiting for delivery. Default 32.
	QueueSize int
	Logger    *slog.Logger
}

// Watcher turns pool events into webhook messages.
type Watcher struct {
	opts   Options
	log    *slog.Logger
	events chan upstream.Event
	expire chan expiry
	queue  chan message

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

// message is one webhook body, ready to send.
type message struct {
	event, server string
	body          []byte
}

type expiry struct {
	serverID int64
	gen      uint64
}

// outage is what the watcher knows about a server that went bad.
type outage struct {
	name    string
	gen     uint64
	since   time.Time
	state   upstream.State
	lastErr string
	sent    bool
	timer   *time.Timer
}

// New starts a watcher. Feed it with pool.Subscribe(w.Events()) and stop it
// with Close.
func New(opts Options) *Watcher {
	if opts.After <= 0 {
		opts.After = 5 * time.Minute
	}
	if opts.Attempts <= 0 {
		opts.Attempts = 3
	}
	if opts.RetryDelay <= 0 {
		opts.RetryDelay = 2 * time.Second
	}
	if opts.QueueSize <= 0 {
		opts.QueueSize = 32
	}
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	if opts.Client == nil {
		opts.Client = &http.Client{Timeout: 10 * time.Second}
	}
	ctx, cancel := context.WithCancel(context.Background())
	w := &Watcher{
		opts:   opts,
		log:    opts.Logger,
		events: make(chan upstream.Event, 256),
		expire: make(chan expiry, 64),
		queue:  make(chan message, opts.QueueSize),
		ctx:    ctx,
		cancel: cancel,
	}
	w.wg.Add(2)
	go w.watch()
	go w.deliver()
	return w
}

// Events is the channel to subscribe to the pool with. It is buffered; the
// pool drops events when it is full instead of blocking.
func (w *Watcher) Events() chan<- upstream.Event { return w.events }

// Close stops the watcher. Messages not yet delivered are dropped.
func (w *Watcher) Close() {
	w.cancel()
	w.wg.Wait()
}

func bad(s upstream.State) bool {
	return s == upstream.StateDegraded || s == upstream.StateDown || s == upstream.StateNeedsAuth
}

func notifiable(s upstream.State) bool {
	return s == upstream.StateDown || s == upstream.StateNeedsAuth
}

func (w *Watcher) watch() {
	defer w.wg.Done()
	outages := map[int64]*outage{}
	var gen uint64
	defer func() {
		for _, o := range outages {
			o.timer.Stop()
		}
	}()
	drop := func(id int64) {
		if o, ok := outages[id]; ok {
			o.timer.Stop()
			delete(outages, id)
		}
	}
	for {
		select {
		case <-w.ctx.Done():
			return
		case e := <-w.events:
			o := outages[e.ServerID]
			if o != nil {
				o.name = e.Name // a server renamed while down is reported as it is now
			}
			switch {
			case e.Kind == upstream.EventError:
				if o != nil {
					o.lastErr = e.Message
				}
			case e.Kind != upstream.EventState:
			case bad(e.To):
				if o == nil {
					gen++
					id, g := e.ServerID, gen
					o = &outage{name: e.Name, gen: g, since: e.Time}
					wait := max(w.opts.After-time.Since(e.Time), 0)
					o.timer = time.AfterFunc(wait, func() {
						select {
						case w.expire <- expiry{id, g}:
						case <-w.ctx.Done():
						}
					})
					outages[id] = o
				}
				o.name, o.state = e.Name, e.To
				if e.Message != "" {
					o.lastErr = e.Message
				}
				if notifiable(e.To) && !o.sent && time.Since(o.since) >= w.opts.After {
					w.sendDown(o)
				}
			case e.To == upstream.StateOK:
				if o != nil && o.sent {
					w.sendRecovered(o, e.Time)
				}
				drop(e.ServerID)
			case e.To == upstream.StateDisabled:
				drop(e.ServerID)
			}
			// Any other target (idle after a restart or an edit) keeps the
			// outage: the server may still come back, and then the owner
			// wants to hear about it.
		case x := <-w.expire:
			o := outages[x.serverID]
			if o == nil || o.gen != x.gen || o.sent {
				continue
			}
			if w.opts.Health != nil {
				h, ok := w.opts.Health(x.serverID)
				switch {
				case !ok || h.State == upstream.StateDisabled || h.State == upstream.StateOK:
					drop(x.serverID)
					continue
				case h.LastError != "" && o.lastErr == "":
					o.lastErr = h.LastError
				}
				o.state = h.State
			}
			if notifiable(o.state) {
				w.sendDown(o)
			}
		}
	}
}

type payload struct {
	Event     string `json:"event"`
	Server    string `json:"server"`
	State     string `json:"state"`
	Since     string `json:"since"`
	LastError string `json:"last_error"`
	Gateway   string `json:"gateway"`
	DownFor   string `json:"down_for,omitempty"`
}

func (w *Watcher) sendDown(o *outage) {
	o.sent = true
	w.enqueue("server_down", payload{
		Event: "server_down", Server: o.name, State: string(o.state),
		Since: o.since.UTC().Format(time.RFC3339), LastError: o.lastErr, Gateway: w.opts.Gateway,
	})
}

func (w *Watcher) sendRecovered(o *outage, at time.Time) {
	w.enqueue("server_recovered", payload{
		Event: "server_recovered", Server: o.name, State: string(upstream.StateOK),
		Since: o.since.UTC().Format(time.RFC3339), LastError: o.lastErr, Gateway: w.opts.Gateway,
		DownFor: at.Sub(o.since).Round(time.Second).String(),
	})
}

func (w *Watcher) enqueue(event string, p payload) {
	body, err := json.Marshal(p)
	if err != nil {
		w.log.Error("webhook message not built", "event", event, "server", p.Server)
		return
	}
	select {
	case w.queue <- message{event: event, server: p.Server, body: body}:
	default:
		w.log.Warn("webhook queue is full, dropping a message", "event", event, "server", p.Server)
	}
}

func (w *Watcher) deliver() {
	defer w.wg.Done()
	for {
		select {
		case <-w.ctx.Done():
			return
		case m := <-w.queue:
			w.send(m)
		}
	}
}

// send tries a message up to Attempts times. Failures are logged without
// the URL: transport errors quote it, so only a coarse reason is kept.
func (w *Watcher) send(m message) {
	delay := w.opts.RetryDelay
	for attempt := 1; attempt <= w.opts.Attempts; attempt++ {
		reason := w.post(m)
		if reason == "" {
			w.log.Info("webhook delivered", "event", m.event, "server", m.server)
			return
		}
		if attempt == w.opts.Attempts {
			w.log.Error("webhook delivery failed, dropping the message",
				"event", m.event, "server", m.server, "attempts", attempt, "reason", reason)
			return
		}
		w.log.Warn("webhook delivery failed, retrying",
			"event", m.event, "server", m.server, "attempt", attempt, "reason", reason)
		t := time.NewTimer(delay)
		select {
		case <-t.C:
		case <-w.ctx.Done():
			t.Stop()
			return
		}
		delay *= 2
	}
}

// post sends one request and returns why it failed, or "" on success.
func (w *Watcher) post(m message) string {
	ctx, cancel := context.WithCancel(w.ctx)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, w.opts.URL, bytes.NewReader(m.body))
	if err != nil {
		return "invalid request"
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "centralmcp")
	resp, err := w.opts.Client.Do(req)
	if err != nil {
		var ne net.Error
		if errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &ne) && ne.Timeout()) {
			return "timeout"
		}
		return "connection failed"
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return "HTTP " + http.StatusText(resp.StatusCode)
	}
	return ""
}
