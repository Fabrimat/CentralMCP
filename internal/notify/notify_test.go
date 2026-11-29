package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Fabrimat/CentralMCP/internal/store"
	"github.com/Fabrimat/CentralMCP/internal/upstream"
)

const (
	after = 150 * time.Millisecond
	// A token in the path stands for a secret webhook URL.
	secretPath = "/hook/tok3n-s3cret"
)

type receiver struct {
	mu   sync.Mutex
	got  []map[string]any
	fail int // answer 500 to this many requests first
	hits int
	srv  *httptest.Server
}

func newReceiver(t *testing.T) *receiver {
	t.Helper()
	r := &receiver{}
	r.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		body, _ := io.ReadAll(req.Body)
		r.mu.Lock()
		defer r.mu.Unlock()
		r.hits++
		if r.fail > 0 {
			r.fail--
			http.Error(w, "no", http.StatusInternalServerError)
			return
		}
		var m map[string]any
		if err := json.Unmarshal(body, &m); err != nil || req.Method != http.MethodPost || req.URL.Path != secretPath {
			http.Error(w, "bad", http.StatusBadRequest)
			return
		}
		r.got = append(r.got, m)
	}))
	t.Cleanup(r.srv.Close)
	return r
}

func (r *receiver) messages() []map[string]any {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]map[string]any(nil), r.got...)
}

func (r *receiver) events() []string {
	var out []string
	for _, m := range r.messages() {
		out = append(out, m["event"].(string))
	}
	return out
}

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuf) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func newWatcher(t *testing.T, r *receiver, o Options) (*Watcher, *syncBuf) {
	t.Helper()
	logs := &syncBuf{}
	if o.URL == "" {
		o.URL = r.srv.URL + secretPath
	}
	o.After = after
	o.Gateway = "https://gw.example.test"
	o.RetryDelay = 10 * time.Millisecond
	o.Logger = slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	w := New(o)
	t.Cleanup(w.Close)
	return w, logs
}

func state(id int64, from, to upstream.State, msg string) upstream.Event {
	return upstream.Event{Time: time.Now(), ServerID: id, Name: "alpha", Kind: upstream.EventState, From: from, To: to, Message: msg}
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestOneDownMessageAfterTheDelayAndOneRecovery(t *testing.T) {
	r := newReceiver(t)
	w, _ := newWatcher(t, r, Options{})
	ev := w.Events()

	ev <- state(1, upstream.StateOK, upstream.StateDegraded, "connection reset")
	time.Sleep(after / 3)
	if n := len(r.messages()); n != 0 {
		t.Fatalf("message before the delay: %d", n)
	}
	ev <- state(1, upstream.StateDegraded, upstream.StateDown, "connect: refused")
	waitFor(t, "down message", func() bool { return len(r.messages()) == 1 })
	time.Sleep(2 * after) // further bad events and time: still one message
	ev <- state(1, upstream.StateDown, upstream.StateNeedsAuth, "token rejected")
	time.Sleep(after)

	m := r.messages()[0]
	if m["event"] != "server_down" || m["server"] != "alpha" || m["state"] != "down" ||
		m["last_error"] != "connect: refused" || m["gateway"] != "https://gw.example.test" {
		t.Fatalf("down message = %v", m)
	}
	if _, err := time.Parse(time.RFC3339, m["since"].(string)); err != nil {
		t.Fatalf("since = %v", m["since"])
	}
	if got := r.events(); len(got) != 1 {
		t.Fatalf("messages = %v", got)
	}

	ev <- state(1, upstream.StateNeedsAuth, upstream.StateOK, "")
	waitFor(t, "recovery", func() bool { return len(r.messages()) == 2 })
	m = r.messages()[1]
	if m["event"] != "server_recovered" || m["state"] != "ok" || m["down_for"] == nil || m["server"] != "alpha" {
		t.Fatalf("recovery = %v", m)
	}
	time.Sleep(after)
	if n := len(r.messages()); n != 2 {
		t.Fatalf("messages = %d, want 2", n)
	}
}

func TestShortBlipSendsNothing(t *testing.T) {
	r := newReceiver(t)
	w, _ := newWatcher(t, r, Options{})
	w.Events() <- state(1, upstream.StateOK, upstream.StateDegraded, "x")
	w.Events() <- state(1, upstream.StateDegraded, upstream.StateDown, "x")
	w.Events() <- state(1, upstream.StateDown, upstream.StateOK, "")
	time.Sleep(3 * after)
	if got := r.events(); len(got) != 0 {
		t.Fatalf("messages = %v", got)
	}
	// A later outage is a new one and still gets its own message.
	w.Events() <- state(1, upstream.StateOK, upstream.StateDown, "again")
	waitFor(t, "second outage", func() bool { return len(r.messages()) == 1 })
}

func TestDisabledOrRemovedSendsNothing(t *testing.T) {
	for _, msg := range []string{"disabled", "removed"} {
		t.Run(msg, func(t *testing.T) {
			r := newReceiver(t)
			w, _ := newWatcher(t, r, Options{})
			w.Events() <- state(1, upstream.StateOK, upstream.StateDown, "x")
			w.Events() <- state(1, upstream.StateDown, upstream.StateDisabled, msg)
			time.Sleep(3 * after)
			if got := r.events(); len(got) != 0 {
				t.Fatalf("messages = %v", got)
			}
		})
	}
}

func TestDisabledAfterNotificationSendsNoRecovery(t *testing.T) {
	r := newReceiver(t)
	w, _ := newWatcher(t, r, Options{})
	w.Events() <- state(1, upstream.StateOK, upstream.StateDown, "x")
	waitFor(t, "down", func() bool { return len(r.messages()) == 1 })
	w.Events() <- state(1, upstream.StateDown, upstream.StateDisabled, "removed")
	w.Events() <- state(1, upstream.StateDisabled, upstream.StateOK, "")
	time.Sleep(2 * after)
	if got := r.events(); len(got) != 1 {
		t.Fatalf("messages = %v", got)
	}
}

func TestRestartKeepsTheOutage(t *testing.T) {
	r := newReceiver(t)
	w, _ := newWatcher(t, r, Options{})
	w.Events() <- state(1, upstream.StateOK, upstream.StateNeedsAuth, "authorization needed")
	waitFor(t, "down", func() bool { return len(r.messages()) == 1 })
	// The admin reconnects the server: it restarts, then connects.
	w.Events() <- state(1, upstream.StateNeedsAuth, upstream.StateIdle, "restarted")
	w.Events() <- state(1, upstream.StateIdle, upstream.StateOK, "")
	waitFor(t, "recovery", func() bool { return len(r.messages()) == 2 })
	if got := r.events(); got[0] != "server_down" || got[1] != "server_recovered" {
		t.Fatalf("messages = %v", got)
	}
}

func TestHealthIsCheckedBeforeSending(t *testing.T) {
	r := newReceiver(t)
	w, _ := newWatcher(t, r, Options{
		Health: func(int64) (upstream.Health, bool) { return upstream.Health{}, false }, // removed
	})
	w.Events() <- state(1, upstream.StateOK, upstream.StateDown, "x") // its removal event was dropped
	time.Sleep(3 * after)
	if got := r.events(); len(got) != 0 {
		t.Fatalf("messages = %v", got)
	}
}

func TestRetriesThenSucceeds(t *testing.T) {
	r := newReceiver(t)
	r.fail = 2
	w, _ := newWatcher(t, r, Options{})
	w.Events() <- state(1, upstream.StateOK, upstream.StateDown, "x")
	waitFor(t, "delivery on the third attempt", func() bool { return len(r.messages()) == 1 })
}

func TestGivesUpAfterThreeAttemptsWithoutLeakingTheURL(t *testing.T) {
	r := newReceiver(t)
	r.fail = 100
	w, logs := newWatcher(t, r, Options{})
	w.Events() <- state(1, upstream.StateOK, upstream.StateDown, "x")
	waitFor(t, "three attempts", func() bool {
		r.mu.Lock()
		defer r.mu.Unlock()
		return r.hits == 3
	})
	waitFor(t, "the drop to be logged", func() bool { return strings.Contains(logs.String(), "dropping") })
	time.Sleep(100 * time.Millisecond)
	r.mu.Lock()
	hits := r.hits
	r.mu.Unlock()
	if hits != 3 {
		t.Fatalf("attempts = %d, want 3", hits)
	}
	checkNoSecret(t, logs.String(), r.srv.URL, "tok3n")
}

func TestConnectionErrorsDoNotLeakTheURL(t *testing.T) {
	r := newReceiver(t)
	dead := httptest.NewServer(http.NotFoundHandler())
	url := dead.URL + secretPath
	dead.Close() // nothing listens any more
	w, logs := newWatcher(t, r, Options{URL: url})
	w.Events() <- state(1, upstream.StateOK, upstream.StateDown, "x")
	waitFor(t, "the drop to be logged", func() bool { return strings.Contains(logs.String(), "dropping") })
	checkNoSecret(t, logs.String(), dead.URL, "tok3n")
}

func checkNoSecret(t *testing.T, logs string, parts ...string) {
	t.Helper()
	for _, p := range parts {
		if strings.Contains(logs, p) {
			t.Fatalf("logs contain %q:\n%s", p, logs)
		}
	}
	if !strings.Contains(logs, "webhook") {
		t.Fatalf("expected webhook log lines, got:\n%s", logs)
	}
}

// The URL is owner-configured and may be on a private network: a plain
// client must reach it. The dialer sends the private address to the test
// listener, so the test does not depend on the host's interfaces.
func TestPrivateAddressIsAllowed(t *testing.T) {
	r := newReceiver(t)
	listener := r.srv.Listener.Addr().String()
	client := &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if addr != "10.20.30.40:9000" {
				t.Errorf("dialed %q", addr)
			}
			return (&net.Dialer{}).DialContext(ctx, network, listener)
		},
	}}
	w, _ := newWatcher(t, r, Options{URL: "http://10.20.30.40:9000" + secretPath, Client: client})
	w.Events() <- state(1, upstream.StateOK, upstream.StateDown, "x")
	waitFor(t, "delivery to a private address", func() bool { return len(r.messages()) == 1 })
}

func TestDefaultClientIsPlain(t *testing.T) {
	w := New(Options{URL: "http://127.0.0.1:1/x"})
	defer w.Close()
	if w.opts.Client.Timeout != 10*time.Second || w.opts.Client.Transport != nil {
		t.Fatalf("client = %+v", w.opts.Client)
	}
}

func TestRealPoolOutageIsReportedOnce(t *testing.T) {
	dead := httptest.NewServer(http.NotFoundHandler())
	deadURL := dead.URL
	dead.Close() // connecting to it fails at once

	r := newReceiver(t)
	w, _ := newWatcher(t, r, Options{})
	pool := upstream.New(upstream.Options{
		Logger:     slog.New(slog.NewTextHandler(io.Discard, nil)),
		MinBackoff: 10 * time.Millisecond, MaxBackoff: 20 * time.Millisecond,
	})
	defer pool.Close()
	pool.Subscribe(w.Events())
	pool.Sync([]*store.Server{{ID: 1, Name: "alpha", URL: deadURL, Transport: store.TransportStreamableHTTP,
		AuthMode: store.AuthNone, Enabled: true}})

	waitFor(t, "the down message", func() bool { return len(r.messages()) == 1 })
	m := r.messages()[0]
	if m["event"] != "server_down" || m["server"] != "alpha" {
		t.Fatalf("message = %v", m)
	}
	// Removing the server sends nothing more.
	pool.Sync(nil)
	time.Sleep(2 * after)
	if got := r.events(); len(got) != 1 {
		t.Fatalf("messages = %v", got)
	}
}

func TestRenamedServerIsReportedUnderItsCurrentName(t *testing.T) {
	r := newReceiver(t)
	w, _ := newWatcher(t, r, Options{})
	w.Events() <- state(1, upstream.StateOK, upstream.StateDown, "x")
	waitFor(t, "down", func() bool { return len(r.messages()) == 1 })
	renamed := state(1, upstream.StateDown, upstream.StateIdle, "configuration changed")
	renamed.Name = "gamma"
	w.Events() <- renamed
	ok := state(1, upstream.StateIdle, upstream.StateOK, "")
	ok.Name = "gamma"
	w.Events() <- ok
	waitFor(t, "recovery", func() bool { return len(r.messages()) == 2 })
	if got := r.messages()[1]["server"]; got != "gamma" {
		t.Fatalf("recovery names %v, want gamma", got)
	}
}
