package main

import (
	"context"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Fabrimat/CentralMCP/internal/httpserver"
)

func TestLimitListenerClosesExcessConnections(t *testing.T) {
	base, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ln := limitListener(base, 2)
	defer ln.Close()
	accepted := make(chan net.Conn, 8)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepted <- c
		}
	}()

	dial := func() net.Conn {
		c, err := net.Dial("tcp", base.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	c1, c2 := dial(), dial()
	defer c1.Close()
	defer c2.Close()
	s1, s2 := <-accepted, <-accepted

	// The third is closed by the server without being handed out.
	c3 := dial()
	defer c3.Close()
	_ = c3.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := c3.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("excess connection: read error %v, want EOF", err)
	}
	select {
	case <-accepted:
		t.Fatal("excess connection was accepted")
	default:
	}

	// Closing one frees a slot (a second Close changes nothing).
	s1.Close()
	s1.Close()
	c4 := dial()
	defer c4.Close()
	select {
	case s4 := <-accepted:
		s4.Close()
	case <-time.After(2 * time.Second):
		t.Fatal("no slot freed")
	}
	s2.Close()
}

func TestFunnelServerLimits(t *testing.T) {
	s := newFunnelServer(http.NotFoundHandler())
	if s.ReadTimeout <= 0 || s.WriteTimeout <= 0 || s.IdleTimeout <= 0 || s.ReadHeaderTimeout <= 0 {
		t.Fatalf("missing timeouts: %+v", s)
	}
	if s.ReadTimeout > 10*time.Second || s.WriteTimeout > 10*time.Second || s.IdleTimeout > 30*time.Second {
		t.Fatalf("timeouts too long: %v %v %v", s.ReadTimeout, s.WriteTimeout, s.IdleTimeout)
	}
	if s.MaxHeaderBytes <= 0 || s.MaxHeaderBytes > 8<<10 {
		t.Fatalf("MaxHeaderBytes = %d", s.MaxHeaderBytes)
	}
	// The plain and tailnet servers keep streams open: no read or write
	// timeout. The idle timeout only applies between requests.
	p := newServer(":0", http.NotFoundHandler())
	if p.ReadTimeout != 0 || p.WriteTimeout != 0 {
		t.Fatalf("plain server has stream-breaking timeouts: %+v", p)
	}
	if p.IdleTimeout <= 0 {
		t.Fatal("plain server never closes idle keep-alive connections")
	}
}

func mark(name string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(name)) })
}

// The funnel listener must get the public handler and the tailnet listener
// the tailnet one, never the other way round.
func TestServeTailnetPairsListenersWithHandlers(t *testing.T) {
	tl, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	fl, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	l := listeners{
		Up:      func(context.Context) error { return nil },
		Tailnet: func() (net.Listener, bool, error) { return tl, false, nil },
		Funnel:  func() (net.Listener, error) { return fl, nil },
		Hosts:   func() []string { return nil },
	}
	set := httpserver.Set{Tailnet: mark("tailnet"), Funnel: mark("funnel")}
	group := &serverGroup{}
	if err := serveTailnet(context.Background(), l, group, set, true); err != nil {
		t.Fatal(err)
	}
	defer group.shutdown(context.Background())

	get := func(ln net.Listener) string {
		resp, err := http.Get("http://" + ln.Addr().String() + "/")
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return strings.TrimSpace(string(b))
	}
	if got := get(tl); got != "tailnet" {
		t.Errorf("tailnet listener served %q", got)
	}
	if got := get(fl); got != "funnel" {
		t.Errorf("funnel listener served %q", got)
	}
}

func TestServeTailnetWithoutFunnelNeverOpensIt(t *testing.T) {
	tl, _ := net.Listen("tcp", "127.0.0.1:0")
	l := listeners{
		Up:      func(context.Context) error { return nil },
		Tailnet: func() (net.Listener, bool, error) { return tl, true, nil },
		Funnel:  func() (net.Listener, error) { t.Fatal("funnel listener opened"); return nil, nil },
		Hosts:   func() []string { return nil },
	}
	group := &serverGroup{}
	if err := serveTailnet(context.Background(), l, group, httpserver.Set{Tailnet: mark("t")}, false); err != nil {
		t.Fatal(err)
	}
	group.shutdown(context.Background())
}

// A connection still busy when the shutdown window ends is closed, and the
// stop is not reported as an error.
func TestShutdownClosesWhatOutlivesTheWindow(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	started := make(chan struct{})
	release := make(chan struct{})
	defer close(release)
	srv := newServer("", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		select { // a stream that never ends by itself
		case <-r.Context().Done():
		case <-release:
		}
	}))
	group := &serverGroup{}
	group.serve(ln, srv)

	done := make(chan error, 1)
	go func() {
		resp, err := http.Get("http://" + ln.Addr().String() + "/")
		if err == nil {
			_, err = io.ReadAll(resp.Body)
			resp.Body.Close()
		}
		done <- err
	}()
	<-started

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if err := group.shutdown(ctx); err != nil {
		t.Fatalf("shutdown = %v, want nil", err)
	}
	select {
	case <-done: // the connection was closed
	case <-time.After(5 * time.Second):
		t.Fatal("the open connection was not closed")
	}
}
