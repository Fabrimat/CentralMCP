package main

import (
	"bytes"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// serveStatus answers every request on a unix socket with the given body.
func serveStatus(t *testing.T, code int, body string) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "cmcp")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	path := filepath.Join(dir, "control.sock")
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(code)
		_, _ = w.Write([]byte(body))
	})}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	return path
}

func statusBody(servers string) string {
	return `{"gateway":{"version":"t","started_at":"2026-01-01T00:00:00Z","db_ok":true},"servers":[` + servers + `]}`
}

const (
	okServer   = `{"name":"a","enabled":true,"auth_mode":"none","state":"ok","tools":2}`
	warnServer = `{"name":"b","enabled":true,"auth_mode":"oauth","state":"ok","tools":1,"oauth":{"expiry":"unknown","can_refresh":true,"consecutive_failures":0,"no_refresh_token":false,"terminal":false}}`
	failServer = `{"name":"c","enabled":true,"auth_mode":"none","state":"down","untrusted_last_error":"boom","tools":0}`
)

func TestHealthExitCodes(t *testing.T) {
	healthy := serveStatus(t, 200, statusBody(okServer))
	warn := serveStatus(t, 200, statusBody(okServer+","+warnServer))
	fail := serveStatus(t, 200, statusBody(okServer+","+failServer))
	malformed := serveStatus(t, 200, "this is not json")
	badStatus := serveStatus(t, 500, "oops")
	empty := serveStatus(t, 200, "{}")
	none := filepath.Join(t.TempDir(), "missing.sock")

	tests := []struct {
		name         string
		socket       string
		def, inverse int
	}{
		{"all healthy", healthy, 0, 1},
		{"warn only", warn, 0, 1},
		{"fail", fail, 1, 0},
		{"unreachable", none, 2, 0},
		{"malformed", malformed, 2, 0},
		{"server error", badStatus, 2, 0},
		{"empty object", empty, 2, 0},
	}
	for _, tt := range tests {
		for _, js := range []bool{false, true} {
			for _, inv := range []bool{false, true} {
				args := []string{"--socket", tt.socket}
				want := tt.def
				if js {
					args = append(args, "--json")
				}
				if inv {
					args = append(args, "--problem-exit-zero")
					want = tt.inverse
				}
				var out, errb bytes.Buffer
				got := runHealth(args, &out, &errb, func(string) string { return "" }, time.Now())
				if got != want {
					t.Errorf("%s %v: exit %d, want %d\n%s", tt.name, args, got, want, out.String())
				}
			}
		}
	}
}

func TestHealthUnreachableWithProblemExitZeroExitsZero(t *testing.T) {
	var out bytes.Buffer
	got := runHealth([]string{"--problem-exit-zero", "--socket", filepath.Join(t.TempDir(), "nope.sock")}, &out, &out,
		func(string) string { return "" }, time.Now())
	if got != 0 {
		t.Fatalf("exit %d, want 0: %s", got, out.String())
	}
	// A usage error never exits 2 in this mode either.
	if got := runHealth([]string{"--problem-exit-zero", "--bogus"}, &out, &out, func(string) string { return "" }, time.Now()); got != 0 {
		t.Fatalf("usage error: exit %d, want 0", got)
	}
}

func TestHealthTextOutput(t *testing.T) {
	sock := serveStatus(t, 200, statusBody(okServer+","+failServer))
	var out bytes.Buffer
	runHealth([]string{"--socket", sock}, &out, &out, func(string) string { return "" }, time.Now())
	text := out.String()
	for _, want := range []string{"OK a: ", "FAIL c: down", "summary: problems (1 FAIL, 0 WARN)"} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q in:\n%s", want, text)
		}
	}
}

func TestHealthJSONOutput(t *testing.T) {
	sock := serveStatus(t, 200, statusBody(okServer+","+failServer))
	var out bytes.Buffer
	runHealth([]string{"--socket", sock, "--json"}, &out, &out, func(string) string { return "" }, time.Now())
	var rep map[string]any
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatal(err, out.String())
	}
	if rep["status"] != "problems" || rep["gateway"] == nil || len(rep["servers"].([]any)) != 2 || len(rep["findings"].([]any)) != 2 {
		t.Fatalf("report = %v", rep)
	}
	out.Reset()
	runHealth([]string{"--socket", filepath.Join(t.TempDir(), "x.sock"), "--json"}, &out, &out, func(string) string { return "" }, time.Now())
	rep = nil
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil || rep["status"] != "unreachable" {
		t.Fatalf("unreachable report = %v %v", rep, err)
	}
}

func TestHealthSocketFromDataDir(t *testing.T) {
	sock := serveStatus(t, 200, statusBody(okServer))
	var out bytes.Buffer
	got := runHealth(nil, &out, &out, func(k string) string {
		if k == "CENTRALMCP_DATA_DIR" {
			return filepath.Dir(sock)
		}
		return ""
	}, time.Now())
	if got != 0 {
		t.Fatalf("exit %d: %s", got, out.String())
	}
}

func TestHealthDoesNotPrintUpstreamText(t *testing.T) {
	sock := serveStatus(t, 200, statusBody(failServer))
	var out bytes.Buffer
	runHealth([]string{"--socket", sock}, &out, &out, func(string) string { return "" }, time.Now())
	if strings.Contains(out.String(), "boom") {
		t.Fatalf("upstream text in text output:\n%s", out.String())
	}
}

func TestInvertedFlagForms(t *testing.T) {
	none := filepath.Join(t.TempDir(), "nope.sock")
	tests := []struct {
		args []string
		want int
	}{
		{[]string{"--problem-exit-zero=true", "--bogus"}, 0},
		{[]string{"-problem-exit-zero=1", "--bogus"}, 0},
		{[]string{"--bogus", "--problem-exit-zero"}, 0},
		{[]string{"--problem-exit-zero=false", "--bogus"}, 2},
		{[]string{"--bogus"}, 2},
		{[]string{"--socket", none, "--problem-exit-zero=true"}, 0},
		{[]string{"--socket", none, "--problem-exit-zero=false"}, 2},
	}
	for _, tt := range tests {
		var out bytes.Buffer
		if got := runHealth(tt.args, &out, &out, func(string) string { return "" }, time.Now()); got != tt.want {
			t.Errorf("%v: exit %d, want %d", tt.args, got, tt.want)
		}
	}
}

// A gateway that accepts and never answers must not hang the monitor.
func TestHealthHungSocketTimesOut(t *testing.T) {
	dir, err := os.MkdirTemp("", "cmcp")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "control.sock")
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			defer c.Close()
		}
	}()
	for args, want := range map[string]int{"": 2, "--problem-exit-zero": 0} {
		a := []string{"--socket", path}
		if args != "" {
			a = append(a, args)
		}
		start := time.Now()
		var out bytes.Buffer
		got := runHealth(a, &out, &out, func(string) string { return "" }, time.Now())
		if got != want || time.Since(start) > 7*time.Second {
			t.Errorf("%v: exit %d after %v, want %d within 7s", a, got, time.Since(start), want)
		}
	}
}
