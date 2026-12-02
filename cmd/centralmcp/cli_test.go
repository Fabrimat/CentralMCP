package main

import (
	"bytes"
	"os"
	"strings"
	"testing"
)

// failReader fails the test when a command reads standard input.
type failReader struct{ t *testing.T }

func (r failReader) Read([]byte) (int, error) {
	r.t.Error("standard input was read")
	return 0, os.ErrClosed
}

func TestDispatchNeverServesWithArguments(t *testing.T) {
	cases := []struct {
		args     []string
		code     int
		stdout   string
		stderr   string
		noOutput bool
	}{
		{args: []string{"--help"}, code: 0, stdout: "usage: centralmcp"},
		{args: []string{"-h"}, code: 0, stdout: "usage: centralmcp"},
		{args: []string{"-help"}, code: 0, stdout: "usage: centralmcp"},
		{args: []string{"help"}, code: 0, stdout: "Commands:"},
		{args: []string{"version"}, code: 0, stdout: "centralmcp dev"},
		{args: []string{"--version"}, code: 0, stdout: "centralmcp dev"},
		{args: []string{"-version"}, code: 0, stdout: "centralmcp dev"},
		{args: []string{"serve"}, code: 2, stderr: `unknown command or flag "serve"`},
		{args: []string{"--port=9"}, code: 2, stderr: "unknown command or flag"},
		{args: []string{"-x"}, code: 2, stderr: "usage: centralmcp"},
		{args: []string{""}, code: 2, stderr: "unknown command or flag"},
		{args: []string{"export", "-h"}, code: 0, stderr: "usage: centralmcp export"},
		{args: []string{"apply", "--help"}, code: 0, stderr: "usage: centralmcp apply"},
		{args: []string{"export", "--bogus"}, code: 1, stderr: "flag provided but not defined"},
		{args: []string{"hash-password", "--help"}, code: 0, stdout: "usage: centralmcp hash-password"},
		{args: []string{"hash-password", "secret"}, code: 2, stderr: "takes no arguments"},
		{args: []string{"import-metamcp", "-h"}, code: 0},
	}
	for _, c := range cases {
		t.Run(strings.Join(c.args, " "), func(t *testing.T) {
			// A data dir that must stay empty: nothing may open the database.
			dir := t.TempDir()
			t.Setenv("CENTRALMCP_DATA_DIR", dir)
			t.Setenv("CENTRALMCP_ADDR", "127.0.0.1:1")
			var stdout, stderr bytes.Buffer
			code, serve := dispatch(c.args, failReader{t}, &stdout, &stderr, os.Getenv)
			if serve {
				t.Fatal("asked to start the gateway")
			}
			if code != c.code {
				t.Errorf("exit code %d, want %d (stderr %q)", code, c.code, stderr.String())
			}
			if !strings.Contains(stdout.String(), c.stdout) {
				t.Errorf("stdout %q does not contain %q", stdout.String(), c.stdout)
			}
			if !strings.Contains(stderr.String(), c.stderr) {
				t.Errorf("stderr %q does not contain %q", stderr.String(), c.stderr)
			}
			if entries, _ := os.ReadDir(dir); len(entries) != 0 {
				t.Errorf("data dir was written: %v", entries)
			}
		})
	}
}

func TestDispatchServesWithoutArguments(t *testing.T) {
	var out bytes.Buffer
	if code, serve := dispatch(nil, failReader{t}, &out, &out, os.Getenv); !serve || code != 0 || out.Len() != 0 {
		t.Fatalf("serve %v, code %d, output %q", serve, code, out.String())
	}
}
