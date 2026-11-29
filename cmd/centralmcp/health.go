package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Fabrimat/CentralMCP/internal/status"
)

// Exit codes of the health command; see docs/design.md, "Health command".
const (
	exitHealthy     = 0
	exitProblem     = 1
	exitUnreachable = 2
)

// healthReport is the --json output: the status of the gateway plus the
// findings and the verdict. Status is "ok", "problems" or "unreachable".
type healthReport struct {
	Status   string              `json:"status"`
	Error    string              `json:"error,omitempty"`
	Gateway  *status.GatewayInfo `json:"gateway,omitempty"`
	Servers  []status.ServerInfo `json:"servers"`
	Findings []status.Finding    `json:"findings"`
}

// runHealth is the health subcommand. It returns the exit code.
func runHealth(args []string, stdout, stderr io.Writer, getenv func(string) string, now time.Time) int {
	fs := flag.NewFlagSet("health", flag.ContinueOnError)
	fs.SetOutput(stderr)
	socket := fs.String("socket", "", "control socket path (default $CENTRALMCP_DATA_DIR/control.sock)")
	asJSON := fs.Bool("json", false, "print the full status and the findings as JSON")
	inverted := fs.Bool("problem-exit-zero", false, "exit 0 when there is a problem (a FAIL or an unreachable gateway), 1 when all is healthy")
	if err := fs.Parse(args); err != nil {
		// A usage error is no verdict; the inverted mode never exits 2.
		if invertedRequested(args) {
			return exitHealthy
		}
		return exitUnreachable
	}
	path := *socket
	if path == "" {
		dir := getenv("CENTRALMCP_DATA_DIR")
		if dir == "" {
			dir = "/data"
		}
		path = status.SocketPath(dir)
	}

	rep := healthReport{Servers: []status.ServerInfo{}, Findings: []status.Finding{}}
	r, err := fetchStatus(path)
	if err != nil {
		rep.Status = "unreachable"
		rep.Error = err.Error()
		rep.Findings = []status.Finding{{Level: status.LevelFail, Server: status.GatewayName, Reason: "unreachable: " + err.Error()}}
	} else {
		rep.Gateway, rep.Servers = &r.Gateway, r.Servers
		rep.Findings = status.Evaluate(r, now)
		rep.Status = "ok"
		if status.Failed(rep.Findings) {
			rep.Status = "problems"
		}
	}

	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(rep)
	} else {
		printFindings(stdout, rep)
	}
	return exitCode(rep.Status, *inverted)
}

// invertedRequested reports whether args ask for --problem-exit-zero, in any
// of the forms the flag package accepts (-f, --f, -f=value, --f=value), so a
// usage error elsewhere on the command line still honours the contract.
func invertedRequested(args []string) bool {
	on := false
	for _, a := range args {
		if a == "--" {
			break
		}
		name := strings.TrimPrefix(strings.TrimPrefix(a, "-"), "-")
		if name == a {
			continue
		}
		name, val, hasVal := strings.Cut(name, "=")
		if name != "problem-exit-zero" {
			continue
		}
		on = true
		if hasVal {
			if v, err := strconv.ParseBool(val); err == nil {
				on = v
			}
		}
	}
	return on
}

// exitCode maps the verdict to the exit code. By default 0 is healthy, 1 a
// FAIL, 2 an unreachable or failing gateway. With inverted set, for monitors
// that treat exit 0 as "there is a problem", a FAIL and an unreachable
// gateway both exit 0, healthy exits 1 and 2 is never used.
func exitCode(verdict string, inverted bool) int {
	if inverted {
		if verdict == "ok" {
			return exitProblem
		}
		return exitHealthy
	}
	switch verdict {
	case "ok":
		return exitHealthy
	case "problems":
		return exitProblem
	}
	return exitUnreachable
}

func printFindings(w io.Writer, rep healthReport) {
	var warns, fails int
	for _, f := range rep.Findings {
		fmt.Fprintf(w, "%s %s: %s\n", f.Level, f.Server, f.Reason)
		switch f.Level {
		case status.LevelWarn:
			warns++
		case status.LevelFail:
			fails++
		}
	}
	fmt.Fprintf(w, "summary: %s (%d FAIL, %d WARN)\n", rep.Status, fails, warns)
}

// fetchStatus reads the report from the control socket.
func fetchStatus(path string) (status.Report, error) {
	client := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", path)
			},
			DisableKeepAlives: true,
		},
	}
	resp, err := client.Get("http://control/status")
	if err != nil {
		return status.Report{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return status.Report{}, fmt.Errorf("status endpoint answered %d", resp.StatusCode)
	}
	var r status.Report
	dec := json.NewDecoder(io.LimitReader(resp.Body, 4<<20))
	if err := dec.Decode(&r); err != nil {
		return status.Report{}, fmt.Errorf("malformed status: %w", err)
	}
	if r.Gateway.StartedAt == "" && r.Gateway.Version == "" {
		return status.Report{}, errors.New("malformed status: no gateway section")
	}
	return r, nil
}
