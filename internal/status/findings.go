package status

import (
	"fmt"
	"strings"
	"time"
)

// Finding levels.
const (
	LevelOK   = "OK"
	LevelWarn = "WARN"
	LevelFail = "FAIL"
)

// Thresholds of the problem rules.
const (
	// DegradedAfter is how long a server may stay degraded before WARN.
	DegradedAfter = 10 * time.Minute
	// ExpiryWindow is how close to expiry a token without a refresh token
	// must be to WARN.
	ExpiryWindow = 24 * time.Hour
	// FailStrikes is the number of consecutive refresh failures that is FAIL.
	FailStrikes = 3
)

// Finding is one line of the health output.
type Finding struct {
	Level  string `json:"level"`
	Server string `json:"server"`
	Reason string `json:"reason"`
}

// GatewayName is the server field of findings about the gateway itself.
const GatewayName = "gateway"

// Evaluate applies the problem rules to a report. Disabled servers are
// ignored. A server without a problem gets one OK finding.
func Evaluate(r Report, now time.Time) []Finding {
	var out []Finding
	if !r.Gateway.DBOK {
		out = append(out, Finding{LevelFail, GatewayName, "database not reachable"})
	}
	for _, sv := range r.Servers {
		if !sv.Enabled || sv.State == "disabled" {
			continue
		}
		fs := serverFindings(sv, now)
		if len(fs) == 0 {
			fs = []Finding{{LevelOK, sv.Name, okReason(sv)}}
		}
		out = append(out, fs...)
	}
	return out
}

func okReason(sv ServerInfo) string {
	if sv.State == "idle" {
		return "idle, not connected yet"
	}
	return fmt.Sprintf("%s, %d tools", sv.State, sv.Tools)
}

func serverFindings(sv ServerInfo, now time.Time) []Finding {
	var fs []Finding
	add := func(level, reason string) { fs = append(fs, Finding{level, sv.Name, reason}) }
	withErr := func(s string) string {
		if sv.LastError != "" {
			return s + ": " + oneLine(sv.LastError)
		}
		return s
	}
	switch sv.State {
	case "down":
		add(LevelFail, withErr(downFor("down", sv, now)))
	case "needs_auth":
		add(LevelFail, withErr(downFor("needs authorization", sv, now)))
	case "degraded":
		since, ok := parse(sv.DownSince)
		if ok && now.Sub(since) > DegradedAfter {
			add(LevelWarn, withErr(downFor("degraded", sv, now)))
		}
	}
	if o := sv.OAuth; o != nil {
		switch {
		case o.Terminal:
			add(LevelFail, fmt.Sprintf("oauth grant ended (%s), authorize again", o.LastErrorCode))
		case o.ConsecutiveFailures >= FailStrikes:
			add(LevelFail, fmt.Sprintf("oauth refresh failed %d times in a row (%s)", o.ConsecutiveFailures, o.LastErrorCode))
		case o.ConsecutiveFailures > 0:
			add(LevelWarn, fmt.Sprintf("oauth refresh failed %d time(s) (%s)", o.ConsecutiveFailures, o.LastErrorCode))
		}
		switch exp, known := parse(o.Expiry); {
		case o.Expiry == "unknown":
			add(LevelWarn, "oauth token expiry unknown")
		case known && o.NoRefreshToken && exp.Sub(now) < ExpiryWindow:
			add(LevelWarn, fmt.Sprintf("oauth token has no refresh token and expires %s", expiryText(exp, now)))
		}
	}
	return fs
}

func downFor(what string, sv ServerInfo, now time.Time) string {
	if since, ok := parse(sv.DownSince); ok {
		return fmt.Sprintf("%s for %s", what, now.Sub(since).Round(time.Second))
	}
	return what
}

func expiryText(exp, now time.Time) string {
	if d := exp.Sub(now); d > 0 {
		return "in " + d.Round(time.Minute).String()
	}
	return "already"
}

func parse(s string) (time.Time, bool) {
	t, err := time.Parse(time.RFC3339, s)
	return t, err == nil
}

// oneLine keeps a finding on one output line.
func oneLine(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

// Failed reports whether any finding is a FAIL.
func Failed(fs []Finding) bool {
	for _, f := range fs {
		if f.Level == LevelFail {
			return true
		}
	}
	return false
}
