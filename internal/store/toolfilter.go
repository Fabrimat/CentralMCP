package store

import (
	"strings"
	"unicode"
)

// CorruptToolPattern stands in for a tool filter list that could not be
// decoded from the database. It is an invalid pattern, so the filter fails
// closed, and saving the server is refused until the list is replaced.
const CorruptToolPattern = "["

// ValidateToolPatterns checks a tool filter list: at most MaxToolPatterns
// glob patterns (see MatchTool), each non-empty, without whitespace and at
// most MaxToolPatternLen bytes. Brackets and backslashes are refused: the
// patterns have no character classes or escapes, so they stay unambiguous.
// which names the list in the message.
func ValidateToolPatterns(which string, patterns []string) error {
	if len(patterns) > MaxToolPatterns {
		return invalid("tool %s list has %d patterns, at most %d are allowed", which, len(patterns), MaxToolPatterns)
	}
	for _, p := range patterns {
		switch {
		case p == "":
			return invalid("tool %s list contains an empty pattern", which)
		case len(p) > MaxToolPatternLen:
			return invalid("tool %s pattern is %d bytes, at most %d are allowed", which, len(p), MaxToolPatternLen)
		case strings.IndexFunc(p, unicode.IsSpace) >= 0 || strings.IndexFunc(p, unicode.IsControl) >= 0:
			return invalid("tool %s pattern %q contains whitespace or control characters", which, p)
		case strings.ContainsAny(p, `[]\`):
			return invalid("tool %s pattern %q: character classes and escapes are not supported, use * and ?", which, p)
		}
	}
	return nil
}

// ValidateRedactKeys checks the extra key names whose values are redacted
// in tool results: at most MaxRedactKeys, each non-empty, at most
// MaxRedactKeyLen bytes, without control characters, quotes or backslashes.
func ValidateRedactKeys(keys []string) error {
	if len(keys) > MaxRedactKeys {
		return invalid("redact key list has %d entries, at most %d are allowed", len(keys), MaxRedactKeys)
	}
	for _, k := range keys {
		switch {
		case strings.TrimSpace(k) == "" || k != strings.TrimSpace(k):
			return invalid("redact keys must be non-empty and without surrounding whitespace")
		case len(k) > MaxRedactKeyLen:
			return invalid("redact key is %d bytes, at most %d are allowed", len(k), MaxRedactKeyLen)
		case strings.ContainsAny(k, "\"\\") || strings.IndexFunc(k, unicode.IsControl) >= 0:
			return invalid("redact key %q contains a quote, backslash or control character", k)
		}
	}
	return nil
}

// MatchTool reports whether name matches the glob pattern: '*' matches any
// run of characters, '/' included, '?' matches any one character, and
// everything else matches itself (so '[' and '.' are literal). The whole
// name must match. Unlike path.Match, a '/' in a tool name cannot slip past
// a '*'.
func MatchTool(pattern, name string) bool {
	p, n := []rune(pattern), []rune(name)
	pi, ni := 0, 0
	star, mark := -1, 0
	for ni < len(n) {
		switch {
		case pi < len(p) && p[pi] == '*':
			star, mark = pi, ni
			pi++
		case pi < len(p) && (p[pi] == '?' || p[pi] == n[ni]):
			pi++
			ni++
		case star >= 0:
			mark++
			pi, ni = star+1, mark
		default:
			return false
		}
	}
	for pi < len(p) && p[pi] == '*' {
		pi++
	}
	return pi == len(p)
}

// ToolAllowed reports whether a tool with the given upstream name is
// exposed: allow is empty or has a pattern matching it, and no pattern of
// deny matches it. See MatchTool for the pattern syntax. A filter with a
// pattern ValidateToolPatterns would refuse (a hand-edited row) fails
// closed: no tool is allowed, rather than guessing what it meant.
func ToolAllowed(allow, deny []string, name string) bool {
	if ToolFilterValid(allow, deny) != nil {
		return false
	}
	if len(allow) > 0 {
		ok := false
		for _, p := range allow {
			if MatchTool(p, name) {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
	}
	for _, p := range deny {
		if MatchTool(p, name) {
			return false
		}
	}
	return true
}

// ToolFilterValid reports whether both lists pass ValidateToolPatterns.
func ToolFilterValid(allow, deny []string) error {
	if err := ValidateToolPatterns("allow", allow); err != nil {
		return err
	}
	return ValidateToolPatterns("deny", deny)
}

// ToolAllowed reports whether the server exposes the tool, see ToolAllowed.
func (sv *Server) ToolAllowed(name string) bool {
	return ToolAllowed(sv.ToolsAllow, sv.ToolsDeny, name)
}
