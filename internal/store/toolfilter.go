package store

import (
	"path"
	"strings"
	"unicode"
)

// ValidateToolPatterns checks a tool filter list: at most MaxToolPatterns
// glob patterns (path.Match syntax), each non-empty, without whitespace and
// at most MaxToolPatternLen bytes. which names the list in the message.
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
		}
		if _, err := path.Match(p, ""); err != nil {
			return invalid("tool %s pattern %q is not a valid glob", which, p)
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

// ToolAllowed reports whether a tool with the given upstream name is
// exposed: allow is empty or matches it, and deny does not. A pattern that
// cannot be evaluated never allows and always denies, so a corrupt row
// fails closed.
func ToolAllowed(allow, deny []string, name string) bool {
	if len(allow) > 0 {
		ok := false
		for _, p := range allow {
			if m, err := path.Match(p, name); err == nil && m {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
	}
	for _, p := range deny {
		if m, err := path.Match(p, name); err != nil || m {
			return false
		}
	}
	return true
}

// ToolAllowed reports whether the server exposes the tool, see ToolAllowed.
func (sv *Server) ToolAllowed(name string) bool {
	return ToolAllowed(sv.ToolsAllow, sv.ToolsDeny, name)
}
