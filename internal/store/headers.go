package store

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// HeaderNameRE matches a valid HTTP header name (an RFC 9110 token).
var HeaderNameRE = regexp.MustCompile("^[A-Za-z0-9!#$%&'*+.^_`|~-]+$")

// Headers the transport sets itself; overriding them would break MCP.
var reservedHeaders = map[string]bool{
	"host": true, "content-length": true, "content-type": true, "accept": true,
	"connection": true, "transfer-encoding": true, "mcp-session-id": true,
	"mcp-protocol-version": true, "last-event-id": true,
}

// IsReservedHeader reports whether the gateway sets the header itself, so a
// static header of that name cannot be stored.
func IsReservedHeader(name string) bool { return reservedHeaders[strings.ToLower(name)] }

// HasControl reports whether s holds a control character (line breaks
// included).
func HasControl(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

// CheckHeader checks one static header. The error text is meant for the
// admin and never holds the value.
func CheckHeader(name, value string) error {
	if HasControl(name) || HasControl(value) {
		return errors.New("Headers cannot contain line breaks or control characters.")
	}
	if !HeaderNameRE.MatchString(name) {
		return fmt.Errorf("The header name %q is not valid.", name)
	}
	if IsReservedHeader(name) {
		return fmt.Errorf("The %s header is set by the gateway and cannot be overridden.", name)
	}
	return nil
}
