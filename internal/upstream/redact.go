package upstream

import (
	"net/url"
	"regexp"
)

var urlRE = regexp.MustCompile(`[a-zA-Z][a-zA-Z0-9+.-]*://[^\s"'<>]+`)

// RedactURLs reduces every URL in s to its scheme and host; see redactURLs.
func RedactURLs(s string) string { return redactURLs(s) }

// redactURLs reduces every URL in s to its scheme and host. Some MCP
// servers carry a secret in the URL path or query, and SDK and net/http
// errors quote the URL they failed on, so error text is redacted before it
// is stored or logged.
func redactURLs(s string) string {
	return urlRE.ReplaceAllStringFunc(s, func(raw string) string {
		u, err := url.Parse(raw)
		if err != nil || u.Host == "" {
			return "[url]"
		}
		out := u.Scheme + "://" + u.Host
		if u.Path != "" && u.Path != "/" || u.RawQuery != "" || u.Fragment != "" {
			out += "/..."
		}
		return out
	})
}
