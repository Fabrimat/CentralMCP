package upstream

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// Redacted replaces the value of a sensitive key in a tool result.
const Redacted = "[redacted]"

// maxRedactJSON bounds the text that is parsed as JSON; larger texts only
// get the pattern fallback, which does not build a tree.
const maxRedactJSON = 8 << 20

// builtinRedactKeys are the key names whose values are always redacted when
// redaction is on. Matching ignores case and ignores '-' and '_' (camelCase matches too).
var builtinRedactKeys = []string{
	"access_token", "refresh_token", "id_token", "token", "account_token",
	"api_key", "apikey", "secret", "client_secret", "password",
	"authorization", "icalendar_feed",
}

// kvRE finds a quoted "key": "string value" pair anywhere in a text. The
// key is checked against the key set by the caller, so one pattern serves
// every server.
var kvRE = regexp.MustCompile(`"([^"\\\n]{1,64})"(\s*:\s*)"(?:[^"\\]|\\.)*"`)

// resultRedactor redacts the sensitive values of tool results.
type resultRedactor struct {
	keys map[string]struct{}
}

// normalizeKey lowercases a key and drops '-' and '_', so access_token,
// Access-Token and accessToken are one key.
func normalizeKey(k string) string {
	return strings.NewReplacer("-", "", "_", "").Replace(strings.ToLower(k))
}

// newResultRedactor returns a redactor for the built-in keys plus extra.
func newResultRedactor(extra []string) *resultRedactor {
	r := &resultRedactor{keys: make(map[string]struct{}, len(builtinRedactKeys)+len(extra))}
	for _, k := range builtinRedactKeys {
		r.keys[normalizeKey(k)] = struct{}{}
	}
	for _, k := range extra {
		r.keys[normalizeKey(k)] = struct{}{}
	}
	return r
}

func (r *resultRedactor) sensitive(key string) bool {
	_, ok := r.keys[normalizeKey(key)]
	return ok
}

// result redacts res in place: structured content, text content that is
// JSON or carries JSON-like pairs, and the text of embedded resources. It
// reports whether anything changed. It never panics on odd input.
func (r *resultRedactor) result(res *mcp.CallToolResult) (changed bool) {
	if res == nil {
		return false
	}
	defer func() {
		// Redaction is a safety net: a bug in it must not turn a result
		// into a crash of the caller.
		if v := recover(); v != nil {
			changed = false
		}
	}()
	if res.StructuredContent != nil {
		if v, ok := r.value(res.StructuredContent); ok {
			res.StructuredContent = v
			changed = true
		}
	}
	for _, c := range res.Content {
		switch c := c.(type) {
		case *mcp.TextContent:
			if c == nil {
				continue
			}
			if out, ok := r.text(c.Text); ok {
				c.Text = out
				changed = true
			}
		case *mcp.EmbeddedResource:
			if c == nil || c.Resource == nil {
				continue
			}
			if out, ok := r.text(c.Resource.Text); ok {
				c.Resource.Text = out
				changed = true
			}
		}
	}
	return changed
}

// text redacts a text and returns the new text; ok is false, and the text
// is not to be replaced, when nothing was redacted.
func (r *resultRedactor) text(s string) (string, bool) {
	if s == "" {
		return s, false
	}
	t := strings.TrimSpace(s)
	if (t[0] == '{' || t[0] == '[') && len(t) <= maxRedactJSON {
		if out, ok, whole := r.json([]byte(t)); whole {
			if !ok {
				return s, false
			}
			return string(out), true
		}
	}
	out := r.pairs(s)
	return out, out != s
}

// json redacts one JSON document. whole is false when b is not exactly one
// JSON value (malformed, or followed by more text), and the caller falls
// back to the pattern.
func (r *resultRedactor) json(b []byte) (out []byte, changed, whole bool) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, false, false
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, false, false
	}
	nv, ok := r.value(v)
	if !ok {
		return nil, false, true
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(nv); err != nil {
		return nil, false, false
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), true, true
}

// pairs redacts the quoted string values of sensitive keys found in prose.
func (r *resultRedactor) pairs(s string) string {
	if !strings.Contains(s, `"`) {
		return s
	}
	return kvRE.ReplaceAllStringFunc(s, func(m string) string {
		sub := kvRE.FindStringSubmatch(m)
		if sub == nil || !r.sensitive(sub[1]) {
			return m
		}
		return `"` + sub[1] + `"` + sub[2] + `"` + Redacted + `"`
	})
}

// value redacts a decoded JSON value, in place for maps and slices, and
// returns it with whether anything changed. Values of types other than the
// ones json.Unmarshal produces go through a marshal round trip.
func (r *resultRedactor) value(v any) (any, bool) {
	switch x := v.(type) {
	case nil, bool, json.Number, float64:
		return v, false
	case string:
		out := r.pairs(x)
		return out, out != x
	case []any:
		changed := false
		for i, e := range x {
			if nv, ok := r.value(e); ok {
				x[i] = nv
				changed = true
			}
		}
		return x, changed
	case map[string]any:
		changed := false
		for k, e := range x {
			if r.sensitive(k) {
				switch s := e.(type) {
				case nil, bool:
				case string:
					if s != Redacted {
						x[k] = Redacted
						changed = true
					}
				default:
					x[k] = Redacted
					changed = true
				}
				continue
			}
			if nv, ok := r.value(e); ok {
				x[k] = nv
				changed = true
			}
		}
		return x, changed
	case json.RawMessage:
		if out, ok, whole := r.json(x); whole && ok {
			return json.RawMessage(out), true
		}
		return v, false
	default:
		b, err := json.Marshal(v)
		if err != nil {
			return v, false
		}
		if out, ok, whole := r.json(b); whole && ok {
			return json.RawMessage(out), true
		}
		return v, false
	}
}
