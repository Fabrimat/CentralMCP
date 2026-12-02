package upstream

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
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
	"auth_token", "oauth_token", "session_token", "bearer_token", "private_key",
	"x_api_key", "access_key", "secret_key", "secret_access_key",
}

// failedBlock replaces a content block whose redaction could not be done.
const failedBlock = "[redacted: content could not be checked]"

// kvRE finds a quoted "key": "string value" pair anywhere in a text. The
// key is checked against the key set by the caller, so one pattern serves
// every server.
var kvRE = regexp.MustCompile(`"([^"\\\n]{1,64})"(\s*:\s*)"(?:[^"\\]|\\.)*"`)

// resultRedactor redacts the sensitive values of tool results.
type resultRedactor struct {
	keys map[string]struct{}
	// log and server are for the warning when redaction itself fails.
	log    *slog.Logger
	server string
	// probe, if set, is called with each text before it is redacted.
	// Tests use it to inject a failure.
	probe func(text string)
}

// normalizeKey lowercases a key and drops '-' and '_', so access_token,
// Access-Token and accessToken are one key.
func normalizeKey(k string) string {
	return keySeparators.Replace(strings.ToLower(k))
}

// keySeparators is built once: normalizeKey runs for every key of every
// result.
var keySeparators = strings.NewReplacer("-", "", "_", "")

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
// reports whether anything changed. Redaction is a safety net that must not
// fail open: a block whose redaction panics is replaced by a notice (and
// structured content is dropped), the other blocks are still redacted.
func (r *resultRedactor) result(res *mcp.CallToolResult) (changed bool) {
	if res == nil {
		return false
	}
	if res.StructuredContent != nil {
		var v any
		var ok bool
		if r.guard(func() { v, ok = r.value(res.StructuredContent) }) {
			if ok {
				res.StructuredContent = v
				changed = true
			}
		} else {
			res.StructuredContent = nil
			changed = true
		}
	}
	for i, c := range res.Content {
		nc, ch := r.content(c)
		res.Content[i] = nc
		changed = changed || ch
	}
	return changed
}

// content redacts the text of one content block in place. A block whose
// redaction fails is replaced by a notice.
func (r *resultRedactor) content(c mcp.Content) (mcp.Content, bool) {
	var text *string
	switch c := c.(type) {
	case *mcp.TextContent:
		if c != nil {
			text = &c.Text
		}
	case *mcp.EmbeddedResource:
		if c != nil && c.Resource != nil {
			text = &c.Resource.Text
		}
	}
	if text == nil {
		return c, false
	}
	changed, ok := r.textInPlace(text)
	if !ok {
		return &mcp.TextContent{Text: failedBlock}, true
	}
	return c, changed
}

// textInPlace redacts *text. ok is false when the redaction failed; the
// caller then withholds the text.
func (r *resultRedactor) textInPlace(text *string) (changed, ok bool) {
	var out string
	if !r.guard(func() { out, changed = r.text(*text) }) {
		return false, false
	}
	if changed {
		*text = out
	}
	return changed, true
}

// resource redacts the text contents of a resources/read result in place,
// like the text of a tool result. Binary (blob) contents are left as they
// are.
func (r *resultRedactor) resource(res *mcp.ReadResourceResult) (changed bool) {
	if res == nil {
		return false
	}
	for _, c := range res.Contents {
		if c == nil || c.Text == "" {
			continue
		}
		ch, ok := r.textInPlace(&c.Text)
		if !ok {
			c.Text, ch = failedBlock, true
		}
		changed = changed || ch
	}
	return changed
}

// prompt redacts the messages of a prompts/get result in place.
func (r *resultRedactor) prompt(res *mcp.GetPromptResult) (changed bool) {
	if res == nil {
		return false
	}
	for _, m := range res.Messages {
		if m == nil {
			continue
		}
		nc, ch := r.content(m.Content)
		m.Content = nc
		changed = changed || ch
	}
	return changed
}

// guard runs f and reports whether it finished without a panic.
func (r *resultRedactor) guard(f func()) (ok bool) {
	defer func() {
		if v := recover(); v != nil {
			ok = false
			if r.log != nil {
				r.log.Warn("result redaction failed, content withheld", "server", r.server)
			}
		}
	}()
	f()
	return true
}

// text redacts a text and returns the new text; ok is false, and the text
// is not to be replaced, when nothing was redacted.
func (r *resultRedactor) text(s string) (string, bool) {
	if r.probe != nil {
		r.probe(s)
	}
	t := strings.TrimSpace(s)
	if t == "" {
		return s, false
	}
	if (t[0] == '{' || t[0] == '[') && len(t) <= maxRedactJSON {
		if out, ok, whole := r.json([]byte(t)); whole {
			if ok {
				return string(out), true
			}
			// A clean document can still carry a sensitive key twice (the
			// decoder keeps the last one): check the raw text as well.
			pr := r.pairs(s)
			return pr, pr != s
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
			// What cannot be checked is not passed on.
			return failedBlock, true
		}
		if out, ok, whole := r.json(b); whole && ok {
			return json.RawMessage(out), true
		}
		return v, false
	}
}
