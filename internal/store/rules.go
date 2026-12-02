package store

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"
	"net/url"
	"path"
	"strconv"
	"strings"
	"time"
	"unicode"
)

// RuleTarget is what an access rule blocks.
type RuleTarget string

const (
	// RuleTool blocks the tools whose upstream name matches the rule's
	// pattern, or only some of their calls when the rule has conditions.
	RuleTool RuleTarget = "tool"
	// RuleResource blocks the resources whose URI, and the resource
	// templates whose URI template, matches the pattern: they are not
	// listed and reads of a matching URI are refused.
	RuleResource RuleTarget = "resource"
	// RulePrompt blocks the prompts whose upstream name matches the
	// pattern.
	RulePrompt RuleTarget = "prompt"
)

// Valid reports whether t is a known target.
func (t RuleTarget) Valid() bool { return t == RuleTool || t == RuleResource || t == RulePrompt }

// MaxResourcePatternLen is the longest resource URI pattern.
const MaxResourcePatternLen = 512

// Limits of access rules.
const (
	MaxRules            = 200 // per server
	MaxRuleConditions   = 8
	MaxRulePathSegments = 8
	MaxRulePathSegLen   = 64
	MaxRuleValues       = 64
	MaxRuleValueLen     = 256
	MaxRuleNoteLen      = 200
)

// Condition is a test on one argument of a tool call. Path names the
// argument: keys joined by '.', for example "operator" or "body.type".
// Arrays met on the way, and an array at the end, are looked into element
// by element.
//
// Without NotIn the condition holds when a value found at Path matches one
// of Values. With NotIn it holds when the argument is missing or any value
// found does not match one of Values: an "only these values" list.
//
// Values are globs (see MatchTool) compared without regard to case or
// surrounding whitespace; numbers and booleans are compared in their JSON
// form. A value that is an object, or an array inside an array, cannot be
// compared and always makes the condition hold, so the call is refused
// rather than guessed about. A null counts as missing.
type Condition struct {
	Path   string   `json:"path"`
	NotIn  bool     `json:"not_in,omitempty"`
	Values []string `json:"values"`
}

// Rule is an access rule of a server. A call is refused when the target's
// name matches Pattern and every condition holds; a rule without conditions
// blocks the target outright and hides it from listings.
type Rule struct {
	ID       int64
	ServerID int64
	// NamespaceID limits the rule to calls through one namespace; 0 applies
	// it in every namespace. Admin calls that name no namespace (the admin
	// test) get every rule of the server.
	NamespaceID int64
	Target      RuleTarget
	Pattern     string
	Conditions  []Condition
	Note        string
	CreatedAt   time.Time
	// Locked: the rule can be unlocked, and so changed or removed, only by
	// a person in the admin UI. DeleteRule refuses a locked rule.
	Locked bool

	// corrupt is set on a stored rule that could not be decoded or does
	// not validate. Such a rule makes its server's policy fail closed.
	corrupt bool
}

// Whole reports whether the rule blocks its target outright.
func (r *Rule) Whole() bool { return len(r.Conditions) == 0 }

// Validate reports whether the rule would be accepted by CreateRule.
func (r *Rule) Validate() error {
	if !r.Target.Valid() {
		return invalid("rule target %q is not supported", r.Target)
	}
	if r.Target == RuleResource {
		if err := validateResourcePattern(r.Pattern); err != nil {
			return err
		}
	} else if err := ValidateToolPatterns("rule", []string{r.Pattern}); err != nil {
		return err
	}
	if r.Target != RuleTool && len(r.Conditions) > 0 {
		return invalid("argument conditions are supported for tool rules only")
	}
	if len(r.Conditions) > MaxRuleConditions {
		return invalid("a rule has at most %d conditions", MaxRuleConditions)
	}
	for _, c := range r.Conditions {
		if err := c.validate(); err != nil {
			return err
		}
	}
	if len(r.Note) > MaxRuleNoteLen || strings.IndexFunc(r.Note, unicode.IsControl) >= 0 {
		return invalid("rule note must be at most %d bytes without control characters", MaxRuleNoteLen)
	}
	return nil
}

// validateResourcePattern is ValidateToolPatterns for one URI pattern,
// which may be longer.
func validateResourcePattern(p string) error {
	switch {
	case p == "":
		return invalid("resource pattern is empty")
	case len(p) > MaxResourcePatternLen:
		return invalid("resource pattern is %d bytes, at most %d are allowed", len(p), MaxResourcePatternLen)
	case strings.IndexFunc(p, unicode.IsSpace) >= 0 || strings.IndexFunc(p, unicode.IsControl) >= 0:
		return invalid("resource pattern %q contains whitespace or control characters", p)
	case strings.ContainsAny(p, `[]\`):
		return invalid("resource pattern %q: character classes and escapes are not supported, use * and ?", p)
	}
	return validateResourceSpelling(p)
}

func (c Condition) validate() error {
	segs := strings.Split(c.Path, ".")
	if c.Path == "" || len(segs) > MaxRulePathSegments {
		return invalid("argument path must have 1 to %d keys joined by '.'", MaxRulePathSegments)
	}
	for _, s := range segs {
		if s == "" || len(s) > MaxRulePathSegLen || strings.IndexFunc(s, unicode.IsSpace) >= 0 || strings.IndexFunc(s, unicode.IsControl) >= 0 {
			return invalid("argument path %q: every key must be 1-%d bytes without whitespace", c.Path, MaxRulePathSegLen)
		}
	}
	if len(c.Values) == 0 || len(c.Values) > MaxRuleValues {
		return invalid("argument %q needs 1 to %d values", c.Path, MaxRuleValues)
	}
	for _, v := range c.Values {
		switch {
		case strings.TrimSpace(v) == "" || len(v) > MaxRuleValueLen:
			return invalid("argument %q: values must be non-empty and at most %d bytes", c.Path, MaxRuleValueLen)
		case strings.IndexFunc(v, unicode.IsControl) >= 0:
			return invalid("argument %q: value %q contains control characters", c.Path, v)
		case strings.ContainsAny(v, `[]\`):
			return invalid("argument %q: value %q: character classes and escapes are not supported, use * and ?", c.Path, v)
		}
	}
	return nil
}

// String writes the condition the way the admin UI reads it:
// "operator in delete, archive" or "model not in task, list".
func (c Condition) String() string {
	op := " in "
	if c.NotIn {
		op = " not in "
	}
	return c.Path + op + strings.Join(c.Values, ", ")
}

// ParseConditions reads conditions one per line, "<path> in <v1>, <v2>" or
// "<path> not in <v1>, <v2>". Blank lines are skipped.
func ParseConditions(text string) ([]Condition, error) {
	var out []Condition
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		path, rest, ok := strings.Cut(line, " ")
		rest = strings.TrimSpace(rest)
		var c Condition
		switch {
		case !ok:
			return nil, invalid("condition %q: write <argument> in <values> or <argument> not in <values>", line)
		case strings.HasPrefix(rest, "not in "):
			c.NotIn, rest = true, rest[len("not in "):]
		case strings.HasPrefix(rest, "in "):
			rest = rest[len("in "):]
		default:
			return nil, invalid("condition %q: write <argument> in <values> or <argument> not in <values>", line)
		}
		c.Path = path
		for _, v := range strings.Split(rest, ",") {
			if v = strings.TrimSpace(v); v != "" {
				c.Values = append(c.Values, v)
			}
		}
		if err := c.validate(); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, nil
}

func normalizeValue(s string) string { return strings.ToLower(strings.TrimSpace(s)) }

// leaf is one value found at a condition's path.
type leaf struct {
	text    string
	missing bool
	opaque  bool
	number  bool // text is a JSON number
}

// leaves returns the values at path in v, looking into arrays element by
// element.
func leaves(v any, path []string, out []leaf) []leaf {
	switch x := v.(type) {
	case nil:
		return append(out, leaf{missing: true})
	case []any:
		if len(path) == 0 {
			if len(x) == 0 {
				return append(out, leaf{missing: true})
			}
			for _, e := range x {
				switch e.(type) {
				case []any, map[string]any:
					out = append(out, leaf{opaque: true})
				default:
					out = leaves(e, nil, out)
				}
			}
			return out
		}
		if len(x) == 0 {
			return append(out, leaf{missing: true})
		}
		for _, e := range x {
			out = leaves(e, path, out)
		}
		return out
	case map[string]any:
		if len(path) == 0 {
			return append(out, leaf{opaque: true})
		}
		// Every key equal to the name without regard to case is looked
		// into: an upstream decoding into a struct (Go's encoding/json, for
		// one) takes "Operator" for "operator". A case variant only adds
		// values to check; it never stands in for the exact key, so when
		// the exact key is absent the argument also counts as missing.
		if _, exact := x[path[0]]; !exact {
			out = append(out, leaf{missing: true})
		}
		for k, next := range x {
			if strings.EqualFold(k, path[0]) {
				out = leaves(next, path[1:], out)
			}
		}
		return out
	}
	if len(path) > 0 {
		// A scalar where the path goes on: the argument is not there.
		return append(out, leaf{missing: true})
	}
	switch x := v.(type) {
	case string:
		return append(out, leaf{text: normalizeValue(x)})
	case json.Number:
		if len(x) > maxNumberLen {
			// Too long to compare cheaply: refuse rather than guess.
			return append(out, leaf{opaque: true})
		}
		return append(out, leaf{text: normalizeValue(x.String()), number: true})
	case bool:
		return append(out, leaf{text: fmt.Sprint(x)})
	}
	return append(out, leaf{opaque: true})
}

// maxNumberLen bounds the numbers compared by value; a longer number in
// the arguments cannot be compared and makes the condition hold.
const maxNumberLen = 64

// canonicalNumber is a number in one spelling, so 1.50, 1.5 and 15e-1 are
// the same value. ok is false for text that is not a finite number.
func canonicalNumber(s string) (string, bool) {
	s = strings.TrimSpace(s)
	if len(s) > maxNumberLen {
		return "", false
	}
	// strconv bounds the work and the magnitude before big.Float, whose
	// cost grows with the exponent, sees the text.
	if v, err := strconv.ParseFloat(s, 64); err != nil || math.IsInf(v, 0) {
		return "", false
	}
	f, ok := new(big.Float).SetPrec(256).SetString(s)
	if !ok || f.IsInf() {
		return "", false
	}
	return f.Text('g', -1), true
}

func (c Condition) matchesValue(l leaf) bool {
	var num string
	isNum := false
	if l.number {
		num, isNum = canonicalNumber(l.text)
	}
	for _, p := range c.Values {
		if isNum {
			// A value written as a number compares as a number; a glob
			// still compares with the text as sent.
			if pn, ok := canonicalNumber(p); ok && pn == num {
				return true
			}
		}
		if MatchTool(normalizeValue(p), l.text) {
			return true
		}
	}
	return false
}

// holds reports whether the condition holds for the decoded arguments.
func (c Condition) holds(args any) bool {
	ls := leaves(args, strings.Split(c.Path, "."), nil)
	if c.NotIn {
		for _, l := range ls {
			if l.missing || l.opaque || !c.matchesValue(l) {
				return true
			}
		}
		return false
	}
	for _, l := range ls {
		if l.opaque || (!l.missing && c.matchesValue(l)) {
			return true
		}
	}
	return false
}

// DecodeArguments turns tool call arguments, as a map, a json.RawMessage or
// anything else that marshals to JSON, into plain values with numbers kept
// as json.Number, ready for the rule conditions.
func DecodeArguments(args any) (any, error) {
	var raw []byte
	switch a := args.(type) {
	case nil:
		return map[string]any{}, nil
	case json.RawMessage:
		raw = a
	case []byte:
		raw = a
	default:
		b, err := json.Marshal(a)
		if err != nil {
			return nil, err
		}
		raw = b
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return map[string]any{}, nil
	}
	if err := checkDuplicateKeys(raw); err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	return v, nil
}

// errDuplicateKey refuses arguments with a key repeated in one object.
// Decoders differ on which copy wins, so the gateway and the upstream could
// read different values; such a call is refused instead.
var errDuplicateKey = errors.New("arguments repeat a key in one object")

// checkDuplicateKeys reports an object with the same key twice, at any
// depth, or a document that is not valid JSON.
func checkDuplicateKeys(raw []byte) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	type frame struct {
		obj  bool
		keys map[string]bool
		key  bool // the next string token is a key
	}
	var stack []*frame
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		var top *frame
		if len(stack) > 0 {
			top = stack[len(stack)-1]
		}
		switch t := tok.(type) {
		case json.Delim:
			switch t {
			case '{':
				if top != nil && top.obj {
					top.key = true
				}
				stack = append(stack, &frame{obj: true, keys: map[string]bool{}, key: true})
			case '[':
				if top != nil && top.obj {
					top.key = true
				}
				stack = append(stack, &frame{})
			default:
				stack = stack[:len(stack)-1]
			}
		case string:
			if top != nil && top.obj && top.key {
				if top.keys[t] {
					return errDuplicateKey
				}
				top.keys[t] = true
				top.key = false
				continue
			}
			if top != nil && top.obj {
				top.key = true
			}
		default:
			if top != nil && top.obj {
				top.key = true
			}
		}
	}
}

// BlockKind is a server's switch that hides tools by their annotations.
type BlockKind string

const (
	// BlockNone hides nothing by kind.
	BlockNone BlockKind = ""
	// BlockDestructive hides tools that may be destructive: every tool not
	// marked read-only, unless it is marked non-destructive.
	BlockDestructive BlockKind = "destructive"
	// BlockWrite hides every tool not marked read-only.
	BlockWrite BlockKind = "write"
)

// Valid reports whether k is a known switch value.
func (k BlockKind) Valid() bool { return k == BlockNone || k == BlockDestructive || k == BlockWrite }

// ToolHints are the annotations of a tool as its upstream gives them.
// Known is false when the tool has none, or is not in the server's list.
type ToolHints struct {
	Known       bool
	ReadOnly    bool
	Destructive *bool // nil: not given, which the MCP spec reads as true
}

// Access is what a server lets its callers do: its tool filter and its
// access rules, checked together. Build it with NewAccess; the zero value
// allows nothing.
type Access struct {
	valid       bool
	allow, deny []string
	rules       []Rule
	kind        BlockKind
	kindExcept  []string
}

// NewAccessFor is NewAccess with only the rules that apply in one
// namespace: those of every namespace and those of nsID. nsID 0 keeps only
// the rules of every namespace.
func NewAccessFor(sv *Server, nsID int64) *Access {
	c := *sv
	c.Rules = nil
	for _, r := range sv.Rules {
		if r.NamespaceID == 0 || r.NamespaceID == nsID {
			c.Rules = append(c.Rules, r)
		}
	}
	return NewAccess(&c)
}

// NewAccess builds the access policy of a server from a copy of its
// filter and every one of its rules, whatever their namespace. A filter or a rule that does not validate makes the
// policy refuse everything: it fails closed rather than guess.
func NewAccess(sv *Server) *Access {
	a := &Access{
		allow: append([]string(nil), sv.ToolsAllow...),
		deny:  append([]string(nil), sv.ToolsDeny...),
		rules: append([]Rule(nil), sv.Rules...),
		valid: ToolFilterValid(sv.ToolsAllow, sv.ToolsDeny) == nil &&
			sv.BlockKind.Valid() && ValidateToolPatterns("kind exception", sv.KindExcept) == nil,
		kind:       sv.BlockKind,
		kindExcept: append([]string(nil), sv.KindExcept...),
	}
	for i := range a.rules {
		r := &a.rules[i]
		if r.corrupt || r.Validate() != nil {
			a.valid = false
		}
	}
	return a
}

// Valid reports whether the policy is usable; an invalid one refuses
// everything.
func (a *Access) Valid() bool { return a != nil && a.valid }

// ToolExposed reports whether the tool is listed and may be called at all:
// the filter lets it through and no rule without conditions blocks it.
func (a *Access) ToolExposed(name string) bool {
	if !a.Valid() || !ToolAllowed(a.allow, a.deny, name) {
		return false
	}
	for i := range a.rules {
		r := &a.rules[i]
		if r.Target == RuleTool && r.Whole() && MatchTool(r.Pattern, name) {
			return false
		}
	}
	return true
}

// matchWhole reports whether a rule without conditions of the target
// matches the name.
func (a *Access) matchWhole(target RuleTarget, name string) bool {
	for i := range a.rules {
		r := &a.rules[i]
		if r.Target == target && r.Whole() && MatchTool(r.Pattern, name) {
			return true
		}
	}
	return false
}

// PromptExposed reports whether a prompt is listed and may be got.
func (a *Access) PromptExposed(name string) bool {
	return a.Valid() && !a.matchWhole(RulePrompt, name)
}

// ResourceExposed reports whether a resource URI, or a resource template's
// URI template, is listed and may be read. A URI is matched as it was sent
// and in a canonical form (see CanonicalURI), so another spelling of a
// blocked URI is blocked too; a URI that has no canonical form is refused
// while the server has resource rules.
func (a *Access) ResourceExposed(uri string) bool {
	if !a.Valid() || a.matchWhole(RuleResource, uri) {
		return false
	}
	has := false
	for i := range a.rules {
		if a.rules[i].Target == RuleResource {
			has = true
			break
		}
	}
	if !has {
		return true
	}
	canon, ok := CanonicalURI(uri)
	return ok && !a.matchWhole(RuleResource, canon)
}

// CanonicalURI is one spelling of a resource URI: scheme and host in lower
// case, a file URI always as file:///path (an empty or localhost host, one
// slash or none), the path percent-decoded and cleaned of "." and ".."
// segments, the query and fragment as they are. ok is false for a URI that
// does not parse, has no scheme or a user part, is a file URI with a host
// other than localhost, whose path encodes a '/', a '\' or a control character,
// or that is opaque (no "//" or "/" after the scheme) and holds a '%':
// such spellings exist to slip past patterns.
func CanonicalURI(raw string) (string, bool) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.User != nil {
		// No scheme: a relative reference has no single spelling. A user
		// part would put another authority before the host.
		return "", false
	}
	scheme := strings.ToLower(u.Scheme)
	if u.Opaque != "" && scheme != "file" {
		if strings.Contains(u.Opaque, "%") || strings.IndexFunc(u.Opaque, unicode.IsControl) >= 0 {
			return "", false
		}
		return scheme + ":" + u.Opaque + suffix(u), true
	}
	esc := u.EscapedPath()
	if u.Opaque != "" { // file:x
		esc = "/" + u.Opaque
	}
	if lower := strings.ToLower(esc); strings.Contains(lower, "%2f") || strings.Contains(lower, "%5c") {
		return "", false
	}
	p, err := url.PathUnescape(esc)
	if err != nil || strings.IndexFunc(p, unicode.IsControl) >= 0 || strings.Contains(p, `\`) {
		return "", false
	}
	if p != "" {
		trailing := strings.HasSuffix(p, "/") && p != "/"
		p = path.Clean("/" + p)
		if trailing && p != "/" {
			p += "/"
		}
	}
	host := strings.ToLower(u.Host)
	if scheme == "file" {
		// A file URI names a local file: any other host is refused.
		if host != "" && host != "localhost" {
			return "", false
		}
		host = ""
	}
	var b strings.Builder
	if scheme != "" {
		b.WriteString(scheme + ":")
	}
	if host != "" || scheme == "file" || strings.HasPrefix(raw[len(u.Scheme):], "://") {
		b.WriteString("//" + host)
	}
	b.WriteString(p)
	b.WriteString(suffix(u))
	return b.String(), true
}

func suffix(u *url.URL) string {
	s := ""
	if u.RawQuery != "" || u.ForceQuery {
		s += "?" + u.RawQuery
	}
	if u.Fragment != "" {
		s += "#" + u.Fragment
	}
	return s
}

// validateResourceSpelling refuses a resource pattern that is not written
// the way CanonicalURI spells URIs, which it is matched against: with a '%',
// a "." or ".." segment, an upper-case scheme or host, or a file URI not of
// the form file:///path.
func validateResourceSpelling(p string) error {
	bad := func() error {
		return invalid("resource pattern %q: write it as the gateway spells URIs: lower-case scheme and host, no %%-escapes, no . or .. segments, file:///path for files", p)
	}
	if strings.Contains(p, "%") || strings.Contains(p, "/./") || strings.Contains(p, "/../") ||
		strings.HasSuffix(p, "/.") || strings.HasSuffix(p, "/..") {
		return bad()
	}
	scheme, rest, ok := strings.Cut(p, ":")
	if !ok {
		return nil
	}
	if scheme != strings.ToLower(scheme) {
		return bad()
	}
	if strings.EqualFold(scheme, "file") && !strings.HasPrefix(rest, "///") && !strings.HasPrefix(rest, "*") {
		return bad()
	}
	if host, ok := strings.CutPrefix(rest, "//"); ok {
		if h, _, _ := strings.Cut(host, "/"); h != strings.ToLower(h) {
			return bad()
		}
	}
	return nil
}

// KindActive reports whether the server hides tools by kind, so a caller
// must look up a tool's annotations before letting it through.
func (a *Access) KindActive() bool { return a != nil && a.kind != BlockNone }

// KindAllows reports whether the kind switch lets a tool with these hints
// through. Annotations are upstream claims, so they can only hide a tool
// here, never expose one that another rule hides; a tool without them
// counts as writing and destructive.
func (a *Access) KindAllows(name string, h ToolHints) bool {
	if !a.Valid() {
		return false
	}
	if a.kind == BlockNone {
		return true
	}
	for _, p := range a.kindExcept {
		if MatchTool(p, name) {
			return true
		}
	}
	if !h.Known {
		return false
	}
	if h.ReadOnly {
		return true
	}
	return a.kind == BlockDestructive && h.Destructive != nil && !*h.Destructive
}

// BlockedCall is why a tool call is refused. Rule is nil when the tool is
// not exposed at all.
type BlockedCall struct {
	Rule *Rule
}

// CheckCall reports whether a call to the tool with these arguments is
// refused, and by what. Arguments that cannot be decoded are refused when a
// rule with conditions covers the tool.
func (a *Access) CheckCall(name string, args any) *BlockedCall {
	if !a.ToolExposed(name) {
		return &BlockedCall{}
	}
	var decoded any
	var decodeErr error
	decodedOnce := false
	for i := range a.rules {
		r := &a.rules[i]
		if r.Target != RuleTool || r.Whole() || !MatchTool(r.Pattern, name) {
			continue
		}
		if !decodedOnce {
			decoded, decodeErr = DecodeArguments(args)
			decodedOnce = true
		}
		if decodeErr != nil {
			return &BlockedCall{Rule: r}
		}
		all := true
		for _, c := range r.Conditions {
			if !c.holds(decoded) {
				all = false
				break
			}
		}
		if all {
			rc := *r
			return &BlockedCall{Rule: &rc}
		}
	}
	return nil
}

// ToolRules returns the rules with conditions that cover the tool, for
// describing to a caller what is blocked.
func (a *Access) ToolRules(name string) []Rule {
	if a == nil {
		return nil
	}
	var out []Rule
	for _, r := range a.rules {
		if r.Target == RuleTool && !r.Whole() && MatchTool(r.Pattern, name) {
			out = append(out, r)
		}
	}
	return out
}

// Describe is the rule for a person or a client reading an error: its ID,
// what it covers and its conditions. It carries no upstream text.
func (r *Rule) Describe() string {
	var b strings.Builder
	fmt.Fprintf(&b, "rule %d (%s %s", r.ID, r.Target, r.Pattern)
	if r.NamespaceID != 0 {
		fmt.Fprintf(&b, " in namespace %d", r.NamespaceID)
	}
	for i, c := range r.Conditions {
		if i == 0 {
			b.WriteString(" when ")
		} else {
			b.WriteString(" and ")
		}
		b.WriteString(c.String())
	}
	b.WriteString(")")
	return b.String()
}

const ruleColumns = "id, server_id, target, pattern, conditions, note, created_at, namespace_id, locked"

func scanRule(row rowScanner) (*Rule, error) {
	var r Rule
	var conds string
	var created int64
	var nsID sql.NullInt64
	if err := row.Scan(&r.ID, &r.ServerID, &r.Target, &r.Pattern, &conds, &r.Note, &created, &nsID, &r.Locked); err != nil {
		return nil, mapErr(err)
	}
	r.NamespaceID = nsID.Int64
	r.CreatedAt = fromUnix(created)
	if conds != "" {
		if err := json.Unmarshal([]byte(conds), &r.Conditions); err != nil || len(r.Conditions) == 0 {
			r.corrupt = true
		}
	}
	if r.Validate() != nil {
		r.corrupt = true
	}
	return &r, nil
}

// Corrupt reports whether the stored rule could not be read back as a valid
// rule; it makes its server refuse everything until it is removed.
func (r *Rule) Corrupt() bool { return r.corrupt }

// CreateRule stores a new rule.
func (s *Store) CreateRule(ctx context.Context, r *Rule) error {
	if err := r.Validate(); err != nil {
		return err
	}
	conds := ""
	if len(r.Conditions) > 0 {
		b, err := json.Marshal(r.Conditions)
		if err != nil {
			return err
		}
		conds = string(b)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	var n int
	if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM access_rules WHERE server_id = ?", r.ServerID).Scan(&n); err != nil {
		return err
	}
	if n >= MaxRules {
		return invalid("a server has at most %d rules", MaxRules)
	}
	ts := now()
	res, err := tx.ExecContext(ctx,
		"INSERT INTO access_rules (server_id, target, pattern, conditions, note, created_at, namespace_id, locked) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
		r.ServerID, r.Target, r.Pattern, conds, r.Note, ts, sql.NullInt64{Int64: r.NamespaceID, Valid: r.NamespaceID != 0}, r.Locked)
	if err != nil {
		if strings.Contains(err.Error(), "FOREIGN KEY") {
			return ErrNotFound
		}
		return mapErr(err)
	}
	if r.ID, err = res.LastInsertId(); err != nil {
		return err
	}
	r.CreatedAt = fromUnix(ts)
	return tx.Commit()
}

// GetRule returns one rule.
func (s *Store) GetRule(ctx context.Context, id int64) (*Rule, error) {
	return scanRule(s.db.QueryRowContext(ctx, "SELECT "+ruleColumns+" FROM access_rules WHERE id = ?", id))
}

// ErrLocked is returned for a change to a locked rule or setting. Unlock it
// first, which only the admin UI does.
var ErrLocked = errors.New("store: locked")

// DeleteRule removes one rule. A locked rule is refused with ErrLocked.
func (s *Store) DeleteRule(ctx context.Context, id int64) error {
	res, err := s.db.ExecContext(ctx, "DELETE FROM access_rules WHERE id = ? AND locked = 0", id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		if _, gerr := s.GetRule(ctx, id); gerr == nil {
			return ErrLocked
		}
		return ErrNotFound
	}
	return nil
}

// SetRuleLocked locks or unlocks one rule.
func (s *Store) SetRuleLocked(ctx context.Context, id int64, locked bool) error {
	return affected(s.db.ExecContext(ctx, "UPDATE access_rules SET locked = ? WHERE id = ?", locked, id))
}

// ListRules returns the rules of a server in the order they were made.
func (s *Store) ListRules(ctx context.Context, serverID int64) ([]Rule, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT "+ruleColumns+" FROM access_rules WHERE server_id = ? ORDER BY id", serverID)
	if err != nil {
		return nil, err
	}
	return collectRules(rows)
}

func collectRules(rows *sql.Rows) ([]Rule, error) {
	defer rows.Close()
	var out []Rule
	for rows.Next() {
		r, err := scanRule(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *r)
	}
	return out, rows.Err()
}

// attachRules fills in the Rules of each server.
func (s *Store) attachRules(ctx context.Context, servers []*Server) error {
	if len(servers) == 0 {
		return nil
	}
	byID := make(map[int64]*Server, len(servers))
	for _, sv := range servers {
		sv.Rules = nil
		byID[sv.ID] = sv
	}
	var rows *sql.Rows
	var err error
	if len(servers) == 1 {
		rows, err = s.db.QueryContext(ctx, "SELECT "+ruleColumns+" FROM access_rules WHERE server_id = ? ORDER BY id", servers[0].ID)
	} else {
		rows, err = s.db.QueryContext(ctx, "SELECT "+ruleColumns+" FROM access_rules ORDER BY id")
	}
	if err != nil {
		return err
	}
	rules, err := collectRules(rows)
	if err != nil {
		return err
	}
	for _, r := range rules {
		if sv, ok := byID[r.ServerID]; ok {
			sv.Rules = append(sv.Rules, r)
		}
	}
	return nil
}
