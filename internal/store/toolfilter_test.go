package store

import (
	"strings"
	"testing"
)

func TestToolAllowed(t *testing.T) {
	trackingTimeAllow := []string{"list_*", "get_*", "track_task", "stop_task", "create_event"}
	trackingTimeDeny := []string{"get_me"}
	for _, tc := range []struct {
		name        string
		allow, deny []string
		tool        string
		want        bool
	}{
		{"no filter", nil, nil, "anything", true},
		{"tt list", trackingTimeAllow, trackingTimeDeny, "list_tasks", true},
		{"tt get", trackingTimeAllow, trackingTimeDeny, "get_task", true},
		{"tt get_me denied", trackingTimeAllow, trackingTimeDeny, "get_me", false},
		{"tt exact", trackingTimeAllow, trackingTimeDeny, "track_task", true},
		{"tt create_event", trackingTimeAllow, trackingTimeDeny, "create_event", true},
		{"tt not allowed", trackingTimeAllow, trackingTimeDeny, "delete_task", false},
		{"tt prefix only", trackingTimeAllow, trackingTimeDeny, "track_tasks", false},
		{"deny only", nil, []string{"delete_*"}, "delete_x", false},
		{"deny only other", nil, []string{"delete_*"}, "list_x", true},
		{"deny wins over allow", []string{"*"}, []string{"*"}, "x", false},
		{"star matches slash allow", []string{"a*"}, nil, "a/b", true},
		{"slash escapes nothing: get*", nil, []string{"get*"}, "get/me", false},
		{"slash escapes nothing: *delete*", nil, []string{"*delete*"}, "admin/delete_all", false},
		{"slash exact", nil, []string{"admin/delete_all"}, "admin/delete_all", false},
		{"dot is literal", nil, []string{"a.b"}, "axb", true},
		{"dot literal match", nil, []string{"a.b"}, "a.b", false},
		{"bracket in name is literal data", nil, []string{"a?0?"}, "a[0]", false},
		{"unicode ?", nil, []string{"caf?"}, "café", false},
		{"unicode star", []string{"caf*"}, nil, "café_liste", true},
		{"unicode ? is one rune", []string{"caf?"}, nil, "cafée", false},
		{"question needs a char", []string{"a?"}, nil, "a", false},
		{"star matches empty", []string{"a*"}, nil, "a", true},
		{"multiple stars", []string{"*_*_*"}, nil, "a_b_c", true},
		{"multiple stars miss", []string{"*_*_*"}, nil, "a_b", false},
		{"backtracking", []string{"*ab*ab"}, nil, "xabyabab", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := ToolAllowed(tc.allow, tc.deny, tc.tool); got != tc.want {
				t.Fatalf("ToolAllowed(%v, %v, %q) = %v, want %v", tc.allow, tc.deny, tc.tool, got, tc.want)
			}
		})
	}
}

func TestValidateToolPatterns(t *testing.T) {
	long := strings.Repeat("a", MaxToolPatternLen+1)
	many := make([]string, MaxToolPatterns+1)
	for i := range many {
		many[i] = "a"
	}
	for _, tc := range []struct {
		name string
		in   []string
		ok   bool
	}{
		{"empty list", nil, true},
		{"globs", []string{"list_*", "get_?", "exact.name", "ünï*"}, true},
		{"empty entry", []string{"a", ""}, false},
		{"space", []string{"a b"}, false},
		{"leading space", []string{" a"}, false},
		{"tab", []string{"a\tb"}, false},
		{"newline", []string{"a\nb"}, false},
		{"class", []string{"[a-z]*"}, false},
		{"unclosed class", []string{"[a"}, false},
		{"bracket close", []string{"a]"}, false},
		{"escape", []string{`a\*`}, false},
		{"too long", []string{long}, false},
		{"max length", []string{strings.Repeat("a", MaxToolPatternLen)}, true},
		{"too many", many, false},
		{"max count", many[:MaxToolPatterns], true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateToolPatterns("allow", tc.in)
			if tc.ok && err != nil {
				t.Fatal(err)
			}
			if !tc.ok {
				isErr(t, err, ErrInvalid)
			}
		})
	}
	isErr(t, ValidateRedactKeys([]string{""}), ErrInvalid)
	isErr(t, ValidateRedactKeys([]string{" a"}), ErrInvalid)
	isErr(t, ValidateRedactKeys([]string{`a"b`}), ErrInvalid)
	isErr(t, ValidateRedactKeys(make([]string, MaxRedactKeys+1)), ErrInvalid)
	if err := ValidateRedactKeys([]string{"session_key", "X-Token"}); err != nil {
		t.Fatal(err)
	}
}

// A stored filter that validation would refuse hides every tool.
func TestToolAllowedFailsClosedOnInvalidPatterns(t *testing.T) {
	for _, tc := range []struct{ allow, deny []string }{
		{[]string{"[a-z]*"}, nil},
		{nil, []string{"get_[m]e"}},
		{[]string{"list_*"}, []string{`a\*`}},
		{[]string{"list_*", ""}, nil},
		{nil, []string{"has space"}},
		{[]string{"a]"}, nil},
	} {
		for _, tool := range []string{"list_x", "get_me", "a", "[a-z]x", `a\*`} {
			if ToolAllowed(tc.allow, tc.deny, tool) {
				t.Fatalf("allow %q deny %q exposed %q", tc.allow, tc.deny, tool)
			}
		}
	}
}
