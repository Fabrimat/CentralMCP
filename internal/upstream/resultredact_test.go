package upstream

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func textResult(s string) *mcp.CallToolResult {
	return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: s}}}
}

var fakeSecrets = []string{"tok-fake-1", "acct-fake-2", "owner-fake-3", "fake-4", "ya29.fake-5", "1//fake-6"}

func noLeak(t *testing.T, got string, leaks ...string) {
	t.Helper()
	for _, l := range leaks {
		if strings.Contains(got, l) {
			t.Fatalf("%q leaked in %s", l, got)
		}
	}
}

func TestRedactJSONText(t *testing.T) {
	r := newResultRedactor(nil)
	res := textResult(fakeMe)
	if !r.result(res) {
		t.Fatal("nothing redacted")
	}
	got := res.Content[0].(*mcp.TextContent).Text
	noLeak(t, got, fakeSecrets...)
	var v map[string]any
	if err := json.Unmarshal([]byte(got), &v); err != nil {
		t.Fatalf("result is not JSON: %v: %s", err, got)
	}
	if v["token"] != Redacted || v["account_token"] != Redacted || v["icalendar_feed"] != Redacted {
		t.Fatalf("top level: %v", v)
	}
	if v["account_owner"].(map[string]any)["token"] != Redacted {
		t.Fatalf("account_owner: %v", v["account_owner"])
	}
	in := v["apps"].([]any)[0].(map[string]any)["integrations"].([]any)[0].(map[string]any)
	if in["access_token"] != Redacted || in["refresh_token"] != Redacted || in["email"] != "a@example.test" {
		t.Fatalf("integration: %v", in)
	}
}

func TestRedactKeepsOtherValuesExact(t *testing.T) {
	r := newResultRedactor(nil)
	in := `{"big": 12345678901234567890, "f": 1.10, "max_tokens": 5, "token_type": "Bearer", "tokens": 3,
 "ok": true, "token": null, "secret": false, "html": "<a&b>", "password": 12345}`
	res := textResult(in)
	if !r.result(res) {
		t.Fatal("nothing redacted")
	}
	got := res.Content[0].(*mcp.TextContent).Text
	for _, want := range []string{`"big":12345678901234567890`, `"f":1.10`, `"max_tokens":5`, `"token_type":"Bearer"`,
		`"tokens":3`, `"ok":true`, `"token":null`, `"secret":false`, `"html":"<a&b>"`, `"password":"[redacted]"`} {
		if !strings.Contains(got, want) {
			t.Fatalf("missing %s in %s", want, got)
		}
	}
}

func TestRedactKeyVariants(t *testing.T) {
	r := newResultRedactor([]string{"Session-Key"})
	res := textResult(`{"Access-Token":"a1","REFRESH_TOKEN":"a2","Api-Key":"a3","apiKey":"a4","API_KEY":"a5",
 "Client-Secret":"a6","Authorization":"Bearer a7","id_token":"a8","session_key":"a9","list":[{"Secret":["a10"]}]}`)
	r.result(res)
	got := res.Content[0].(*mcp.TextContent).Text
	noLeak(t, got, "a1\"", "a2", "a3", "a4", "a5", "a6", "a7", "a8", "a9", "a10")
}

func TestRedactStructuredAndEmbedded(t *testing.T) {
	r := newResultRedactor(nil)
	var sc any
	_ = json.Unmarshal([]byte(fakeMe), &sc)
	res := &mcp.CallToolResult{
		StructuredContent: sc,
		Content: []mcp.Content{
			&mcp.EmbeddedResource{Resource: &mcp.ResourceContents{URI: "x://y", Text: `{"token":"tok-fake-1"}`}},
			&mcp.ImageContent{Data: []byte("tok-fake-1"), MIMEType: "image/png"},
		},
	}
	if !r.result(res) {
		t.Fatal("nothing redacted")
	}
	b, _ := json.Marshal(res.StructuredContent)
	noLeak(t, string(b), fakeSecrets...)
	noLeak(t, res.Content[0].(*mcp.EmbeddedResource).Resource.Text, "tok-fake-1")
}

func TestRedactJSONInProse(t *testing.T) {
	r := newResultRedactor([]string{"session_key"})
	for _, in := range []string{
		`The user is {"id": 1, "token": "tok-fake-1", "name": "x"} as requested.`,
		`profile: {"access_token":"tok-fake-1", "n": 2`,                        // truncated
		`{"token": "tok-fake-1"} {"other": 1}`,                                 // trailing data
		`[ {"Refresh-Token" : "tok-fake-1"} oops`,                              // malformed, starts with [
		`{"a": "has \"quote\" inside", "client_secret": "tok-fake-1\\\"x"}  x`, // escaped quotes in the value
		`{"note": "{\"token\": \"tok-fake-1\"}"}`,                              // JSON inside a JSON string
		`{"session_key": "tok-fake-1"} then more`,                              // extra key
	} {
		res := textResult(in)
		if !r.result(res) {
			t.Fatalf("not redacted: %s", in)
		}
		got := res.Content[0].(*mcp.TextContent).Text
		noLeak(t, got, "tok-fake-1")
		if !strings.Contains(got, Redacted) {
			t.Fatalf("no marker in %s", got)
		}
	}
}

func TestRedactLeavesCleanOutputUntouched(t *testing.T) {
	r := newResultRedactor(nil)
	for _, in := range []string{
		``, `plain text`, `{"a": 1.0, "b":   [1,2],"max_tokens": 3}`, `[1, 2, 3]`, `{"a": 1`, `{"token_type": "x"}`,
		`not json {"nothing": "here"}`, `{"token": null, "secret": true}`,
	} {
		res := textResult(in)
		if r.result(res) {
			t.Fatalf("reported a change for %q", in)
		}
		if got := res.Content[0].(*mcp.TextContent).Text; got != in {
			t.Fatalf("text changed: %q -> %q", in, got)
		}
	}
	if r.result(nil) {
		t.Fatal("nil result")
	}
	if r.result(&mcp.CallToolResult{Content: []mcp.Content{nil, &mcp.EmbeddedResource{}, (*mcp.TextContent)(nil)}}) {
		t.Fatal("empty contents")
	}
}

func TestRedactMalformedDoesNotPanic(t *testing.T) {
	r := newResultRedactor(nil)
	deep := strings.Repeat("[", 50000) + strings.Repeat("]", 50000)
	for _, in := range []string{"{", "}", `{"token":`, `{"token": "a`, deep, `{"a":{"b":[{"token":"x"}]}`, "\x00\xff{\"token\":\"x\"}", `"token": "x"`} {
		res := textResult(in)
		r.result(res)
	}
	res := textResult(`{"token": "tok-fake-1"`)
	r.result(res)
	noLeak(t, res.Content[0].(*mcp.TextContent).Text, "tok-fake-1")
}

func TestRedactCamelCaseKeys(t *testing.T) {
	r := newResultRedactor([]string{"sessionKey"})
	in := `{"accessToken":"c1","refreshToken":"c2","apiKey":"c3","clientSecret":"c4","idToken":"c5","accountToken":"c6",
 "icalendarFeed":"c7","sessionKey":"c8","max_tokens":9,"token_type":"Bearer","tokens":3}`
	res := textResult(in)
	r.result(res)
	got := res.Content[0].(*mcp.TextContent).Text
	noLeak(t, got, "c1", "c2", "c3", "c4", "c5", "c6", "c7", "c8")
	for _, want := range []string{`"max_tokens":9`, `"token_type":"Bearer"`, `"tokens":3`} {
		if !strings.Contains(got, want) {
			t.Fatalf("missing %s in %s", want, got)
		}
	}
	prose := textResult(`user: {"accessToken": "c1", "x": 1} and {"Client-Secret":"c2"} {"tokenType": "Bearer"}`)
	r.result(prose)
	got = prose.Content[0].(*mcp.TextContent).Text
	noLeak(t, got, "c1", "c2")
	if !strings.Contains(got, `"tokenType": "Bearer"`) {
		t.Fatalf("tokenType changed: %s", got)
	}
}

func TestRedactWhitespaceOnlyBlocks(t *testing.T) {
	r := newResultRedactor(nil)
	res := &mcp.CallToolResult{Content: []mcp.Content{
		&mcp.EmbeddedResource{Resource: &mcp.ResourceContents{URI: "x://a", Text: " \t"}},
		&mcp.TextContent{Text: "\n"},
		&mcp.TextContent{Text: `{"token":"x-fake"}`},
		&mcp.EmbeddedResource{Resource: &mcp.ResourceContents{URI: "x://b", Text: `{"access_token":"y-fake"}`}},
	}}
	if !r.result(res) {
		t.Fatal("nothing redacted")
	}
	noLeak(t, res.Content[2].(*mcp.TextContent).Text, "x-fake")
	noLeak(t, res.Content[3].(*mcp.EmbeddedResource).Resource.Text, "y-fake")
	if res.Content[1].(*mcp.TextContent).Text != "\n" {
		t.Fatal("whitespace block changed")
	}
}

// A block whose redaction fails is withheld, the others are still redacted.
func TestRedactFailsClosed(t *testing.T) {
	r := newResultRedactor(nil)
	r.probe = func(s string) {
		if strings.Contains(s, "boom") {
			panic("injected")
		}
	}
	res := &mcp.CallToolResult{Content: []mcp.Content{
		&mcp.TextContent{Text: `boom {"token":"s-fake"}`},
		&mcp.TextContent{Text: `{"token":"t-fake"}`},
		&mcp.EmbeddedResource{Resource: &mcp.ResourceContents{URI: "x://b", Text: `boom s-fake`}},
	}}
	if !r.result(res) {
		t.Fatal("no change reported")
	}
	if got := res.Content[0].(*mcp.TextContent).Text; got != failedBlock {
		t.Fatalf("block 0 = %q", got)
	}
	noLeak(t, res.Content[1].(*mcp.TextContent).Text, "t-fake")
	if got := res.Content[2].(*mcp.TextContent).Text; got != failedBlock {
		t.Fatalf("block 2 = %#v", res.Content[2])
	}
}

func TestRedactDuplicateKeys(t *testing.T) {
	r := newResultRedactor(nil)
	res := textResult(`{"token":"S-fake","token":"[redacted]"}`)
	if !r.result(res) {
		t.Fatal("not redacted")
	}
	noLeak(t, res.Content[0].(*mcp.TextContent).Text, "S-fake")
}

func TestRedactMoreBuiltinKeys(t *testing.T) {
	r := newResultRedactor(nil)
	res := textResult(`{"auth_token":"k1","oauthToken":"k2","session_token":"k3","private_key":"k4","x-api-key":"k5",
 "bearer_token":"k6","accessKey":"k7","secret_key":"k8","secretAccessKey":"k9","keys":"keep"}`)
	r.result(res)
	got := res.Content[0].(*mcp.TextContent).Text
	noLeak(t, got, "k1", "k2", "k3", "k4", "k5", "k6", "k7", "k8", "k9")
	if !strings.Contains(got, `"keys":"keep"`) {
		t.Fatal(got)
	}
}
