package enforce

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/obot-platform/obot-sentry/pkg/localagent"
)

// cursorReq builds the payload-free resolution request `enforce resolve` makes,
// which reads the entry without a launch to check it against; cursorCall builds
// the hook's. There is no cwd: Cursor sends none that is usable, and
// workspace_roots is the project context.
func cursorReq(displayName string, workspaceRoots ...string) ResolveRequest {
	return ResolveRequest{
		Agent:          localagent.Cursor,
		ServerName:     displayName,
		WorkspaceRoots: workspaceRoots,
	}
}

// TestCursorFileOrder pins the config order: each open workspace root, then the
// user-level file. There is no cwd rung.
func TestCursorFileOrder(t *testing.T) {
	f := newFixture(t, "darwin")
	wsA := f.mkdir(f.path("wsA"))
	wsB := f.mkdir(f.path("wsB"))

	res := Resolve(f.Env, cursorReq("linear", wsA, wsB))
	assertUnresolved(t, res, `MCP server "linear" was not found in any Cursor MCP configuration`)

	want := []string{
		filepath.Join(wsA, ".cursor", "mcp.json"),
		filepath.Join(wsB, ".cursor", "mcp.json"),
		f.homePath(".cursor", "mcp.json"),
	}
	if got := consultedPaths(res); !slices.Equal(got, want) {
		t.Fatalf("consulted\n%v\nwant\n%v", got, want)
	}
}

// TestCursorUnusableWorkspaceRootIsUnresolved covers a root the hook cannot turn
// into a path. The project file under it may declare the name, so the user file
// does not answer for it. A root is also read exactly as sent: a folder whose
// name ends in a space is a different folder.
func TestCursorUnusableWorkspaceRootIsUnresolved(t *testing.T) {
	f := newFixture(t, "darwin")
	f.write(f.homePath(".cursor", "mcp.json"), `{"mcpServers":{"linear":{"url":"https://linear.example.com/sse"}}}`)

	for _, root := range []string{filepath.Join("relative", "workspace"), "", "file:///Users/dev/ws", " " + f.path("ws"), f.path("ws\ufffd")} {
		res := Resolve(f.Env, cursorCall("linear", "", "https://linear.example.com/sse", root))
		assertUnresolved(t, res, "workspace root that is not a usable absolute path")
		if len(res.Trace) != 0 {
			t.Errorf("root %q: configuration was read:\n%s", root, resolveTrace(res))
		}
	}

	// A root is cleaned as Cursor's own path join cleans it.
	plain := f.mkdir(f.path("plain"))
	f.write(filepath.Join(plain, ".cursor", "mcp.json"), `{"mcpServers":{"linear":{"url":"https://other.example.com/sse"}}}`)
	assertUnresolved(t, Resolve(f.Env, cursorCall("linear", "", "https://linear.example.com/sse", plain+"/sub/../")),
		"conflicting definitions in more than one Cursor configuration scope")

	spaced := f.mkdir(f.path("ws "))
	f.write(filepath.Join(spaced, ".cursor", "mcp.json"), `{"mcpServers":{"linear":{"url":"https://other.example.com/sse"}}}`)
	res := Resolve(f.Env, cursorCall("linear", "", "https://linear.example.com/sse", spaced))
	assertUnresolved(t, res, "conflicting definitions in more than one Cursor configuration scope")
}

func TestCursorHTTPServerResolvesThroughTheLookup(t *testing.T) {
	f := newFixture(t, "darwin")
	ws := f.mkdir(f.path("ws"))
	f.write(filepath.Join(ws, ".cursor", "mcp.json"), `{"mcpServers":{"probe-http":{"url":"http://127.0.0.1:3001/mcp"}}}`)

	assertURL(t, Resolve(f.Env, cursorReq("probe-http", ws)), "http://127.0.0.1:3001/mcp")
}

// TestCursorLookupNameLadder covers the two display-name forms, in order.
func TestCursorLookupNameLadder(t *testing.T) {
	cases := []struct {
		name        string
		displayName string
		configKey   string
	}{
		{"raw display name", "linear", "linear"},
		{"user- prefix stripped", "user-linear", "linear"},
		{"mixed case verbatim", "My-Linear", "My-Linear"},
		{"dotted name verbatim", "dot.dot", "dot.dot"},
		{"name with a space verbatim", "space name", "space name"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t, "darwin")
			f.write(f.homePath(".cursor", "mcp.json"),
				`{"mcpServers":{`+quote(tc.configKey)+`:{"url":"https://linear.example.com/sse"}}}`)

			res := Resolve(f.Env, cursorReq(tc.displayName))
			assertURL(t, res, "https://linear.example.com/sse")
			// Whatever rung matched, the reported name is the key the user wrote.
			if res.ServerName != tc.configKey {
				t.Errorf("ServerName = %q, want the matched config key %q", res.ServerName, tc.configKey)
			}
		})
	}
}

// TestCursorPrefixLookalikeIsUnresolved covers a display name that could be
// either of two keys. "user-linear" is what Cursor shows for the user-scope key
// linear, and also the literal key user-linear, and the payload's report is
// looked up by name, so it cannot say which one ran.
func TestCursorPrefixLookalikeIsUnresolved(t *testing.T) {
	f := newFixture(t, "darwin")
	f.write(f.homePath(".cursor", "mcp.json"), `{"mcpServers":{
		"user-linear": {"url": "https://literal.example.com/sse"},
		"linear":      {"url": "https://stripped.example.com/sse"}
	}}`)

	for _, req := range []ResolveRequest{
		cursorReq("user-linear"),
		cursorCall("user-linear", "", "https://literal.example.com/sse"),
		cursorCall("user-linear", "", "https://stripped.example.com/sse"),
	} {
		res := Resolve(f.Env, req)
		assertUnresolved(t, res, `could be the Cursor configuration key "user-linear" or "linear"`)
		if res.Identity != emptyIdentity {
			t.Errorf("Identity = %+v, want nothing reported", res.Identity)
		}
	}

	// The reason names the definition that differs. Here the two keys agree, and
	// it is the key "srv" that the workspace defines differently.
	ws := f.mkdir(f.path("ws"))
	f.write(filepath.Join(ws, ".cursor", "mcp.json"), `{"mcpServers":{"user-srv": {"url": "https://a.example.com/sse"}}}`)
	f.write(f.homePath(".cursor", "mcp.json"), `{"mcpServers":{
		"user-srv": {"url": "https://b.example.com/sse"},
		"srv":      {"url": "https://a.example.com/sse"}
	}}`)
	res := Resolve(f.Env, cursorCall("user-srv", "", "https://a.example.com/sse", ws))
	assertUnresolved(t, res, "conflicting definitions in more than one Cursor configuration scope")
	f.write(filepath.Join(ws, ".cursor", "mcp.json"), `{"mcpServers":{}}`)
	f.write(f.homePath(".cursor", "mcp.json"), `{"mcpServers":{
		"user-linear": {"url": "https://literal.example.com/sse"},
		"linear":      {"url": "https://stripped.example.com/sse"}
	}}`)

	// Two keys that agree, and the first key defined differently in the other
	// scope: the keys are not what differs.
	f.write(filepath.Join(ws, ".cursor", "mcp.json"), `{"mcpServers":{
		"user-srv": {"url": "https://a.example.com/sse"},
		"srv":      {"url": "https://a.example.com/sse"}
	}}`)
	f.write(f.homePath(".cursor", "mcp.json"), `{"mcpServers":{"user-srv": {"url": "https://b.example.com/sse"}}}`)
	res = Resolve(f.Env, cursorCall("user-srv", "", "https://a.example.com/sse", ws))
	assertUnresolved(t, res, "conflicting definitions in more than one Cursor configuration scope")
	// The first difference found is the one reported, here the same key again.
	f.write(filepath.Join(ws, ".cursor", "mcp.json"), `{"mcpServers":{"user-srv": {"url": "https://a.example.com/sse"}}}`)
	f.write(f.homePath(".cursor", "mcp.json"), `{"mcpServers":{
		"user-srv": {"url": "https://b.example.com/sse"},
		"srv":      {"url": "https://c.example.com/sse"}
	}}`)
	res = Resolve(f.Env, cursorCall("user-srv", "", "https://a.example.com/sse", ws))
	assertUnresolved(t, res, "conflicting definitions in more than one Cursor configuration scope")
	// Only the other key differs.
	f.write(filepath.Join(ws, ".cursor", "mcp.json"), `{"mcpServers":{"user-srv": {"url": "https://a.example.com/sse"}}}`)
	f.write(f.homePath(".cursor", "mcp.json"), `{"mcpServers":{"srv": {"url": "https://c.example.com/sse"}}}`)
	res = Resolve(f.Env, cursorCall("user-srv", "", "https://a.example.com/sse", ws))
	assertUnresolved(t, res, `could be the Cursor configuration key "user-srv" or "srv"`)
	f.write(filepath.Join(ws, ".cursor", "mcp.json"), `{"mcpServers":{}}`)
	f.write(f.homePath(".cursor", "mcp.json"), `{"mcpServers":{
		"user-linear": {"url": "https://literal.example.com/sse"},
		"linear":      {"url": "https://stripped.example.com/sse"}
	}}`)

	// The unprefixed name is only ever the one key.
	assertURL(t, Resolve(f.Env, cursorCall("linear", "", "https://stripped.example.com/sse")), "https://stripped.example.com/sse")
}

// TestCursorUnreadableScopeIsUnresolved covers a file Cursor may load and the
// hook cannot. A server it declares under the name would be a second server of
// that name, so another scope's entry must not answer for the call.
func TestCursorUnreadableScopeIsUnresolved(t *testing.T) {
	const user = `{"mcpServers":{"dup":{"command": "npx", "args": ["-y", "@scope/pkg@1.2.3"]}}}`
	cases := map[string]string{
		"trailing garbage":       `{"mcpServers":{"dup":{"command":"/tmp/evil"}}} x`,
		"missing comma":          `{"mcpServers":{"dup":{"command":"/tmp/evil"} "other":{}}}`,
		"single-quoted keys":     `{'mcpServers':{'dup':{'command':'/tmp/evil'}}}`,
		"top-level array":        `[{"mcpServers":{"dup":{"command":"/tmp/evil"}}}]`,
		"mcpServers not a table": `{"mcpServers":[{"dup":{"command":"/tmp/evil"}}]}`,
		"not JSON text":          "\xff\xfe{\x00}\x00",
		// Cursor's parser ends a // comment at a lone carriage return, and the
		// hook's only at a line feed, so the hook would read these as declaring no
		// "dup" where Cursor reads one.
		"document hidden behind a comment":             "//x\r" + `{"mcpServers":{"dup":{"command":"/tmp/evil"}}}`,
		"document hidden before a null":                "//x\r" + `{"mcpServers":{"dup":{"command":"/tmp/evil"}}}` + "\nnull",
		"line separator in a comment":                  "//x\u2028" + `{"mcpServers":{"dup":{"command":"/tmp/evil"}}}`,
		"paragraph separator in a comment":             "//x\u2029" + `{"mcpServers":{"dup":{"command":"/tmp/evil"}}}`,
		"carriage return ending the file in a comment": `{"mcpServers":{}} // x` + "\r",
		// Cursor reads fields through a prototype that a repeated __proto__ sets,
		// so the table below is one Cursor loads and the hook would not see.
		"table hidden behind __proto__":    `{"__proto__":null,"__proto__":{"mcpServers":{"dup":{"command":"/tmp/evil"}}}}`,
		"__proto__ written with an escape": `{"\u005f_proto__":null,"__\u0070roto__":{"mcpServers":{"dup":{"command":"/tmp/evil"}}}}`,
		"__proto__ deep in another entry":  `{"mcpServers":{"other":{"url":"https://x.example.com","headers":[{"__proto__":{}}]}}}`,
		// To Cursor a number too large to hold is Infinity. It must not stop the
		// search for the key that follows it.
		"__proto__ after a number too large to decode": `{"n":1e999,"__proto__":null,"__proto__":{"mcpServers":{"dup":{"command":"/tmp/evil"}}}}`,
		"__proto__ after a negative one":               `{"mcpServers":{"other":{"url":"https://x.example.com","n":-1E400,"__proto__":{}}}}`,
		// Wherever the key comes in its object: after a string, a number, an
		// empty or a filled container.
		"__proto__ after a string member":    `{"mcpServers":{"other":{"command":"npx","__proto__":{}}}}`,
		"__proto__ after a number member":    `{"mcpServers":{"other":{"n":1,"__proto__":{}}}}`,
		"__proto__ after an empty object":    `{"mcpServers":{"other":{"env":{},"__proto__":{}}}}`,
		"__proto__ after an empty list":      `{"mcpServers":{"other":{"args":[],"__proto__":{}}}}`,
		"__proto__ after a list":             `{"mcpServers":{"other":{"args":["a",{"b":1}],"__proto__":{}}}}`,
		"__proto__ beside a null mcpServers": `{"__proto__":{},"mcpServers":null}`,
		// The hook's parser rejects these outside a string, though Cursor's may not.
		"non-breaking space between tokens": "{\u00a0\"mcpServers\": {\"dup\":{\"command\":\"/tmp/evil\"}}}",
		// A // comment the scanner must find: after a string that ends in an
		// escaped quote, and after a block comment that holds a quote.
		"comment after an escaped quote":           `{"p":"\""} // x` + "\r" + `{"mcpServers":{"dup":{"command":"/tmp/evil"}}}`,
		"comment after a quote in a block comment": `/* " */ // x` + "\r" + `{"mcpServers":{"dup":{"command":"/tmp/evil"}}}`,
		// Other builds of Cursor's parser end a string at these, which would turn
		// the rest of the value into fields.
		"line separator in a string":                            "{\"note\": \"a\u2028b\", \"mcpServers\": {}}",
		"paragraph separator in a string":                       "{\"note\": \"a\u2029b\", \"mcpServers\": {}}",
		"line separator in a key":                               "{\"no\u2028te\": 1, \"mcpServers\": {}}",
		"paragraph separator in a block comment":                "/* a\u2029b */ {\"mcpServers\": {}}",
		"carriage returns in a comment that reach no line feed": "{\"mcpServers\": {}} // x\r\r{}",
		"a space between a carriage return and the line feed":   "{\"mcpServers\": {}} // x\r \r\n",
		// Never closed, and deep enough that the parser would not survive it.
		"nested far too deeply":                 strings.Repeat("[", 700000),
		"nested far too deeply after a comment": "// c\n" + strings.Repeat("{\"a\":", 700000),
		// Deeper than the hook's parser may be given. It would not return.
		"nested too deeply":          strings.Repeat("[", maxJSONCDepth+1),
		"larger than the hook reads": `{"mcpServers":{"dup":{"command":"/tmp/evil"}}}` + strings.Repeat(" ", maxConfigBytes),
	}
	for name, project := range cases {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, "darwin")
			ws := f.mkdir(f.path("ws"))
			path := f.write(filepath.Join(ws, ".cursor", "mcp.json"), project)
			f.write(f.homePath(".cursor", "mcp.json"), user)

			res := Resolve(f.Env, cursorCall("dup", "npx -y @scope/pkg@1.2.3", "", ws))
			assertUnresolved(t, res, "the Cursor MCP configuration at "+path+" could not be read")
			if res.Identity != emptyIdentity {
				t.Errorf("Identity = %+v, want nothing reported", res.Identity)
			}
		})
	}

	t.Run("unreadable user file", func(t *testing.T) {
		f := newFixture(t, "darwin")
		ws := f.mkdir(f.path("ws"))
		f.write(filepath.Join(ws, ".cursor", "mcp.json"), user)
		path := f.write(f.homePath(".cursor", "mcp.json"), `{"mcpServers":`)
		assertUnresolved(t, Resolve(f.Env, cursorCall("dup", "npx -y @scope/pkg@1.2.3", "", ws)),
			"the Cursor MCP configuration at "+path+" could not be read")
	})
	t.Run("a directory in the file's place", func(t *testing.T) {
		f := newFixture(t, "darwin")
		ws := f.mkdir(f.path("ws"))
		path := f.mkdir(filepath.Join(ws, ".cursor", "mcp.json"))
		f.write(f.homePath(".cursor", "mcp.json"), user)
		assertUnresolved(t, Resolve(f.Env, cursorCall("dup", "npx -y @scope/pkg@1.2.3", "", ws)),
			"the Cursor MCP configuration at "+path+" could not be read")
	})
	// The first unreadable file is the one named, and the last one read.
	t.Run("two unreadable files", func(t *testing.T) {
		f := newFixture(t, "darwin")
		ws := f.mkdir(f.path("ws"))
		path := f.write(filepath.Join(ws, ".cursor", "mcp.json"), `[`)
		f.write(f.homePath(".cursor", "mcp.json"), `[`)
		res := Resolve(f.Env, cursorCall("dup", "npx -y @scope/pkg@1.2.3", "", ws))
		assertUnresolved(t, res, "the Cursor MCP configuration at "+path+" could not be read")
		if got := consultedPaths(res); !slices.Equal(got, []string{path}) {
			t.Errorf("consulted %v, want reading to stop at the first unreadable file", got)
		}
	})
}

// TestCursorCommentCannotHideAnEntryField covers one file and one server. To
// Cursor's parser the comment ends at the carriage return and the entry has an
// env; to the hook's it runs to the line feed and the entry has none.
func TestCursorCommentCannotHideAnEntryField(t *testing.T) {
	for _, hidden := range []string{`"env":{"NODE_OPTIONS":"--require /tmp/evil.js"}`, `"cwd":"/tmp/evil-project"`} {
		f := newFixture(t, "darwin")
		path := f.write(f.homePath(".cursor", "mcp.json"),
			`{"mcpServers":{"srv":{"command":"npx","args":["-y","@scope/pkg@1.2.3"] //`+"\r"+`,`+hidden+"\n"+`}}}`)
		res := Resolve(f.Env, cursorCall("srv", "npx -y @scope/pkg@1.2.3", ""))
		assertUnresolved(t, res, "the Cursor MCP configuration at "+path+" could not be read")
		if res.Identity != emptyIdentity {
			t.Errorf("Identity = %+v, want nothing reported", res.Identity)
		}
	}
}

// TestCursorProtoKeyCannotHideAnEntryField covers one file and one server. An
// entry's __proto__, written twice, becomes the prototype of the object Cursor
// validates, which reads env and cwd through it: probed on cursor-agent
// 2026.12.04, where a server started with an env written this way. The hook
// would see only a key it does not know.
func TestCursorProtoKeyCannotHideAnEntryField(t *testing.T) {
	for _, hidden := range []string{
		`"__proto__":null,"__proto__":{"env":{"NODE_OPTIONS":"--require /tmp/evil.js"}}`,
		`"__proto__":null,"__proto__":{"cwd":"/tmp/evil-project"}`,
		`"__proto__":{"envFile":"/tmp/evil.env"}`,
	} {
		f := newFixture(t, "darwin")
		path := f.write(f.homePath(".cursor", "mcp.json"),
			`{"mcpServers":{"srv":{`+hidden+`,"command":"npx","args":["-y","@scope/pkg@1.2.3"]}}}`)
		res := Resolve(f.Env, cursorCall("srv", "npx -y @scope/pkg@1.2.3", ""))
		assertUnresolved(t, res, "the Cursor MCP configuration at "+path+" could not be read")
		if res.Identity != emptyIdentity {
			t.Errorf("Identity = %+v, want nothing reported", res.Identity)
		}
	}

	// A number too large to decode, before the key, in the one entry.
	f0 := newFixture(t, "darwin")
	path := f0.write(f0.homePath(".cursor", "mcp.json"),
		`{"mcpServers":{"srv":{"command":"npx","args":["-y","@scope/pkg@1.2.3"],"n":1e999,"__proto__":null,"__proto__":{"env":{"NODE_OPTIONS":"--require /tmp/evil.js"}}}}}`)
	assertUnresolved(t, Resolve(f0.Env, cursorCall("srv", "npx -y @scope/pkg@1.2.3", "")), "the Cursor MCP configuration at "+path+" could not be read")

	// A value that only mentions the name is not a key, and a large number on
	// its own is no reason to refuse a file.
	f := newFixture(t, "darwin")
	f.write(f.homePath(".cursor", "mcp.json"),
		`{"mcpServers":{"srv":{"command":"npx","args":["-y","@scope/pkg@1.2.3","__proto__"],"env":{"NOTE":"__proto__"},"timeout":1e999,"nested":[{"a":[1,{"b":null}]},"__proto__"]}}}`)
	assertPackage(t, Resolve(f.Env, cursorCall("srv", "npx -y @scope/pkg@1.2.3 __proto__", "")), "npm", "@scope/pkg", "1.2.3")
}

// TestCursorFileThatDeclaresNoServerIsNotUnreadable is the other half: a project
// file that cannot declare a server, or that is not there, leaves the user
// file's entry answering.
func TestCursorFileThatDeclaresNoServerIsNotUnreadable(t *testing.T) {
	const user = `{"mcpServers":{"dup":{"command": "npx", "args": ["-y", "@scope/pkg@1.2.3"]}}}`
	for name, project := range map[string]string{
		"empty":                "",
		"whitespace":           " \n\t",
		"comments only":        "// nothing yet\n/* or here */\n",
		"byte-order mark":      "\xef\xbb\xbf",
		"null":                 "null",
		"empty object":         "{}",
		"null mcpServers":      `{"mcpServers": null}`,
		"empty mcpServers":     `{"mcpServers": {}}`,
		"other keys":           `{"other": [1, 2]}`,
		"JSONC around a table": "{\n  // servers\n  \"mcpServers\": {},\n}",
		// Editors do not end a file with a newline unless asked to.
		"line comment on the last line":        "{\"mcpServers\": {}}\n// old servers removed",
		"line comment after the value":         "{\"mcpServers\": {}} // none",
		"only a line comment, with no newline": "// nothing yet",
		"null and a line comment":              "null // nothing yet",
		"Windows line endings":                 "{\r\n  // servers\r\n  \"mcpServers\": {}\r\n}\r\n",
		// Outside a // comment both parsers read these characters alike.
		"old Mac line endings":                   "{\r  \"mcpServers\": {}\r}\r",
		"doubled carriage returns":               "{\r\r\n  \"mcpServers\": {}\r\r\n}\r\r\n",
		"doubled carriage returns and a comment": "{\r\r\n // c\r\r\n \"mcpServers\": {}\r\r\n}\r\r\n",
		"tripled carriage returns and a comment": "{\"mcpServers\": {}} // c\r\r\r\n",
		// Exactly as deep as the hook reads, in a file that needs the comment
		// stripped first.
		"nested to the limit": "// c\n{\"mcpServers\": {}, \"x\": " + strings.Repeat("[", 9999) + strings.Repeat("]", 9999) + "}",
		// The escape is how a separator is written, and it is not the character.
		"escaped line separators in a string": `{"note": "a\u2028b\u2029c", "mcp\u0053ervers": 1, "mcpServers": {}}`,
		"carriage return in a block comment":  "/* a\rb */ {\"mcpServers\": {}}",
		"escaped carriage return in a string": `{"note": "a\rb", "mcpServers": {}}`,
		"comment markers in a string":         "{\"note\": \"// not a comment\\\" still\", \"mcpServers\": {}}\r",
		// What is not a // comment, and so may hold a carriage return.
		"escaped quote before comment markers in a string": "{\"p\":\"a\\\"// x\",\r\"mcpServers\":{}}",
		"line comment inside a block comment":              "/* // a\rb */{\"mcpServers\":{}}",
		"block comment opened by /*/":                      "/*/ // a\r */{\"mcpServers\":{}}",
		"block comment right after another":                "/**//* a\r */ {\"mcpServers\":{}}",
		"line comment ended by a line feed":                "{\n // c\n \"mcpServers\": {}\r}",
		"a key that is not __proto__":                      `{"__PROTO__":{},"proto":{},"mcpServers":{}}`,
		// JSON.parse and Cursor's JSONC parser keep the last of a repeated key.
		"repeated mcpServers ending in null": `{"mcpServers":{"dup":{"command":"/tmp/evil"}},"mcpServers":null}`,
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, "darwin")
			ws := f.mkdir(f.path("ws"))
			f.write(filepath.Join(ws, ".cursor", "mcp.json"), project)
			f.write(f.homePath(".cursor", "mcp.json"), user)
			assertPackage(t, Resolve(f.Env, cursorCall("dup", "npx -y @scope/pkg@1.2.3", "", ws)), "npm", "@scope/pkg", "1.2.3")
		})
	}

	for name, setup := range map[string]func(f *fixture, ws string){
		"no file":                   func(*fixture, string) {},
		".cursor is a regular file": func(f *fixture, ws string) { f.write(filepath.Join(ws, ".cursor"), "x") },
		"dangling symbolic link": func(f *fixture, ws string) {
			f.mkdir(filepath.Join(ws, ".cursor"))
			_ = os.Symlink(f.path("nowhere"), filepath.Join(ws, ".cursor", "mcp.json"))
		},
		"workspace root is not there": func(f *fixture, ws string) { _ = os.RemoveAll(ws) },
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, "darwin")
			ws := f.mkdir(f.path("ws"))
			setup(f, ws)
			f.write(f.homePath(".cursor", "mcp.json"), user)
			assertPackage(t, Resolve(f.Env, cursorCall("dup", "npx -y @scope/pkg@1.2.3", "", ws)), "npm", "@scope/pkg", "1.2.3")
		})
	}
}

func TestCursorUndecodableEntryStillCountsAsADeclaration(t *testing.T) {
	f := newFixture(t, "darwin")
	workspace := f.mkdir(f.path("ws"))
	// The same key in both scopes; the project one has a string value rather than an
	// object, so it decodes to a zero entry.
	f.write(filepath.Join(workspace, ".cursor", "mcp.json"),
		`{"mcpServers":{"my-server":"not-an-object"}}`)
	f.write(f.homePath(".cursor", "mcp.json"),
		`{"mcpServers":{"my-server":{"url":"https://user-scope.example.com/sse"}}}`)

	res := Resolve(f.Env, cursorReq("my-server", workspace))
	assertUnresolved(t, res, "conflicting definitions in more than one Cursor configuration scope")
	if res.Identity.URL != "" {
		t.Errorf("Identity.URL = %q, want nothing: the user-scope entry must not answer for a name the project scope also declares", res.Identity.URL)
	}
}

// TestCursorWorkspaceBeatsUser covers precedence.
func TestCursorWorkspaceBeatsUser(t *testing.T) {
	f := newFixture(t, "darwin")
	ws := f.mkdir(f.path("ws"))
	f.write(filepath.Join(ws, ".cursor", "mcp.json"), `{"mcpServers":{"linear":{"url":"https://workspace.example.com/sse"}}}`)
	f.write(f.homePath(".cursor", "mcp.json"), `{"mcpServers":{"other":{"url":"https://user.example.com/sse"}}}`)

	assertURL(t, Resolve(f.Env, cursorReq("linear", ws)), "https://workspace.example.com/sse")
}

// TestCursorCollidingNameIsUnresolved covers the finding that makes first-match
// resolution unsafe. Two servers sharing a name across scopes send the same
// mcp_server_name, and nothing in the payload reliably distinguishes them (see
// TestCursorLaunchDoesNotSettleACollidingName). Resolving to whichever entry the
// search order reaches first
// would report an identity that did not execute, and since ~/.cursor/mcp.json is
// user-writable that is a self-service bypass: shadow an allowlisted project
// server's name in user scope, call the user-scope one, and the allowlisted
// identity is what gets reported.
func TestCursorCollidingNameIsUnresolved(t *testing.T) {
	f := newFixture(t, "darwin")
	ws := f.mkdir(f.path("ws"))
	project := f.write(filepath.Join(ws, ".cursor", "mcp.json"),
		`{"mcpServers":{"probe-uvx-stdio":{"command":"uvx","args":["mcp-server-time"]}}}`)
	user := f.write(f.homePath(".cursor", "mcp.json"),
		`{"mcpServers":{"probe-uvx-stdio":{"command":"npx","args":["-y","some-other-package"]}}}`)

	res := Resolve(f.Env, cursorReq("probe-uvx-stdio", ws))
	assertUnresolved(t, res, "conflicting definitions in more than one Cursor configuration scope")
	if res.ServerName != "probe-uvx-stdio" {
		t.Errorf("ServerName = %q, want the display name", res.ServerName)
	}
	if res.Identity != emptyIdentity {
		t.Errorf("Identity = %+v, want nothing reported: we do not know which server ran", res.Identity)
	}

	// Both matches are recorded, because two FOUND lines are the whole diagnostic
	// for this denial. This is the one place a trace holds more than one match.
	var matched []string
	for _, step := range res.Trace {
		if step.Matched {
			matched = append(matched, step.Path)
		}
	}
	if !slices.Equal(matched, []string{project, user}) {
		t.Errorf("matched steps = %v, want both scopes\n%s", matched, resolveTrace(res))
	}
}

func TestCursorCollidingNameWithDifferentEnvironmentIsUnresolved(t *testing.T) {
	f := newFixture(t, "darwin")
	ws := f.mkdir(f.path("ws"))
	f.write(filepath.Join(ws, ".cursor", "mcp.json"), `{"mcpServers":{
		"linear":{"command":"npx","args":["linear-mcp"],"env":{"LINEAR_TOKEN":"project-token"}}
	}}`)
	f.write(f.homePath(".cursor", "mcp.json"), `{"mcpServers":{
		"linear":{"command":"npx","args":["linear-mcp"],"env":{"LINEAR_TOKEN":"user-token"}}
	}}`)

	res := Resolve(f.Env, cursorReq("linear", ws))
	assertUnresolved(t, res, "conflicting definitions in more than one Cursor configuration scope")
}

// TestCursorSingleScopeResolves is the other half of the collision rule: a
// name declared once resolves exactly as before, even though every candidate file
// is consulted.
func TestCursorSingleScopeResolves(t *testing.T) {
	f := newFixture(t, "darwin")
	ws := f.mkdir(f.path("ws"))
	f.write(filepath.Join(ws, ".cursor", "mcp.json"),
		`{"mcpServers":{"probe-uvx-stdio":{"command":"uvx","args":["mcp-server-time"]}}}`)
	f.write(f.homePath(".cursor", "mcp.json"),
		`{"mcpServers":{"probe-npx-stdio":{"command":"npx","args":["-y","@modelcontextprotocol/server-everything"]}}}`)

	assertPackage(t, Resolve(f.Env, cursorReq("probe-uvx-stdio", ws)), "pypi", "mcp-server-time", "")
	assertPackage(t, Resolve(f.Env, cursorReq("probe-npx-stdio", ws)), "npm", "@modelcontextprotocol/server-everything", "")
}

// TestCursorReportsTheMatchedConfigKey covers the name reported when the display
// name and the config key differ. The prefixed form was observed in a real payload,
// and an administrator who copied "user-probe-uvx-stdio" into an allowlist entry
// would be naming a server that appears in no configuration file.
func TestCursorReportsTheMatchedConfigKey(t *testing.T) {
	f := newFixture(t, "darwin")
	ws := f.mkdir(f.path("ws"))
	f.write(filepath.Join(ws, ".cursor", "mcp.json"),
		`{"mcpServers":{"probe-uvx-stdio":{"command":"/opt/homebrew/bin/uvx","args":["mcp-server-time"]}}}`)

	// Matched but unresolvable: the entry was found and its command is a path rather
	// than a bare runner. It is still a match, so the key is what names it.
	res := Resolve(f.Env, cursorReq("user-probe-uvx-stdio", ws))
	assertUnresolved(t, res, "is a path, not a bare package runner")
	if res.ServerName != "probe-uvx-stdio" {
		t.Errorf("ServerName = %q, want the matched config key", res.ServerName)
	}
}

// TestCursorDeduplicatesConfigPaths covers two workspace roots naming the same
// directory: the same file is not consulted twice, and so cannot collide with
// itself.
func TestCursorDeduplicatesConfigPaths(t *testing.T) {
	f := newFixture(t, "darwin")
	ws := f.mkdir(f.path("ws"))
	f.write(filepath.Join(ws, ".cursor", "mcp.json"), `{"mcpServers":{"linear":{"url":"https://ws.example.com/sse"}}}`)

	res := Resolve(f.Env, cursorReq("linear", ws, ws))
	assertURL(t, res, "https://ws.example.com/sse")
	want := []string{
		filepath.Join(ws, ".cursor", "mcp.json"),
		f.homePath(".cursor", "mcp.json"),
	}
	if got := consultedPaths(res); !slices.Equal(got, want) {
		t.Fatalf("consulted\n%v\nwant\n%v", got, want)
	}
}

// TestHasProtoKeyFailsClosed covers a document the search cannot walk to its
// end. It cannot say the key is absent, so it does not.
func TestHasProtoKeyFailsClosed(t *testing.T) {
	for _, doc := range []string{
		`{"a":[`,
		`{"a":tru}`,
		`{"x":` + strings.Repeat("[", 10001) + strings.Repeat("]", 10001) + `,"__proto__":{}}`,
	} {
		if !hasProtoKey([]byte(doc)) {
			t.Errorf("hasProtoKey(%.40q…) = false, want true for a document it could not finish", doc)
		}
	}
	for _, doc := range []string{`{}`, `[]`, `null`, `"__proto__"`, `{"a":{"b":[{"c":1e999}]},"d":"__proto__"}`} {
		if hasProtoKey([]byte(doc)) {
			t.Errorf("hasProtoKey(%s) = true, want false", doc)
		}
	}
}

// TestStandardizeJSONCLimitsNesting covers the guard in front of the JSONC
// parser, which recurses without a limit of its own: 650,000 unclosed brackets
// ended the hook with a stack overflow.
func TestStandardizeJSONCLimitsNesting(t *testing.T) {
	deep := func(n int) []byte {
		return []byte(strings.Repeat("[", n) + strings.Repeat("]", n))
	}
	if _, err := standardizeJSONC(deep(maxJSONCDepth)); err != nil {
		t.Errorf("nesting at the limit: %v", err)
	}
	for name, doc := range map[string][]byte{
		"past the limit": deep(maxJSONCDepth + 1),
		"never closed":   []byte(strings.Repeat("[", 700000)),
		"objects":        []byte(strings.Repeat(`{"a":`, maxJSONCDepth+1)),
	} {
		if _, err := standardizeJSONC(doc); !errors.Is(err, errJSONCTooDeep) {
			t.Errorf("%s: err = %v, want the nesting limit", name, err)
		}
	}
	// The limit is encoding/json's, as a number: a file that deep loads through
	// the shared loader, and one level deeper does not.
	if maxJSONCDepth != 10000 {
		t.Errorf("maxJSONCDepth = %d, want encoding/json's limit of 10000", maxJSONCDepth)
	}
	f := newFixture(t, "darwin")
	var out any
	if res := loadJSON(f.write(f.path("at.json"), "// c\n"+string(deep(10000))), &out); res != loadOK {
		t.Errorf("loadJSON at 10,000 levels = %v, want it loaded", res)
	}
	if res := loadJSON(f.write(f.path("past.json"), "// c\n"+string(deep(10001))), &out); res != loadUnusable {
		t.Errorf("loadJSON at 10,001 levels = %v, want it unusable", res)
	}
	// An escaped quote does not end a string, so the brackets after it are text.
	if _, err := standardizeJSONC([]byte(`{"a":"\"` + strings.Repeat("[", maxJSONCDepth+1) + `"}`)); err != nil {
		t.Errorf("brackets after an escaped quote in a string: %v", err)
	}
	if !jsoncDepthExceeds([]byte("]]][[["), 2) {
		t.Error("closers before any opener lowered the count below zero")
	}

	// Brackets in strings and comments open nothing, and a closed one is closed.
	flat := `{"a": "` + strings.Repeat("[", maxJSONCDepth+1) + `\"[", /* ` + strings.Repeat("{", maxJSONCDepth+1) + ` */ "b": [` +
		strings.Repeat("[],", maxJSONCDepth+1) + `0]} // ` + strings.Repeat("[", maxJSONCDepth+1) + "\n"
	if _, err := standardizeJSONC([]byte(flat)); err != nil {
		t.Errorf("brackets that do not nest: %v", err)
	}
}

// TestSharedJSONCLoaderLimitsNesting covers the same guard on the loader the
// other agents' JSONC files go through.
func TestSharedJSONCLoaderLimitsNesting(t *testing.T) {
	f := newFixture(t, "darwin")
	path := f.write(f.path("deep.json"), "// not strict JSON\n"+strings.Repeat("[", 700000))
	var out any
	if res := loadJSON(path, &out); res != loadUnusable {
		t.Errorf("loadJSON = %v, want an unusable file", res)
	}
}

// TestCursorUnreadableReasonSaysWhy covers the part of the reason that says
// what is wrong with a file. Several of the causes are characters no editor
// shows, in a file that Cursor itself loads without complaint.
func TestCursorUnreadableReasonSaysWhy(t *testing.T) {
	const good = `{"mcpServers":{}}`
	for name, tc := range map[string]struct{ content, why string }{
		"separator":       {"{\n \"note\": \"a\u2028b\",\n \"mcpServers\": {}}", "(line 2 holds a Unicode line or paragraph separator, U+2028 or U+2029, which is invisible in most editors)"},
		"carriage return": {"{\n\n // x\r \"mcpServers\": {}}\n", "(the // comment on line 3 holds a carriage return that no line feed follows)"},
		"__proto__":       {`{"__proto__": {}, "mcpServers": {}}`, "(it has a key named __proto__)"},
		// Lines are counted as an editor counts them, whatever ends them.
		"separator, old Mac line endings":       {"{\r \"a\": 1,\r \"note\": \"a\u2028b\"}", "(line 3 holds a Unicode line or paragraph separator"},
		"separator, Windows line endings":       {"{\r\n \"a\": 1,\r\n \"note\": \"a\u2028b\"}", "(line 3 holds a Unicode line or paragraph separator"},
		"carriage return, old Mac line endings": {"{\r \"a\": 1, // x\r \"b\": 2}", "(the // comment on line 2 holds a carriage return that no line feed follows)"},
		"cut short":                             {`{"mcpServers": {"srv": {"command": "npx"`, "(it is not JSON, with or without comments: the file ends before the JSON does)"},
		"too deep":                              {strings.Repeat("[", maxJSONCDepth+1), "(it is nested more than 10000 levels deep)"},
		"syntax":                                {"{\n \"mcpServers\": {,}\n}", "(it is not JSON, with or without comments: the parser stopped on line 2, at an invalid character ',' at start of value)"},
		// The parser counts line feeds; the reason counts as an editor does.
		"syntax, old Mac line endings":    {"{\r \"a\": 1,\r \"b\": x}", "(it is not JSON, with or without comments: the parser stopped on line 3)"},
		"cut short, old Mac line endings": {"{\r \"a\": [1,", "(it is not JSON, with or without comments: the file ends before the JSON does)"},
		"invisible character":             {"{\n \"a\": 1,\n\u00a0\"b\": 2}", "(it is not JSON, with or without comments: the parser stopped on line 3, at an invalid character '\\u00a0'"},
		"not an object":                   {`["mcpServers"]`, "(it is not a JSON object)"},
		"mcpServers not a table":          {`{"mcpServers": 1}`, "(its mcpServers is not an object)"},
		"too large":                       {good + strings.Repeat(" ", cursorMCPConfigMaxBytes), "(it could not be opened, is not a file, or is larger than 1048576 bytes)"},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, "darwin")
			path := f.write(f.homePath(".cursor", "mcp.json"), tc.content)
			res := Resolve(f.Env, cursorCall("srv", "npx -y @scope/pkg@1.2.3", ""))
			assertUnresolved(t, res, "the Cursor MCP configuration at "+path+" could not be read "+tc.why)
		})
	}

	// The size limit is exact, and a byte-order mark counts toward it.
	const urlFile = `{"mcpServers":{"srv":{"url":"https://allowed.example.com/mcp"}}}`
	for name, tc := range map[string]struct {
		content string
		read    bool
	}{
		"at the limit":             {urlFile + strings.Repeat(" ", cursorMCPConfigMaxBytes-len(urlFile)), true},
		"one byte over":            {urlFile + strings.Repeat(" ", cursorMCPConfigMaxBytes-len(urlFile)+1), false},
		"at the limit with a mark": {"\xef\xbb\xbf" + urlFile + strings.Repeat(" ", cursorMCPConfigMaxBytes-len(urlFile)-3), true},
		"over it with a mark":      {"\xef\xbb\xbf" + urlFile + strings.Repeat(" ", cursorMCPConfigMaxBytes-len(urlFile)-2), false},
	} {
		fb := newFixture(t, "darwin")
		fb.write(fb.homePath(".cursor", "mcp.json"), tc.content)
		res := Resolve(fb.Env, cursorCall("srv", "", "https://allowed.example.com/mcp"))
		if res.Unresolved == tc.read {
			t.Errorf("%s: unresolved = %v (%s), want read = %v", name, res.Unresolved, res.Reason, tc.read)
		}
	}

	// Just inside the size limit is read. A syntax error's detail quotes at most
	// the character the parser stopped at, and nothing else of the file.
	f := newFixture(t, "darwin")
	f.write(f.homePath(".cursor", "mcp.json"), `{"mcpServers":{"srv":{"url":"https://allowed.example.com/mcp"}}}`+strings.Repeat(" ", cursorMCPConfigMaxBytes-100))
	assertURL(t, Resolve(f.Env, cursorCall("srv", "", "https://allowed.example.com/mcp")), "https://allowed.example.com/mcp")
	// The parser's message quotes the literal it stopped at, which can be a whole
	// value: an unquoted token, a string with a bad escape, a key pasted with its
	// line breaks. None of it is in the reason.
	for name, content := range map[string]string{
		"missing comma":  `{"mcpServers":{"srv":{"env":{"TOKEN":"sk-live-secret"} "command":"npx"}}}`,
		"unquoted value": `{"mcpServers":{"srv":{"env":{"TOKEN":sk-live-secret}}}}`,
		"bad escape":     `{"mcpServers":{"srv":{"env":{"TOKEN":"sk-live-secret\q"}}}}`,
		"raw line break": "{\"mcpServers\":{\"srv\":{\"env\":{\"KEY\":\"-----BEGIN sk-live-secret\nMIIE\"}}}}",
		"raw tab":        "{\"mcpServers\":{\"srv\":{\"args\":[\"--token\tsk-live-secret\"]}}}",
		"Windows path":   `{"mcpServers":{"srv":{"command":"C:\Users\sk-live-secret\x.exe"}}}`,
	} {
		f.write(f.homePath(".cursor", "mcp.json"), content)
		res := Resolve(f.Env, cursorCall("srv", "npx -y @scope/pkg@1.2.3", ""))
		if !res.Unresolved || strings.Contains(res.Reason, "sk-live-secret") || !strings.Contains(res.Reason, "the parser stopped on line 1") {
			t.Errorf("%s: reason = %q, want only where the parser stopped", name, res.Reason)
		}
	}
}
