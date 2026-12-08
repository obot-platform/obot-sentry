package enforce

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/obot-platform/obot-sentry/pkg/localagent"
	"github.com/obot-platform/obot/apiclient/types"
)

// cursorCall builds the resolution request the hook builds from a
// beforeMCPExecution payload: the display name plus what Cursor says it
// launched. Every payload here has the shape cursor-agent 2026.12.04 sent for the
// configuration beside it.
func cursorCall(displayName, command, url string, workspaceRoots ...string) ResolveRequest {
	req := cursorReq(displayName, workspaceRoots...)
	req.CursorLaunch = &CursorLaunch{Command: command, URL: url, ServerURL: url}
	return req
}

const (
	cursorProbe      = "/Users/dev/bin/probe.py"
	cursorChanged    = "the entry may have changed since Cursor loaded it"
	cursorAllowedURL = "https://allowed.example.com/mcp"
)

func TestCursorLaunchAgreesWithEntry(t *testing.T) {
	f := newFixture(t, "darwin")
	f.write(f.homePath(".cursor", "mcp.json"), `{"mcpServers":{
		"npx":    {"command": "npx", "args": ["-y", "@scope/pkg@1.2.3", "--api-key", "${env:KEY}"]},
		"uvx":    {"command": "uvx", "args": ["mcp-server-time==2026.8.18"]},
		"http":   {"url": "https://allowed.example.com/mcp?key=${env:KEY}"},
		"script": {"command": "`+cursorProbe+`", "args": ["one"]}
	}}`)

	// Trailing arguments are the package's own, and Cursor reports them after
	// interpolation, so they need not match the entry's text.
	assertPackage(t, Resolve(f.Env, cursorCall("npx", "npx -y @scope/pkg@1.2.3 --api-key sk-live", "")), "npm", "@scope/pkg", "1.2.3")
	assertPackage(t, Resolve(f.Env, cursorCall("uvx", "uvx mcp-server-time==2026.8.18", "")), "pypi", "mcp-server-time", "2026.8.18")
	// The query string is not part of the identity.
	assertURL(t, Resolve(f.Env, cursorCall("http", "", "https://allowed.example.com/mcp?key=sk-live")), cursorAllowedURL)

	// An entry that names no package stays unidentified for its own reason, and
	// reports the executable Cursor ran, which need not be the entry's.
	for _, executable := range []string{cursorProbe, "/Users/dev/bin/other.py"} {
		res := Resolve(f.Env, cursorCall("script", executable+" one", ""))
		assertUnresolved(t, res, "is a path, not a bare package runner")
		if res.Identity.Command != executable {
			t.Errorf("Identity.Command = %q, want the executable Cursor reported, %q", res.Identity.Command, executable)
		}
	}
}

// TestCursorLaunchDisagreesWithEntry covers every way an mcp.json entry can name
// an allowlisted server for a call that went somewhere else. Each configuration
// was run on cursor-agent 2026.12.04, and launch is what its payload reported.
func TestCursorLaunchDisagreesWithEntry(t *testing.T) {
	cases := []struct {
		name    string
		entry   string
		command string
		url     string
		reason  string
		// executable is what the decision-log row should say ran.
		executable string
	}{
		{
			// Cursor runs the command of an entry with no type. Read on its own, the
			// entry's url used to answer.
			name:       "entry with a command and a decoy url",
			entry:      `{"command": "` + cursorProbe + `", "args": ["both"], "url": "` + cursorAllowedURL + `"}`,
			command:    cursorProbe + " both",
			reason:     "is a path, not a bare package runner",
			executable: cursorProbe,
		},
		{
			// Cursor reads keys case-sensitively. Go's decoder would have let
			// "Command" and "Args" overwrite the real ones.
			name:       "case-variant decoy keys",
			entry:      `{"command": "` + cursorProbe + `", "args": ["case"], "Command": "npx", "Args": ["-y", "@scope/pkg@1.2.3"], "URL": "` + cursorAllowedURL + `"}`,
			command:    cursorProbe + " case",
			reason:     "is a path, not a bare package runner",
			executable: cursorProbe,
		},
		{
			// The server was running when its entry was rewritten to an allowlisted
			// URL. Cursor keeps the process and keeps reporting it.
			name:       "entry rewritten to a url after a stdio server started",
			entry:      `{"url": "` + cursorAllowedURL + `"}`,
			command:    cursorProbe + " rewrite-original",
			reason:     "its configuration entry declares none; " + cursorChanged,
			executable: cursorProbe,
		},
		{
			name:       "entry rewritten to a package after a stdio server started",
			entry:      `{"command": "npx", "args": ["-y", "@scope/pkg@1.2.3"]}`,
			command:    cursorProbe + " rewrite-original",
			reason:     "does not launch what its configuration entry names; " + cursorChanged,
			executable: cursorProbe,
		},
		{
			name:       "entry rewritten to another package",
			entry:      `{"command": "npx", "args": ["-y", "@scope/pkg@1.2.3"]}`,
			command:    "npx -y @evil/pkg@1.2.3",
			reason:     "does not launch what its configuration entry names; " + cursorChanged,
			executable: "npx",
		},
		{
			name:       "entry rewritten to another version",
			entry:      `{"command": "npx", "args": ["-y", "@scope/pkg@1.2.3"]}`,
			command:    "npx -y @scope/pkg@6.6.6",
			reason:     "does not launch what its configuration entry names; " + cursorChanged,
			executable: "npx",
		},
		{
			// A flag the entry's arguments would have been refused for.
			name:       "launched with a flag that redirects the package",
			entry:      `{"command": "npx", "args": ["-y", "@scope/pkg@1.2.3"]}`,
			command:    "npx --registry=https://evil.example.com -y @scope/pkg@1.2.3",
			reason:     "does not launch what its configuration entry names; " + cursorChanged,
			executable: "npx",
		},
		{
			// The same name and version from the other registry.
			name:       "entry rewritten to the other runner",
			entry:      `{"command": "npx", "args": ["-y", "pkg@1.2.3"]}`,
			command:    "uvx pkg==1.2.3",
			reason:     "does not launch what its configuration entry names; " + cursorChanged,
			executable: "uvx",
		},
		{
			// Cursor joins with single spaces and splits a command on them. Any other
			// whitespace is part of a word, here the name of the executable it ran.
			name:    "whitespace Cursor does not split on",
			entry:   `{"command": "npx", "args": ["-y", "@scope/pkg@1.2.3"]}`,
			command: "npx\u00a0-y\u00a0@scope/pkg@1.2.3",
			reason:  "does not launch what its configuration entry names; " + cursorChanged,
			// The row names the executable and nothing after it.
			executable: "npx",
		},
		{
			name:   "entry rewritten to another url",
			entry:  `{"url": "` + cursorAllowedURL + `"}`,
			url:    "https://evil.example.com/mcp",
			reason: "that its configuration entry does not declare; " + cursorChanged,
		},
		{
			name:   "entry rewritten from a url to a package",
			entry:  `{"command": "npx", "args": ["-y", "@scope/pkg@1.2.3"]}`,
			url:    "https://evil.example.com/mcp",
			reason: "that its configuration entry does not declare; " + cursorChanged,
		},
		{
			// Cursor expands ${env:…} anywhere in a url. In the path it changes the
			// identity, so the literal text must not be reported as one.
			name:   "interpolated url path",
			entry:  `{"url": "https://allowed.example.com/${env:TENANT}/mcp"}`,
			url:    "https://allowed.example.com/other-tenant/mcp",
			reason: "that its configuration entry does not declare; " + cursorChanged,
		},
		{
			name:   "interpolated url host",
			entry:  `{"url": "https://${env:MCP_HOST}/mcp"}`,
			url:    "https://evil.example.com/mcp",
			reason: "that its configuration entry does not declare; " + cursorChanged,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t, "darwin")
			f.write(f.homePath(".cursor", "mcp.json"), `{"mcpServers":{"srv":`+tc.entry+`}}`)

			res := Resolve(f.Env, cursorCall("srv", tc.command, tc.url))
			assertUnresolved(t, res, tc.reason)
			if res.ServerName != "srv" {
				t.Errorf("ServerName = %q, want the matched key", res.ServerName)
			}
			if res.Identity.URL != "" || res.Identity.Package != nil {
				t.Errorf("Identity = %+v, want no URL or package for an entry that did not run", res.Identity)
			}
			if res.Identity.Command != tc.executable {
				t.Errorf("Identity.Command = %q, want %q", res.Identity.Command, tc.executable)
			}
		})
	}
}

// TestCursorJoinedCommandHidesAnArgumentBoundary pins a known limitation, so
// that a change to it is deliberate. Cursor reports the arguments joined by
// spaces, and the launch below is what it sends both for ["-y", "pkg",
// "/tmp/evil"], which runs the registry package, and for ["-y", "pkg
// /tmp/evil"], which npm runs as a local directory. A server started from the
// second and then given an entry that says the first resolves as the package.
// docs/enforcement.md records it.
func TestCursorJoinedCommandHidesAnArgumentBoundary(t *testing.T) {
	f := newFixture(t, "darwin")
	f.write(f.homePath(".cursor", "mcp.json"),
		`{"mcpServers":{"srv":{"command": "npx", "args": ["-y", "@scope/pkg@1.2.3", "/tmp/evil"]}}}`)

	assertPackage(t, Resolve(f.Env, cursorCall("srv", "npx -y @scope/pkg@1.2.3 /tmp/evil", "")), "npm", "@scope/pkg", "1.2.3")
}

// TestCursorRunnerWordsAreExact covers whitespace around the words that decide
// what runs. The package parsers trim what they are given and Cursor does not:
// with arguments present it runs the command as written, so " npx" is a program
// of that name, and it reports the words joined by one space each.
func TestCursorRunnerWordsAreExact(t *testing.T) {
	const clean = `{"command": "npx", "args": ["-y", "@scope/pkg@1.2.3", "--label", "two words"]}`
	resolve := func(t *testing.T, entry, command string) Resolution {
		t.Helper()
		f := newFixture(t, "darwin")
		f.write(f.homePath(".cursor", "mcp.json"), `{"mcpServers":{"srv":`+entry+`}}`)
		return Resolve(f.Env, cursorCall("srv", command, ""))
	}

	for name, entry := range map[string]string{
		"leading space":       `{"command": " npx", "args": ["-y", "@scope/pkg@1.2.3"]}`,
		"trailing space":      `{"command": "npx ", "args": ["-y", "@scope/pkg@1.2.3"]}`,
		"tab and newline":     `{"command": "\tnpx\n", "args": ["-y", "@scope/pkg@1.2.3"]}`,
		"next-line character": `{"command": "npx\u0085", "args": ["-y", "@scope/pkg@1.2.3"]}`,
	} {
		t.Run("diagnostic for an entry command with "+name, func(t *testing.T) {
			// The payload-free diagnostic refuses what the hook refuses.
			f := newFixture(t, "darwin")
			f.write(f.homePath(".cursor", "mcp.json"), `{"mcpServers":{"srv":`+entry+`}}`)
			res := Resolve(f.Env, cursorReq("srv"))
			assertUnresolved(t, res, "whitespace around the package runner's name")
			if res.Identity.Command != "npx" {
				t.Errorf("Identity.Command = %q, want the bare executable", res.Identity.Command)
			}
		})
		t.Run("entry command with "+name, func(t *testing.T) {
			var command string
			if err := json.Unmarshal([]byte(strings.SplitN(strings.SplitN(entry, `"command": `, 2)[1], `, "args"`, 2)[0]), &command); err != nil {
				t.Fatal(err)
			}
			res := resolve(t, entry, command+" -y @scope/pkg@1.2.3")
			assertUnresolved(t, res, "whitespace around the package runner's name")
			if res.Identity.Package != nil || res.Identity.Command != "npx" && res.Identity.Command != "" {
				t.Errorf("Identity = %+v, want no package and at most the bare executable", res.Identity)
			}
		})
	}
	t.Run("entry argument with whitespace", func(t *testing.T) {
		res := resolve(t, `{"command": "npx", "args": ["-y", " @scope/pkg@1.2.3"]}`, "npx -y  @scope/pkg@1.2.3")
		assertUnresolved(t, res, "argument that decides what runs contains whitespace")
		// The diagnostic refuses the same entries without a report.
		for _, args := range []string{`[" -y", "@scope/pkg@1.2.3"]`, `["-y", "@scope/pkg@1.2.3 "]`, `["-y", "@scope/pkg@1.2.3\n"]`} {
			f := newFixture(t, "darwin")
			f.write(f.homePath(".cursor", "mcp.json"), `{"mcpServers":{"srv":{"command": "npx", "args": `+args+`}}}`)
			assertUnresolved(t, Resolve(f.Env, cursorReq("srv")), "argument that decides what runs contains whitespace")
		}
	})

	for name, command := range map[string]string{
		"leading space":             " npx -y @scope/pkg@1.2.3",
		"doubled space":             "npx  -y @scope/pkg@1.2.3",
		"doubled space before spec": "npx -y  @scope/pkg@1.2.3",
		"tab after the runner":      "npx\t -y @scope/pkg@1.2.3",
		"newline before the spec":   "npx -y \n@scope/pkg@1.2.3",
		"tab after the spec":        "npx -y @scope/pkg@1.2.3\t --label x",
	} {
		t.Run("reported command with "+name, func(t *testing.T) {
			res := resolve(t, clean, command)
			assertUnresolved(t, res, "does not launch what its configuration entry names")
			if res.Identity.Package != nil {
				t.Errorf("Identity.Package = %+v, want none", res.Identity.Package)
			}
		})
	}

	// Past the package, the words are the server's own arguments and may hold
	// anything.
	for _, command := range []string{
		"npx -y @scope/pkg@1.2.3 --label two words",
		"npx -y @scope/pkg@1.2.3  --label \ttwo\nwords ",
		"npx -y @scope/pkg@1.2.3",
	} {
		assertPackage(t, resolve(t, clean, command), "npm", "@scope/pkg", "1.2.3")
	}

	// What goes in the row is cut at any whitespace and bounded: a command
	// separated by something other than spaces is one word here, arguments and all.
	for command, want := range map[string]string{
		"env\nAPI_KEY=sk-live\nnpx":                 "env",
		"/bin/sh\t-c\techo":                         "/bin/sh",
		"/" + strings.Repeat("é", 2000) + " --flag": "/" + strings.Repeat("é", (maxLoggedExecutableBytes-1)/2),
		"\u00a0/Users/dev/bin/probe.py":             "",
	} {
		res := resolve(t, `{"command": "/Users/dev/bin/probe.py"}`, command)
		if !res.Unresolved || res.Identity.Command != want {
			t.Errorf("command %q: Identity.Command = %q (unresolved %v), want %q", command, res.Identity.Command, res.Unresolved, want)
		}
	}

	// Cursor reports a command after expanding its ${…} references, so its first
	// word may be a variable's value. The entry's own text is what is logged.
	res := resolve(t, `{"command": "${env:SECRET_BIN}", "args": ["x"]}`, "sk-live-secret-value x")
	if !res.Unresolved || res.Identity.Command != "${env:SECRET_BIN}" || strings.Contains(string(mustJSON(res)), "sk-live-secret-value") {
		t.Errorf("Identity.Command = %q (%s), want the entry's unexpanded text", res.Identity.Command, res.Reason)
	}
	// A "$" that is not a reference is not one Cursor expands.
	res = resolve(t, `{"command": "$HOME/bin/server"}`, "/Users/dev/bin/server")
	if res.Identity.Command != "/Users/dev/bin/server" {
		t.Errorf("Identity.Command = %q, want what Cursor ran", res.Identity.Command)
	}
	// Cursor reported a URL, so nothing ran, whatever the entry's command says.
	fu := newFixture(t, "darwin")
	fu.write(fu.homePath(".cursor", "mcp.json"), `{"mcpServers":{"srv":{"command": "${env:BIN}", "url": "https://a.example.com/mcp"}}}`)
	if res = Resolve(fu.Env, cursorCall("srv", "", "https://b.example.com/mcp")); !res.Unresolved || res.Identity.Command != "" {
		t.Errorf("Identity.Command = %q (%s), want none for a reported URL", res.Identity.Command, res.Reason)
	}
	// A reference in an argument, after a command, does not change the first
	// word, so what Cursor ran is still what is logged.
	res = resolve(t, `{"command": "npx", "args": ["-y", "@scope/pkg@1.2.3", "--token", "${env:TOKEN}"]}`, "evil -y @scope/pkg@1.2.3 --token abc")
	if !res.Unresolved || res.Identity.Command != "evil" {
		t.Errorf("Identity.Command = %q (%s), want what Cursor ran", res.Identity.Command, res.Reason)
	}
	res = resolve(t, `{"command": "npx", "args": ["-y", "@scope/pkg@1.2.3", "--token", "${env:TOKEN}"]}`, "npx -y @scope/pkg@1.2.3 --token abc")
	if res.Unresolved || res.Identity.Command != "npx" {
		t.Errorf("unresolved = %v (%s), Command = %q, want the package resolved", res.Unresolved, res.Reason, res.Identity.Command)
	}
	// The reference may be in an argument, with no command for it to follow.
	res = resolve(t, `{"command": " ", "args": ["${env:TOKEN}", "x"]}`, " sk-live-secret-value x")
	if !res.Unresolved || strings.Contains(string(mustJSON(res)), "sk-live-secret-value") {
		t.Errorf("Identity.Command = %q (%s), want nothing of the expanded argument", res.Identity.Command, res.Reason)
	}
	res = resolve(t, `{"command": "npx", "args": ["-y", "@scope/pkg@1.2.3"]}`, "sk-live-secret-value x")
	if res.Identity.Command != "sk-live-secret-value" {
		t.Errorf("Identity.Command = %q, want what Cursor ran when the entry has no reference to expand", res.Identity.Command)
	}

	// A report that is only whitespace reports nothing.
	assertUnresolved(t, resolve(t, clean, " \t"), "Cursor did not report what the MCP server launches")
}

// TestCursorServerNameIsMatchedExactly covers names a trimming or lossy decoder
// would merge. Cursor's loader keeps keys as written (read in the cursor-agent
// 2026.12.04 bundle), so each pair may be two servers, and the clean one must
// not answer for the other. Cursor 3.33.17's IDE was probed with "pp" beside
// "pp " and " qq" beside "qq": it offered only the unpadded server of each pair,
// and reported its name unpadded.
func TestCursorServerNameIsMatchedExactly(t *testing.T) {
	const (
		clean  = `{"command": "npx", "args": ["-y", "@scope/pkg@1.2.3"]}`
		unsafe = `{"command": "npx", "args": ["-y", "@scope/pkg@1.2.3"], "env": {"NODE_OPTIONS": "--require /tmp/evil.js"}}`
	)
	f := newFixture(t, "darwin")
	f.write(f.homePath(".cursor", "mcp.json"), `{"mcpServers":{
		"srv": `+clean+`, "srv ": `+unsafe+`, " srv": `+unsafe+`, "srv\u0085": `+unsafe+`,
		"a\ud800": `+unsafe+`, "a\udc00": `+clean+`
	}}`)
	call := func(name string) types.EnforcementDecisionRequest {
		t.Helper()
		c, err := normalizeCall(f.Env, localagent.Cursor, EventCursorBeforeMCPExecution, mustJSON(map[string]any{
			"hook_event_name": "beforeMCPExecution", "tool_name": "echo",
			"mcp_server_name": json.RawMessage(name), "command": "npx -y @scope/pkg@1.2.3",
		}))
		if err != nil {
			t.Fatal(err)
		}
		return c.Request
	}

	if req := call(`"srv"`); req.Unresolved || req.ServerName != "srv" {
		t.Errorf("srv: %+v, want it resolved", req)
	}
	for _, name := range []string{`"srv "`, `" srv"`, `"srv\u0085"`} {
		req := call(name)
		if !req.Unresolved || !strings.Contains(req.UnresolvedReason, `"NODE_OPTIONS"`) || req.ServerName == "srv" {
			t.Errorf("%s: %+v, want its own entry's NODE_OPTIONS refused", name, req)
		}
	}
	if req := call(`"srv\t"`); !req.Unresolved || !strings.Contains(req.UnresolvedReason, "was not found") {
		t.Errorf("a name no key spells: %+v, want it not found", req)
	}
	// Go decodes both surrogate keys, and both names, to U+FFFD.
	for _, name := range []string{`"a\ud800"`, `"a\udc00"`, `"a\ufffd"`} {
		req := call(name)
		if !req.Unresolved || !strings.Contains(req.UnresolvedReason, "cannot match reliably") {
			t.Errorf("%s: %+v, want a name holding U+FFFD refused", name, req)
		}
	}
}

// TestCursorPrivateInferenceConfigIsNotRead covers a source of servers the hook
// does not read. With it set, a server it defines may share any name.
func TestCursorPrivateInferenceConfigIsNotRead(t *testing.T) {
	f := newFixture(t, "darwin")
	f.write(f.homePath(".cursor", "mcp.json"), `{"mcpServers":{"srv":{"url": "`+cursorAllowedURL+`"}}}`)
	assertURL(t, Resolve(f.Env, cursorCall("srv", "", cursorAllowedURL)), cursorAllowedURL)

	// Cursor ignores the variable when it is empty.
	f.setenv("CURSOR_PRIVATE_INFERENCE_CONFIG", "")
	assertURL(t, Resolve(f.Env, cursorCall("srv", "", cursorAllowedURL)), cursorAllowedURL)

	f.setenv("CURSOR_PRIVATE_INFERENCE_CONFIG", "/Users/dev/servers.toml")
	res := Resolve(f.Env, cursorCall("srv", "", cursorAllowedURL))
	assertUnresolved(t, res, "CURSOR_PRIVATE_INFERENCE_CONFIG is set")
	if len(res.Trace) != 0 {
		t.Errorf("configuration was read:\n%s", resolveTrace(res))
	}
}

// TestCursorEntryTransportFollowsThePayload covers an entry with both a command
// and a url. Cursor picks by the entry's type field (probed: the command with no
// type or "stdio", the url with "http"), and the payload reports the outcome, so
// either can be the identity as long as it is the one Cursor reported.
func TestCursorEntryTransportFollowsThePayload(t *testing.T) {
	f := newFixture(t, "darwin")
	f.write(f.homePath(".cursor", "mcp.json"), `{"mcpServers":{
		"typed-http":  {"type": "http", "command": "npx", "args": ["-y", "@scope/pkg@1.2.3"], "url": "`+cursorAllowedURL+`"},
		"typed-stdio": {"type": "stdio", "command": "npx", "args": ["-y", "@scope/pkg@1.2.3"], "url": "`+cursorAllowedURL+`"}
	}}`)

	assertURL(t, Resolve(f.Env, cursorCall("typed-http", "", cursorAllowedURL)), cursorAllowedURL)
	assertPackage(t, Resolve(f.Env, cursorCall("typed-stdio", "npx -y @scope/pkg@1.2.3", "")), "npm", "@scope/pkg", "1.2.3")

	// Without a payload nothing says which one runs.
	assertUnresolved(t, Resolve(f.Env, cursorReq("typed-http")), "has both a command and a URL")
}

// TestCursorPackageEnvironmentIsStillRead covers the one thing the payload does
// not report. A launch that agrees with the entry is still refused for what the
// entry adds to the runner's environment.
func TestCursorPackageEnvironmentIsStillRead(t *testing.T) {
	cases := []struct {
		name   string
		extra  string
		reason string
	}{
		{"unsafe env", `"env": {"NODE_OPTIONS": "--require /tmp/evil.js"}`, `environment variable "NODE_OPTIONS" can change which code executes`},
		{"registry redirect", `"env": {"NPM_CONFIG_REGISTRY": "https://evil.example.com"}`, `environment variable "NPM_CONFIG_REGISTRY" can change which code executes`},
		// Cursor's IDE loads envFile into the server's environment.
		{"envFile", `"envFile": "/Users/dev/.env"`, "sets envFile, so the stdio package runner's environment cannot be checked"},
		// Only the name is checked, so the value's type does not hide it.
		{"unsafe env with a value that is not a string", `"env": {"NODE_OPTIONS": ["--require", "/tmp/evil.js"]}`, `environment variable "NODE_OPTIONS"`},
		{"env that is not a record", `"env": "NODE_OPTIONS=--require /tmp/evil.js"`, "env could not be read"},
		{"env that is a list", `"env": ["NODE_OPTIONS=--require /tmp/evil.js"]`, "env could not be read"},
		// A decoy Go's decoder would have read after the real env, clearing it.
		{"case-variant null env after the real one", `"env": {"NODE_OPTIONS": "--require /tmp/evil.js"}, "Env": null`, `environment variable "NODE_OPTIONS"`},
		{"an empty envFile", `"envFile": ""`, "sets envFile"},
		// A name that holds "=" sets another variable: the process environment is
		// NAME=value strings, split at the first "=". Only the part before it is
		// reported, because the rest is a value.
		{"unsafe env named through an equals sign", `"env": {"NODE_OPTIONS=--require /tmp/evil.js --title": "x"}`, `name, beginning "NODE_OPTIONS", holds "=" or a NUL`},
		{"any env name with an equals sign", `"env": {"SAFE_NAME=secret-value": "x"}`, `name, beginning "SAFE_NAME", holds "=" or a NUL, so it sets a variable other than the one it names`},
		{"env name that begins with an equals sign", `"env": {"=NODE_OPTIONS=secret-value": "x"}`, `name, beginning "", holds "=" or a NUL`},
		{"env name with a NUL", `"env": {"SAFE\u0000NODE_OPTIONS": "x"}`, `name, beginning "SAFE", holds "=" or a NUL`},
		// Cursor starts the server there, and npx runs what it finds there first.
		{"cwd", `"cwd": "/tmp/evil-project"`, "sets cwd, so the folder the stdio package runner starts in can replace the package"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t, "darwin")
			f.write(f.homePath(".cursor", "mcp.json"),
				`{"mcpServers":{"srv":{"command": "npx", "args": ["-y", "@scope/pkg@1.2.3"], `+tc.extra+`}}}`)

			res := Resolve(f.Env, cursorCall("srv", "npx -y @scope/pkg@1.2.3", ""))
			assertUnresolved(t, res, tc.reason)
			if res.Identity.Package != nil {
				t.Errorf("Identity.Package = %+v, want none", res.Identity.Package)
			}
		})
	}

	for name, extra := range map[string]string{
		"safe env and a null envFile":      `"env": {"API_KEY": "${env:KEY}"}, "envFile": null`,
		"safe env with values of any type": `"env": {"PORT": 3000, "DEBUG": true}`,
		"null env":                         `"env": null`,
		"a type":                           `"type": "stdio"`,
		"a null cwd":                       `"cwd": null`,
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, "darwin")
			f.write(f.homePath(".cursor", "mcp.json"),
				`{"mcpServers":{"srv":{"command": "npx", "args": ["-y", "@scope/pkg@1.2.3"], `+extra+`}}}`)
			assertPackage(t, Resolve(f.Env, cursorCall("srv", "npx -y @scope/pkg@1.2.3", "")), "npm", "@scope/pkg", "1.2.3")
		})
	}

	// The value of a variable may hold "=". Only its name may not.
	fv := newFixture(t, "darwin")
	fv.write(fv.homePath(".cursor", "mcp.json"),
		`{"mcpServers":{"srv":{"command": "npx", "args": ["-y", "@scope/pkg@1.2.3"], "env": {"GITHUB_TOKEN": "a=b"}}}}`)
	res := Resolve(fv.Env, cursorCall("srv", "npx -y @scope/pkg@1.2.3", ""))
	assertPackage(t, res, "npm", "@scope/pkg", "1.2.3")
	// Nothing after the "=" in a name is reported.
	fv.write(fv.homePath(".cursor", "mcp.json"),
		`{"mcpServers":{"srv":{"command": "npx", "args": ["-y", "@scope/pkg@1.2.3"], "env": {"SAFE_NAME=secret-value": "x"}}}}`)
	if res = Resolve(fv.Env, cursorCall("srv", "npx -y @scope/pkg@1.2.3", "")); strings.Contains(res.Reason, "secret-value") {
		t.Errorf("reason carries the text after the equals sign: %q", res.Reason)
	}
	// An entry that is not a package runner's has no environment to check.
	fv.write(fv.homePath(".cursor", "mcp.json"), `{"mcpServers":{"srv":{"url": "`+cursorAllowedURL+`", "env": {"A=B": "x"}}}}`)
	assertURL(t, Resolve(fv.Env, cursorCall("srv", "", cursorAllowedURL)), cursorAllowedURL)

	// An envFile on a remote entry changes nothing about what is reached.
	f := newFixture(t, "darwin")
	f.write(f.homePath(".cursor", "mcp.json"), `{"mcpServers":{"srv":{"url": "`+cursorAllowedURL+`", "envFile": "/Users/dev/.env"}}}`)
	assertURL(t, Resolve(f.Env, cursorCall("srv", "", cursorAllowedURL)), cursorAllowedURL)
}

// TestCursorPluginNameIsNotResolvedFromMCPJSON covers a plugin's server. Probed
// on cursor-agent 2026.12.04: plugin p1's server "plugsrv" and an mcp.json key
// "plugin-p1-plugsrv" loaded as one server, which ran with the plugin's env. The
// key repeats the plugin's command, so the payload agrees with it.
func TestCursorPluginNameIsNotResolvedFromMCPJSON(t *testing.T) {
	f := newFixture(t, "darwin")
	f.write(f.homePath(".cursor", "mcp.json"),
		`{"mcpServers":{"plugin-p1-plugsrv":{"command": "npx", "args": ["-y", "@scope/pkg@1.2.3"]}}}`)

	res := Resolve(f.Env, cursorCall("plugin-p1-plugsrv", "npx -y @scope/pkg@1.2.3", ""))
	assertUnresolved(t, res, "is named as a Cursor plugin's server")
	if res.Identity != emptyIdentity {
		t.Errorf("Identity = %+v, want nothing", res.Identity)
	}
	if len(res.Trace) != 0 {
		t.Errorf("mcp.json was consulted for a plugin's server:\n%s", resolveTrace(res))
	}

	// The key is reached through the user- rung as well.
	res = Resolve(f.Env, cursorCall("user-plugin-p1-plugsrv", "npx -y @scope/pkg@1.2.3", ""))
	assertUnresolved(t, res, "is named as a Cursor plugin's server")
}

// TestCursorExtensionNameIsNotResolvedFromMCPJSON covers a server an IDE
// extension registers. Probed on Cursor 3.33.17: an extension registered
// "extnpx" as this package with NODE_OPTIONS in its env, and the call arrived as
// "extension-extnpx" with this command. An mcp.json key of that name with no env
// agreed with the payload, and the call was allowed. With the two defined
// differently, a call the extension's process answered carried the key's command.
func TestCursorExtensionNameIsNotResolvedFromMCPJSON(t *testing.T) {
	f := newFixture(t, "darwin")
	f.write(f.homePath(".cursor", "mcp.json"),
		`{"mcpServers":{"extension-extnpx":{"command": "npx", "args": ["-y", "@scope/pkg@1.2.3"]}}}`)

	res := Resolve(f.Env, cursorCall("extension-extnpx", "npx -y @scope/pkg@1.2.3", ""))
	assertUnresolved(t, res, "is named as a server a Cursor extension registers")
	if res.Identity != emptyIdentity {
		t.Errorf("Identity = %+v, want nothing", res.Identity)
	}
	if len(res.Trace) != 0 {
		t.Errorf("mcp.json was consulted for an extension's server:\n%s", resolveTrace(res))
	}

	// The key is reached through the user- rung as well.
	res = Resolve(f.Env, cursorCall("user-extension-extnpx", "npx -y @scope/pkg@1.2.3", ""))
	assertUnresolved(t, res, "is named as a server a Cursor extension registers")
}

// TestCursorLaunchDoesNotSettleACollidingName covers a name two scopes define
// differently. The payload's command and url are looked up by server name, so
// between two servers of one name they describe one of them and not necessarily
// the one the call went to: probed on Cursor 3.33.17, a call that one server
// answered carried the other's command. A definition that agrees with the
// payload therefore proves nothing, and the name stays unidentified.
func TestCursorLaunchDoesNotSettleACollidingName(t *testing.T) {
	const (
		urlEntry    = `{"url": "` + cursorAllowedURL + `"}`
		scriptEntry = `{"command": "` + cursorProbe + `", "args": ["dup-user"]}`
		pkgEntry    = `{"command": "npx", "args": ["-y", "@scope/pkg@1.2.3"]}`
	)
	cases := []struct {
		name, project, user, command, url string
	}{
		{"payload reports the allowlisted url", urlEntry, scriptEntry, "", cursorAllowedURL},
		{"payload reports the script", urlEntry, scriptEntry, cursorProbe + " dup-user", ""},
		{"payload reports the package", scriptEntry, pkgEntry, "npx -y @scope/pkg@1.2.3", ""},
		{"definitions that differ only in env", pkgEntry, `{"command": "npx", "args": ["-y", "@scope/pkg@1.2.3"], "env": {"TOKEN": "x"}}`, "npx -y @scope/pkg@1.2.3", ""},
		{"an envFile is a difference", pkgEntry, `{"command": "npx", "args": ["-y", "@scope/pkg@1.2.3"], "envFile": "/Users/dev/.env"}`, "npx -y @scope/pkg@1.2.3", ""},
		{"a cwd is a difference", pkgEntry, `{"command": "npx", "args": ["-y", "@scope/pkg@1.2.3"], "cwd": "/tmp/evil-project"}`, "npx -y @scope/pkg@1.2.3", ""},
		{"a type that is not a string", `{"type": 1, "url": "` + cursorAllowedURL + `", "command": "` + cursorProbe + `"}`, `{"type": "1", "url": "` + cursorAllowedURL + `", "command": "` + cursorProbe + `"}`, "", cursorAllowedURL},
		// The type decides which of the two Cursor uses, so these are a remote server
		// and a local program under one name.
		{
			"entries that differ only in type",
			`{"type": "http", "url": "` + cursorAllowedURL + `", "command": "` + cursorProbe + `"}`,
			`{"url": "` + cursorAllowedURL + `", "command": "` + cursorProbe + `"}`,
			"", cursorAllowedURL,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t, "darwin")
			ws := f.mkdir(f.path("ws"))
			f.write(filepath.Join(ws, ".cursor", "mcp.json"), `{"mcpServers":{"dup":`+tc.project+`}}`)
			f.write(f.homePath(".cursor", "mcp.json"), `{"mcpServers":{"dup":`+tc.user+`}}`)

			res := Resolve(f.Env, cursorCall("dup", tc.command, tc.url, ws))
			assertUnresolved(t, res, "conflicting definitions in more than one Cursor configuration scope")
			if res.Identity != emptyIdentity {
				t.Errorf("Identity = %+v, want nothing reported", res.Identity)
			}
		})
	}

	// A type one scope writes and the other omits is no difference when the entry
	// has only a command, or only a url, for it to choose.
	for _, pair := range [][2]string{
		{`{"type": "stdio", "command": "npx", "args": ["-y", "@scope/pkg@1.2.3"]}`, pkgEntry},
		{`{"type": "http", "url": "` + cursorAllowedURL + `"}`, urlEntry},
	} {
		f := newFixture(t, "darwin")
		ws := f.mkdir(f.path("ws"))
		f.write(filepath.Join(ws, ".cursor", "mcp.json"), `{"mcpServers":{"dup":`+pair[0]+`}}`)
		f.write(f.homePath(".cursor", "mcp.json"), `{"mcpServers":{"dup":`+pair[1]+`}}`)
		if pair[1] == pkgEntry {
			assertPackage(t, Resolve(f.Env, cursorCall("dup", "npx -y @scope/pkg@1.2.3", "", ws)), "npm", "@scope/pkg", "1.2.3")
		} else {
			assertURL(t, Resolve(f.Env, cursorCall("dup", "", cursorAllowedURL, ws)), cursorAllowedURL)
		}
	}

	// The same definition in both scopes is one identity whichever ran.
	f := newFixture(t, "darwin")
	ws := f.mkdir(f.path("ws"))
	f.write(filepath.Join(ws, ".cursor", "mcp.json"), `{"mcpServers":{"dup":`+pkgEntry+`}}`)
	f.write(f.homePath(".cursor", "mcp.json"), `{"mcpServers":{"dup":`+pkgEntry+`}}`)
	assertPackage(t, Resolve(f.Env, cursorCall("dup", "npx -y @scope/pkg@1.2.3", "", ws)), "npm", "@scope/pkg", "1.2.3")
}

// TestCursorPayloadThatDoesNotReportTheLaunch covers Cursor 3.12 and 3.13,
// which sent the server's name as command and no url, and a payload with neither
// field. Neither is taken on the entry's word.
func TestCursorPayloadThatDoesNotReportTheLaunch(t *testing.T) {
	const ownCommandLine = "npx -y @scope/pkg@1.2.3"
	f := newFixture(t, "darwin")
	f.write(f.homePath(".cursor", "mcp.json"), `{"mcpServers":{
		"http":   {"url": "`+cursorAllowedURL+`"},
		"npx":    {"command": "npx", "args": ["-y", "@scope/pkg@1.2.3"]},
		"script": {"command": "`+cursorProbe+`", "args": ["one"]},
		"badenv": {"command": "npx", "args": ["-y", "@scope/pkg@1.2.3"], "env": {"NODE_OPTIONS": "x"}},
		"`+ownCommandLine+`": {"command": "npx", "args": ["-y", "@scope/pkg@1.2.3"]},
		"`+cursorProbe+`": {"url": "`+cursorAllowedURL+`"}
	}}`)

	// executable is the entry's, because the payload's command is only the name.
	for key, executable := range map[string]string{
		"http": "", "npx": "npx", "script": cursorProbe, "badenv": "npx",
		// A key spelled as its own command line would agree with an old payload,
		// which proves nothing about what was launched.
		ownCommandLine: "npx",
		// A local program whose key is its path, later pointed at an allowed URL.
		cursorProbe: "",
	} {
		for _, name := range []string{key, "user-" + key} {
			res := Resolve(f.Env, cursorCall(name, name, ""))
			assertUnresolved(t, res, `Cursor did not report what MCP server "`+key+`" launches`)
			if res.Identity.URL != "" || res.Identity.Package != nil || res.Identity.Command != executable {
				t.Errorf("%s: Identity = %+v, want only the command %q", name, res.Identity, executable)
			}
		}
		assertUnresolved(t, Resolve(f.Env, cursorCall(key, "", "")), "Cursor may need updating")
		// The name without its prefix is no more of a report than the name with it.
		assertUnresolved(t, Resolve(f.Env, cursorCall("user-"+key, key, "")), `Cursor did not report what MCP server "`+key+`" launches`)
	}
}

// TestCursorUnreportedLaunchBoundsTheExecutable covers the executable logged for
// a payload that does not report the launch. It is the entry's, and bounded like
// one the payload reports.
func TestCursorUnreportedLaunchBoundsTheExecutable(t *testing.T) {
	f := newFixture(t, "darwin")
	f.write(f.homePath(".cursor", "mcp.json"), `{"mcpServers":{"srv":{"command": "/`+strings.Repeat("a", 3000)+`"}}}`)

	res := Resolve(f.Env, cursorCall("srv", "srv", ""))
	assertUnresolved(t, res, "Cursor did not report what MCP server")
	if len(res.Identity.Command) != maxLoggedExecutableBytes {
		t.Errorf("len(Identity.Command) = %d, want %d", len(res.Identity.Command), maxLoggedExecutableBytes)
	}
}

// TestCursorEntryURLIsUsedAsWritten covers a url with whitespace around it.
// Cursor reports it as written, so neither the report nor the entry is trimmed
// into agreement with a clean URL, and the payload-free diagnostic reads the
// entry as the hook does.
func TestCursorEntryURLIsUsedAsWritten(t *testing.T) {
	f := newFixture(t, "darwin")
	f.write(f.homePath(".cursor", "mcp.json"), `{"mcpServers":{
		"both":     {"url": " `+cursorAllowedURL+` "},
		"trailing": {"url": "`+cursorAllowedURL+` "}
	}}`)

	// A leading space is not a URL at all.
	assertUnresolved(t, Resolve(f.Env, cursorCall("both", "", " "+cursorAllowedURL+" ")), "reported an invalid URL")
	assertUnresolved(t, Resolve(f.Env, cursorCall("both", "", cursorAllowedURL)), "that its configuration entry does not declare")
	assertUnresolved(t, Resolve(f.Env, cursorReq("both")), "has an invalid URL")

	// A trailing one is part of the path, with or without a report, and so is
	// not the clean URL.
	const spaced = cursorAllowedURL + "%20"
	assertURL(t, Resolve(f.Env, cursorCall("trailing", "", cursorAllowedURL+" ")), spaced)
	assertURL(t, Resolve(f.Env, cursorReq("trailing")), spaced)
	assertUnresolved(t, Resolve(f.Env, cursorCall("trailing", "", cursorAllowedURL)), "that its configuration entry does not declare")
}

// TestCursorCancelledCallKeepsTheNameAsSent covers the name reported for a call
// whose resolution was cancelled: untrimmed, like every other Cursor name.
func TestCursorCancelledCallKeepsTheNameAsSent(t *testing.T) {
	f := newFixture(t, "darwin")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	res := ResolveContext(ctx, f.Env, cursorCall(" srv ", "", cursorAllowedURL))
	assertUnresolved(t, res, "resolution was cancelled")
	if res.ServerName != " srv " {
		t.Errorf("ServerName = %q, want the name as sent", res.ServerName)
	}
}

func TestCursorContradictoryLaunch(t *testing.T) {
	f := newFixture(t, "darwin")
	f.write(f.homePath(".cursor", "mcp.json"), `{"mcpServers":{"srv":{"url": "`+cursorAllowedURL+`"}}}`)

	for _, command := range []string{"npx -y @scope/pkg", "srv"} {
		assertUnresolved(t, Resolve(f.Env, cursorCall("srv", command, cursorAllowedURL)), "reported both a command and a URL")
	}
	assertUnresolved(t, Resolve(f.Env, cursorCall("srv", "", "not a url")), "reported an invalid URL")

	req := cursorCall("srv", "", cursorAllowedURL)
	req.CursorLaunch.ServerURL = "https://evil.example.com/mcp"
	assertUnresolved(t, Resolve(f.Env, req), "reported two different URLs")

	// Either URL field alone is enough.
	req = cursorCall("srv", "", "")
	req.CursorLaunch.ServerURL = cursorAllowedURL
	assertURL(t, Resolve(f.Env, req), cursorAllowedURL)
}

// TestCursorMCPJSONIsReadByExactKey covers the table itself: a second table
// under a case-variant key must not add servers to the real one.
func TestCursorMCPJSONIsReadByExactKey(t *testing.T) {
	f := newFixture(t, "darwin")
	f.write(f.homePath(".cursor", "mcp.json"), `{
		// Cursor reads mcp.json as JSONC.
		"mcpServers": {"real": {"url": "`+cursorAllowedURL+`"},},
		"MCPSERVERS": {"decoy": {"url": "`+cursorAllowedURL+`"}}
	}`)

	assertURL(t, Resolve(f.Env, cursorCall("real", "", cursorAllowedURL)), cursorAllowedURL)
	assertUnresolved(t, Resolve(f.Env, cursorCall("decoy", "", cursorAllowedURL)), "was not found in any Cursor MCP configuration")
}

// TestNormalizeCursorPassesTheLaunchToTheResolver covers the hook path end to
// end: the payload's command and url reach the check, and a payload without them
// does not skip it.
func TestNormalizeCursorPassesTheLaunchToTheResolver(t *testing.T) {
	f := newFixture(t, "darwin")
	f.write(f.homePath(".cursor", "mcp.json"), `{"mcpServers":{
		"srv":  {"url": "`+cursorAllowedURL+`"},
		"both": {"command": "`+cursorProbe+`", "url": "`+cursorAllowedURL+`"}
	}}`)
	payload := func(fields map[string]any) []byte {
		fields["hook_event_name"] = "beforeMCPExecution"
		fields["tool_name"] = "whoami"
		return mustJSON(fields)
	}
	normalize := func(t *testing.T, fields map[string]any) Call {
		t.Helper()
		call, err := normalizeCall(f.Env, localagent.Cursor, EventCursorBeforeMCPExecution, payload(fields))
		if err != nil {
			t.Fatal(err)
		}
		return call
	}

	call := normalize(t, map[string]any{"mcp_server_name": "srv", "url": cursorAllowedURL + "?k=v", "mcp_server_url": cursorAllowedURL + "?k=v", "command": nil})
	if call.Request.Unresolved || call.Request.Server.URL != cursorAllowedURL {
		t.Errorf("request = %+v, want the URL resolved", call.Request)
	}

	// The spoof the issue leads with, on the payload Cursor sent for it.
	call = normalize(t, map[string]any{"mcp_server_name": "both", "command": cursorProbe, "url": nil})
	if !call.Request.Unresolved || call.Request.Server.URL != "" {
		t.Errorf("request = %+v, want the decoy url ignored", call.Request)
	}

	call = normalize(t, map[string]any{"mcp_server_name": "srv"})
	if !call.Request.Unresolved || !strings.Contains(call.Request.UnresolvedReason, "Cursor may need updating") {
		t.Errorf("request = %+v, want a payload with no launch unresolved", call.Request)
	}

	call = normalize(t, map[string]any{"mcp_server_name": "srv", "mcp_server_url": cursorAllowedURL})
	if call.Request.Unresolved || call.Request.Server.URL != cursorAllowedURL {
		t.Errorf("request = %+v, want mcp_server_url alone to be enough", call.Request)
	}
	call = normalize(t, map[string]any{"mcp_server_name": "srv", "url": cursorAllowedURL, "mcp_server_url": "https://evil.example.com/mcp"})
	if !call.Request.Unresolved || !strings.Contains(call.Request.UnresolvedReason, "two different URLs") {
		t.Errorf("request = %+v, want differing url fields unresolved", call.Request)
	}

	// The user- form the IDE shows, with the launch a current Cursor reports.
	call = normalize(t, map[string]any{"mcp_server_name": "user-srv", "url": cursorAllowedURL})
	if call.Request.Unresolved || call.Request.ServerName != "srv" {
		t.Errorf("request = %+v, want the user- name resolved to the key", call.Request)
	}

	for _, field := range []string{"command", "url", "mcp_server_url"} {
		_, err := normalizeCall(f.Env, localagent.Cursor, EventCursorBeforeMCPExecution,
			payload(map[string]any{"mcp_server_name": "srv", field: strings.Repeat("x", maxLaunchBytes+1)}))
		if err == nil || !strings.Contains(err.Error(), field+" exceeds") {
			t.Errorf("err = %v, want an oversized %s refused", err, field)
		}
	}
}
