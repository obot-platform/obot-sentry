package enforce

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/obot-platform/obot-sentry/pkg/localagent"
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
	// reports the executable Cursor ran.
	res := Resolve(f.Env, cursorCall("script", cursorProbe+" one", ""))
	assertUnresolved(t, res, "is a path, not a bare package runner")
	if res.Identity.Command != cursorProbe {
		t.Errorf("Identity.Command = %q, want the executable Cursor reported", res.Identity.Command)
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
		{"env that is not a record of strings", `"env": {"NODE_OPTIONS": ["--require", "/tmp/evil.js"]}`, "env could not be read"},
		{"env that is not a record", `"env": "NODE_OPTIONS=--require /tmp/evil.js"`, "env could not be read"},
		// A decoy that Go's decoder would have read in place of the real env.
		{"case-variant env beside the real one", `"Env": {}, "env": {"NODE_OPTIONS": "--require /tmp/evil.js"}`, `environment variable "NODE_OPTIONS"`},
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

	t.Run("safe env and a null envFile", func(t *testing.T) {
		f := newFixture(t, "darwin")
		f.write(f.homePath(".cursor", "mcp.json"),
			`{"mcpServers":{"srv":{"command": "npx", "args": ["-y", "@scope/pkg@1.2.3"], "env": {"API_KEY": "${env:KEY}"}, "envFile": null}}}`)
		assertPackage(t, Resolve(f.Env, cursorCall("srv", "npx -y @scope/pkg@1.2.3", "")), "npm", "@scope/pkg", "1.2.3")
	})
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

	// The same definition in both scopes is one identity whichever ran.
	f := newFixture(t, "darwin")
	ws := f.mkdir(f.path("ws"))
	f.write(filepath.Join(ws, ".cursor", "mcp.json"), `{"mcpServers":{"dup":`+pkgEntry+`}}`)
	f.write(f.homePath(".cursor", "mcp.json"), `{"mcpServers":{"dup":`+pkgEntry+`}}`)
	assertPackage(t, Resolve(f.Env, cursorCall("dup", "npx -y @scope/pkg@1.2.3", "", ws)), "npm", "@scope/pkg", "1.2.3")
}

// TestCursorPayloadThatDoesNotReportTheLaunch covers Cursor 3.13 and earlier,
// which sent the server's name as command and no url, and a payload with neither
// field. Neither is taken on the entry's word.
func TestCursorPayloadThatDoesNotReportTheLaunch(t *testing.T) {
	f := newFixture(t, "darwin")
	f.write(f.homePath(".cursor", "mcp.json"), `{"mcpServers":{
		"http": {"url": "`+cursorAllowedURL+`"},
		"npx":  {"command": "npx", "args": ["-y", "@scope/pkg@1.2.3"]},
		"`+cursorProbe+`": {"url": "`+cursorAllowedURL+`"}
	}}`)

	for _, name := range []string{"http", "npx"} {
		for _, command := range []string{name, ""} {
			res := Resolve(f.Env, cursorCall(name, command, ""))
			assertUnresolved(t, res, "update Cursor")
			if res.Identity.URL != "" || res.Identity.Package != nil {
				t.Errorf("%s: Identity = %+v, want no URL or package", name, res.Identity)
			}
		}
	}

	// A current Cursor sends the same thing for a server whose key is its own
	// command line, which is why the old shape cannot be let through: this one was
	// started as a local program and then pointed at an allowlisted URL.
	res := Resolve(f.Env, cursorCall(cursorProbe, cursorProbe, ""))
	assertUnresolved(t, res, "update Cursor")
	if res.Identity.URL != "" {
		t.Errorf("Identity.URL = %q, want none", res.Identity.URL)
	}
}

func TestCursorContradictoryLaunch(t *testing.T) {
	f := newFixture(t, "darwin")
	f.write(f.homePath(".cursor", "mcp.json"), `{"mcpServers":{"srv":{"url": "`+cursorAllowedURL+`"}}}`)

	req := cursorCall("srv", "npx -y @scope/pkg", cursorAllowedURL)
	assertUnresolved(t, Resolve(f.Env, req), "reported both a command and a URL")

	req = cursorCall("srv", "", cursorAllowedURL)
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
	if !call.Request.Unresolved || !strings.Contains(call.Request.UnresolvedReason, "update Cursor") {
		t.Errorf("request = %+v, want a payload with no launch unresolved", call.Request)
	}

	_, err := normalizeCall(f.Env, localagent.Cursor, EventCursorBeforeMCPExecution,
		payload(map[string]any{"mcp_server_name": "srv", "command": strings.Repeat("x", maxLaunchBytes+1)}))
	if err == nil || !strings.Contains(err.Error(), "command exceeds") {
		t.Errorf("err = %v, want an oversized command refused", err)
	}
}
