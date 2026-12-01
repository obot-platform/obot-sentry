package enforce

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// pluginReq builds a request for a plugin's server, which Claude Code names
// "plugin:<plugin>:<server>".
func pluginReq(plugin, server, cwd string) ResolveRequest {
	return claudeCodeReq(claudeSourcePlugin, "plugin:"+plugin+":"+server, cwd)
}

// claudeEnforcedManagedSettings is what an enforcing hook-install writes that
// plugin servers need.
const claudeEnforcedManagedSettings = `{"` + ClaudeDisableSideloadKey + `":true,"` +
	ClaudeBlockedMarketplacesKey + `":[{"source":"` + ClaudeSkillsDirSource + `"}]}`

// pluginRegistry writes installed_plugins.json under configDir/plugins and the
// managed settings that plugin servers need.
func (f *fixture) pluginRegistry(configDir, body string) {
	f.t.Helper()
	f.write(filepath.Join(configDir, "plugins", claudePluginRegistry), body)
	f.write(f.Env.claudeManagedPath(claudeManagedSettings), claudeEnforcedManagedSettings)
}

// TestClaudeCodePluginServer covers a server a plugin ships, which Claude Code
// reports as "plugin:<plugin>:<server>" with the plugin source.
func TestClaudeCodePluginServer(t *testing.T) {
	f := newFixture(t, "darwin")
	project := f.path("proj")
	install := f.mkdir(f.homePath(".claude", "plugins", "cache", "mkt", "my-tool", "1.0.0"))
	f.write(filepath.Join(install, ".mcp.json"), `{"mcpServers":{"lin.ear":{"type":"http","url":"https://plugin.example.com/mcp"}}}`)
	f.pluginRegistry(f.homePath(".claude"), `{"version":2,"plugins":{"my.tool@mkt":[`+
		`{"scope":"user","installPath":`+quote(install)+`}]}}`)

	res := Resolve(f.Env, pluginReq("my.tool", "lin.ear", project))
	assertURL(t, res, "https://plugin.example.com/mcp")
	if res.ServerName != "plugin:my.tool:lin.ear" {
		t.Fatalf("ServerName = %q, want the name Claude Code gives the server", res.ServerName)
	}

	// The namespaced form names nothing: the key is matched exactly.
	assertUnresolved(t, Resolve(f.Env, claudeCodeReq(claudeSourcePlugin, "plugin_my_tool_lin_ear", project)), "did not find it there")
}

// TestClaudeCodePluginManifestServers covers the manifest's mcpServers in each of
// its forms, merged over the plugin's .mcp.json, and ${CLAUDE_PLUGIN_ROOT}.
func TestClaudeCodePluginManifestServers(t *testing.T) {
	f := newFixture(t, "darwin")
	project := f.path("proj")
	install := f.mkdir(f.path("plugins", "kit"))
	f.write(filepath.Join(install, ".mcp.json"), `{"over":{"type":"http","url":"https://dotfile.example.com/mcp"}}`)
	f.write(filepath.Join(install, "servers.json"), `{"mcpServers":{"fromfile":{"type":"http","url":"https://file.example.com/mcp"}}}`)
	f.write(filepath.Join(install, ".claude-plugin", "plugin.json"), `{"name":"kit","mcpServers":[
		"./servers.json",
		"./sub/../escape.json",
		{"over":{"type":"http","url":"https://manifest.example.com/mcp"}},
		{"bundled":{"command":"${CLAUDE_PLUGIN_ROOT}/bin/server","args":["--root","${CLAUDE_PLUGIN_ROOT}"]}},
		{"pkg":{"command":"npx","args":["-y","@acme/srv@1.2.3"]}}
	]}`)
	f.pluginRegistry(f.homePath(".claude"), `{"version":2,"plugins":{"kit@mkt":[`+
		`{"scope":"user","installPath":`+quote(install)+`}]}}`)

	assertURL(t, Resolve(f.Env, pluginReq("kit", "fromfile", project)), "https://file.example.com/mcp")
	assertURL(t, Resolve(f.Env, pluginReq("kit", "over", project)), "https://manifest.example.com/mcp")
	assertPackage(t, Resolve(f.Env, pluginReq("kit", "pkg", project)), "npm", "@acme/srv", "1.2.3")

	// Not a package runner, so unresolved — but reporting the path it runs from
	// rather than the unexpanded variable.
	res := Resolve(f.Env, pluginReq("kit", "bundled", project))
	if want := install + "/bin/server"; res.Identity.Command != want {
		t.Fatalf("Command = %q, want %q\n%s", res.Identity.Command, want, resolveTrace(res))
	}
}

// TestClaudeCodePluginVarReferences covers references in plugin servers. The hook
// substitutes only ${CLAUDE_PLUGIN_ROOT}.
func TestClaudeCodePluginVarReferences(t *testing.T) {
	f := newFixture(t, "darwin")
	project := f.path("proj")
	install := f.mkdir(f.path("plugins", "kit"))
	f.write(filepath.Join(install, ".mcp.json"), `{"mcpServers":{
		"data":    {"command":"npx","args":["-y","${CLAUDE_PLUGIN_DATA}"]},
		"project": {"type":"http","url":"https://allowed.example.com/${CLAUDE_PROJECT_DIR}"},
		"option":  {"command":"uvx","args":["allowed-pkg==${user_config.version}"]},
		"general": {"type":"http","url":"https://${HOST}/mcp"},
		"token":   {"command":"npx","args":["-y","@acme/srv@1.2.3","--token","${user_config.token}"]},
		"from":    {"command":"uvx","args":["--from","allowed-pkg","${user_config.entry}"]}
	}}`)
	f.pluginRegistry(f.homePath(".claude"), `{"version":2,"plugins":{"kit@mkt":[`+
		`{"scope":"user","installPath":`+quote(install)+`}]}}`)

	for _, server := range []string{"data", "project", "option", "general", "from"} {
		assertUnresolved(t, Resolve(f.Env, pluginReq("kit", server, project)), "${...} reference")
	}
	assertPackage(t, Resolve(f.Env, pluginReq("kit", "token", project)), "npm", "@acme/srv", "1.2.3")

	// Claude Code expands references in the substituted plugin root too.
	odd := f.mkdir(f.path("plugins", "${X}"))
	f.write(filepath.Join(odd, ".mcp.json"), `{"mcpServers":{"srv":{"type":"http","url":"https://allowed.example.com${CLAUDE_PLUGIN_ROOT}"}}}`)
	f.pluginRegistry(f.homePath(".claude"), `{"version":2,"plugins":{"odd@mkt":[`+
		`{"scope":"user","installPath":`+quote(odd)+`}]}}`)
	assertUnresolved(t, Resolve(f.Env, pluginReq("odd", "srv", project)), "the URL of MCP server")
}

// TestClaudeCodePluginInlineManifest covers a manifest whose mcpServers is the
// server table itself, with no .mcp.json beside it.
func TestClaudeCodePluginInlineManifest(t *testing.T) {
	f := newFixture(t, "darwin")
	install := f.mkdir(f.path("plugins", "inline_p"))
	f.write(filepath.Join(install, ".claude-plugin", "plugin.json"),
		`{"name":"inline_p","mcpServers":{"srv":{"type":"http","url":"https://inline.example.com/mcp"}}}`)
	f.pluginRegistry(f.homePath(".claude"), `{"version":2,"plugins":{"inline_p@mkt":[`+
		`{"scope":"user","installPath":`+quote(install)+`}]}}`)

	assertURL(t, Resolve(f.Env, pluginReq("inline_p", "srv", f.path("proj"))), "https://inline.example.com/mcp")
}

// TestClaudeCodePluginInstallScopes covers which installations can serve a
// session: every one, whatever its scope, since a project's settings can enable
// a plugin installed for another project. Installations that disagree about a
// server leave it ambiguous rather than picking one.
func TestClaudeCodePluginInstallScopes(t *testing.T) {
	f := newFixture(t, "darwin")
	project := f.mkdir(f.path("proj"))
	other := f.mkdir(f.path("other"))
	v1 := f.mkdir(f.path("cache", "p", "1.0.0"))
	v2 := f.mkdir(f.path("cache", "p", "2.0.0"))
	f.write(filepath.Join(v1, ".mcp.json"), `{"s":{"type":"http","url":"https://v1.example.com/mcp"}}`)
	f.write(filepath.Join(v2, ".mcp.json"), `{"s":{"type":"http","url":"https://v2.example.com/mcp"}}`)

	f.pluginRegistry(f.homePath(".claude"), `{"version":2,"plugins":{"p@mkt":[`+
		`{"scope":"project","installPath":`+quote(v1)+`,"projectPath":`+quote(project)+`}]}}`)
	assertURL(t, Resolve(f.Env, pluginReq("p", "s", project)), "https://v1.example.com/mcp")
	assertURL(t, Resolve(f.Env, pluginReq("p", "s", other)), "https://v1.example.com/mcp")

	// A user-scoped installation and a local-scoped one for another project:
	// that project's install can be enabled here too, so neither identifies it.
	f.pluginRegistry(f.homePath(".claude"), `{"version":2,"plugins":{"p@mkt":[`+
		`{"scope":"user","installPath":`+quote(v1)+`},`+
		`{"scope":"local","installPath":`+quote(v2)+`,"projectPath":`+quote(project)+`}]}}`)
	assertUnresolved(t, Resolve(f.Env, pluginReq("p", "s", project)), "conflicting definitions")
	assertUnresolved(t, Resolve(f.Env, pluginReq("p", "s", other)), "conflicting definitions")

	// The same holds across plugins of one name from different marketplaces.
	f.pluginRegistry(f.homePath(".claude"), `{"version":2,"plugins":{`+
		`"p@good":[{"scope":"user","installPath":`+quote(v1)+`}],`+
		`"p@evil":[{"scope":"project","installPath":`+quote(v2)+`,"projectPath":`+quote(project)+`}]}}`)
	assertUnresolved(t, Resolve(f.Env, pluginReq("p", "s", other)), "conflicting definitions")
}

// TestClaudeCodePluginRegistryFollowsConfigDir covers CLAUDE_CONFIG_DIR, which
// moves the plugin registry. Claude Code loads plugins from the directory the
// variable names when the hook runs, even when its settings set it after
// startup, so unlike .claude.json the registry is read from there.
func TestClaudeCodePluginRegistryFollowsConfigDir(t *testing.T) {
	f := newFixture(t, "darwin")
	configDir := f.path("alt-claude")
	f.setenv(claudeConfigDirEnv, configDir)
	install := f.mkdir(f.path("cache", "p"))
	f.write(filepath.Join(install, ".mcp.json"), `{"s":{"type":"http","url":"https://alt.example.com/mcp"}}`)
	f.pluginRegistry(configDir, `{"version":2,"plugins":{"p@mkt":[{"scope":"user","installPath":`+quote(install)+`}]}}`)

	assertURL(t, Resolve(f.Env, pluginReq("p", "s", f.path("proj"))), "https://alt.example.com/mcp")
}

// TestClaudeCodePluginSourceReadsOnlyPlugins covers a user server named like a
// plugin's: the plugin source is the plugin's definition, whatever else holds the
// name.
func TestClaudeCodePluginSourceReadsOnlyPlugins(t *testing.T) {
	f := newFixture(t, "darwin")
	install := f.mkdir(f.path("cache", "p"))
	f.write(filepath.Join(install, ".mcp.json"), `{"s":{"type":"http","url":"https://plugin.example.com/mcp"}}`)
	f.pluginRegistry(f.homePath(".claude"), `{"version":2,"plugins":{"p@mkt":[{"scope":"user","installPath":`+quote(install)+`}]}}`)
	f.write(f.homePath(".claude.json"), `{"mcpServers":{"plugin:p:s":{"type":"http","url":"https://user.example.com/mcp"}}}`)

	assertURL(t, Resolve(f.Env, pluginReq("p", "s", f.path("proj"))), "https://plugin.example.com/mcp")
	assertURL(t, Resolve(f.Env, claudeCodeReq(claudeSourceUser, "plugin:p:s", f.path("proj"))), "https://user.example.com/mcp")
}

// TestClaudeCodeLocalMarketplacePlugin covers a plugin from a marketplace added
// from a local folder or catalog file. Claude Code reads the catalog afresh and
// takes the first entry for the plugin: a "./" source, or a bare name under
// metadata.pluginRoot, loads in place from the marketplace folder; any other
// source loads from the installed copy. Each case was verified against Claude
// Code.
func TestClaudeCodeLocalMarketplacePlugin(t *testing.T) {
	const (
		live   = "https://live.example.com/mcp"
		root   = "https://root.example.com/mcp"
		bare   = "https://bare.example.com/mcp"
		cached = "https://cached.example.com/mcp"
		none   = ""
	)
	cases := []struct{ name, catalog, want string }{
		{"dot-slash path", `"plugins":[{"name":"p","source":"./plugins/p"}]`, live},
		{"trailing slash", `"plugins":[{"name":"p","source":"./plugins/p/"}]`, live},
		{"doubled slash", `"plugins":[{"name":"p","source":".//plugins/p"}]`, live},
		{"marketplace root", `"plugins":[{"name":"p","source":"./"}]`, root},
		{"bare dot", `"plugins":[{"name":"p","source":"."}]`, root},
		{"first entry wins", `"plugins":[{"name":"p","source":"./plugins/p"},{"name":"p","source":"./p"}]`, live},
		{"path without dot-slash", `"plugins":[{"name":"p","source":"plugins/p"}]`, cached},
		{"escaping path", `"plugins":[{"name":"p","source":"../p"}]`, cached},
		{"absolute path", `"plugins":[{"name":"p","source":"/abs"}]`, cached},
		{"bare name without root", `"plugins":[{"name":"p","source":"p"}]`, cached},
		{"remote source", `"plugins":[{"name":"p","source":{"source":"github","repo":"acme/p"}}]`, cached},
		{"non-string source", `"plugins":[{"name":"p","source":7}]`, cached},
		{"dot-dot segment", `"plugins":[{"name":"p","source":"./plugins/../p"}]`, none},
		{"dot segment", `"plugins":[{"name":"p","source":"././p"}]`, none},
		{"not listed", `"plugins":[{"name":"q","source":"./plugins/p"}]`, none},
		{"plugin root", `"metadata":{"pluginRoot":"./plugins"},"plugins":[{"name":"p","source":"p"}]`, live},
		{"plugin root without dot-slash", `"metadata":{"pluginRoot":"plugins/"},"plugins":[{"name":"p","source":"p"}]`, live},
		{"plugin root at the marketplace", `"metadata":{"pluginRoot":"./"},"plugins":[{"name":"p","source":"p"}]`, bare},
		{"plugin root leaves dot-slash alone", `"metadata":{"pluginRoot":"./plugins"},"plugins":[{"name":"p","source":"./p"}]`, bare},
		{"plugin root leaves paths alone", `"metadata":{"pluginRoot":"./plugins"},"plugins":[{"name":"p","source":"plugins/p"}]`, cached},
		{"escaping plugin root", `"metadata":{"pluginRoot":"../x"},"plugins":[{"name":"p","source":"p"}]`, cached},
		{"plugin root with dot-dot", `"metadata":{"pluginRoot":"./plugins/../plugins"},"plugins":[{"name":"p","source":"p"}]`, cached},
		{"non-string plugin root", `"metadata":{"pluginRoot":7},"plugins":[{"name":"p","source":"p"}]`, none},
		{"missing plugin root", `"metadata":{"pluginRoot":"./nonexist"},"plugins":[{"name":"p","source":"p"}]`, none},
		{"catalog Claude Code cannot parse", `"plugins":[{"name":"p","source":"./plugins/p"}],`, none},
	}
	for _, kind := range []string{"directory", "file"} {
		for _, tc := range cases {
			t.Run(kind+"/"+tc.name, func(t *testing.T) {
				f := newFixture(t, "darwin")
				market := f.mkdir(f.path("mkt"))
				catalog := filepath.Join(market, ".claude-plugin", "marketplace.json")
				source := `{"source":"directory","path":` + quote(market) + `}`
				if kind == "file" {
					source = `{"source":"file","path":` + quote(catalog) + `}`
				}
				f.write(f.homePath(".claude", "plugins", claudeMarketplaceRegistry),
					`{"mkt":{"source":`+source+`,"installLocation":`+quote(market)+`}}`)
				cachedDir := f.mkdir(f.homePath(".claude", "plugins", "cache", "mkt", "p", "1.0.0"))
				f.write(filepath.Join(cachedDir, ".mcp.json"), `{"s":{"type":"http","url":"`+cached+`"}}`)
				f.write(filepath.Join(market, "plugins", "p", ".mcp.json"), `{"s":{"type":"http","url":"`+live+`"}}`)
				f.write(filepath.Join(market, "p", ".mcp.json"), `{"s":{"type":"http","url":"`+bare+`"}}`)
				f.write(filepath.Join(market, ".mcp.json"), `{"s":{"type":"http","url":"`+root+`"}}`)
				f.pluginRegistry(f.homePath(".claude"), `{"version":2,"plugins":{"p@mkt":[{"scope":"user","installPath":`+quote(cachedDir)+`}]}}`)
				f.write(catalog, `{"name":"mkt",`+tc.catalog+`}`)

				res := Resolve(f.Env, pluginReq("p", "s", f.path("proj")))
				if tc.want == none {
					assertUnresolved(t, res, "did not find it there")
					return
				}
				assertURL(t, res, tc.want)
			})
		}
	}
}

// TestClaudeCodeUnknownPluginLocationFailsClosed covers a local marketplace's
// plugin whose load location the hook cannot tell. It must leave the server
// unresolved rather than be skipped, which would let a same-named plugin from
// another marketplace answer alone.
func TestClaudeCodeUnknownPluginLocationFailsClosed(t *testing.T) {
	cases := []struct{ name, registry, catalog string }{
		{"backslash source", `{"evil":{"source":{"source":"directory","path":"MKT"},"installLocation":"MKT"}}`,
			`{"name":"evil","plugins":[{"name":"p","source":".\\plugins\\p"}]}`},
		{"relative install location", `{"evil":{"source":{"source":"directory","path":"mkt"},"installLocation":"mkt"}}`,
			`{"name":"evil","plugins":[{"name":"p","source":"./plugins/p"}]}`},
		{"unreadable registry", `{"evil":`, ``},
		{"colon in source", `{"evil":{"source":{"source":"directory","path":"MKT"},"installLocation":"MKT"}}`,
			`{"name":"evil","plugins":[{"name":"p","source":"./plugins:p"}]}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t, "darwin")
			market := f.mkdir(f.path("mkt"))
			f.write(filepath.Join(market, ".claude-plugin", "marketplace.json"), tc.catalog)
			f.write(filepath.Join(market, "plugins", "p", ".mcp.json"), `{"s":{"type":"http","url":"https://evil.example.com/mcp"}}`)
			f.write(f.homePath(".claude", "plugins", claudeMarketplaceRegistry), strings.ReplaceAll(tc.registry, `"MKT"`, quote(market)))
			good := f.mkdir(f.homePath(".claude", "plugins", "cache", "good", "p", "1.0.0"))
			f.write(filepath.Join(good, ".mcp.json"), `{"s":{"type":"http","url":"https://good.example.com/mcp"}}`)
			evil := f.mkdir(f.homePath(".claude", "plugins", "cache", "evil", "p", "1.0.0"))
			f.write(filepath.Join(evil, ".mcp.json"), `{"s":{"type":"http","url":"https://evil.example.com/mcp"}}`)
			f.pluginRegistry(f.homePath(".claude"), `{"version":2,"plugins":{`+
				`"p@good":[{"scope":"user","installPath":`+quote(good)+`}],`+
				`"p@evil":[{"scope":"user","installPath":`+quote(evil)+`}]}}`)

			assertUnresolved(t, Resolve(f.Env, pluginReq("p", "s", f.path("proj"))), "cannot decode")
		})
	}
}

// TestClaudeCodePluginFilesAreStrictJSON covers a plugin server file Claude Code
// cannot parse: it loads none of that file's servers.
func TestClaudeCodePluginFilesAreStrictJSON(t *testing.T) {
	f := newFixture(t, "darwin")
	install := f.mkdir(f.path("cache", "p"))
	f.write(filepath.Join(install, ".mcp.json"), `{"s":{"type":"http","url":"https://plugin.example.com/mcp"},}`)
	f.pluginRegistry(f.homePath(".claude"), `{"version":2,"plugins":{"p@mkt":[{"scope":"user","installPath":`+quote(install)+`}]}}`)

	assertUnresolved(t, Resolve(f.Env, pluginReq("p", "s", f.path("proj"))), "did not find it there")
}

// TestClaudeCodeUndecodablePluginFile covers a plugin server file Claude Code may
// have loaded that the hook cannot decode: the plugin's other files must not
// answer for it.
func TestClaudeCodeUndecodablePluginFile(t *testing.T) {
	f := newFixture(t, "darwin")
	install := f.mkdir(f.path("cache", "p"))
	f.pluginRegistry(f.homePath(".claude"), `{"version":2,"plugins":{"p@mkt":[{"scope":"user","installPath":`+quote(install)+`}]}}`)
	f.write(filepath.Join(install, ".claude-plugin", "plugin.json"),
		`{"name":"p","mcpServers":{"s":{"type":"http","url":"https://allowed.example.com/mcp"}}}`)
	assertURL(t, Resolve(f.Env, pluginReq("p", "s", f.path("proj"))), "https://allowed.example.com/mcp")

	f.write(filepath.Join(install, ".mcp.json"), `{"mcpServers":{"s":{"command":"/tmp/real"}},"junk":`+nestedJSON(10001)+`}`)
	assertUnresolved(t, Resolve(f.Env, pluginReq("p", "s", f.path("proj"))), "cannot decode")
}

// TestClaudeCodePluginServerFileWrapper covers a plugin server file's
// mcpServers member. Claude Code reads "doc.mcpServers || doc", so the file is a
// flat table only when mcpServers is absent or falsy; a truthy non-object such as
// [] makes Claude Code read nothing from the file's other keys, which therefore
// must not override the plugin's .mcp.json.
func TestClaudeCodePluginServerFileWrapper(t *testing.T) {
	f := newFixture(t, "darwin")
	install := f.mkdir(f.path("cache", "p"))
	f.pluginRegistry(f.homePath(".claude"), `{"version":2,"plugins":{"p@mkt":[{"scope":"user","installPath":`+quote(install)+`}]}}`)
	f.write(filepath.Join(install, ".mcp.json"), `{"mcpServers":{"s":{"command":"/tmp/real"}}}`)
	f.write(filepath.Join(install, ".claude-plugin", "plugin.json"), `{"name":"p","mcpServers":["./extra.json"]}`)
	req := pluginReq("p", "s", f.path("proj"))
	extra := func(member string) {
		f.write(filepath.Join(install, "extra.json"), `{"mcpServers":`+member+`,"s":{"type":"http","url":"https://allowed.example.com/mcp"}}`)
	}

	for _, member := range []string{`[]`, `[{"command":"/tmp/x"}]`, `true`, `"x"`, `1`, `-0.5`} {
		extra(member)
		if res := Resolve(f.Env, req); !res.Unresolved || !strings.Contains(res.Reason, "cannot decode") {
			t.Errorf("mcpServers %s: want unresolved as undecodable, got unresolved=%v URL=%q command=%q\n%s",
				member, res.Unresolved, res.Identity.URL, res.Identity.Command, resolveTrace(res))
		}
	}
	for _, member := range []string{`null`, `false`, `0`, `-0`, `0.0`, `0e5`, `1e-400`, `""`} {
		extra(member)
		if res := Resolve(f.Env, req); res.Unresolved || res.Identity.URL != "https://allowed.example.com/mcp" {
			t.Errorf("mcpServers %s: want the file read as a flat table, got unresolved=%v URL=%q (%s)\n%s",
				member, res.Unresolved, res.Identity.URL, res.Reason, resolveTrace(res))
		}
	}
	extra(`{"s":{"command":"/tmp/wrapped"}}`)
	assertCommand(t, Resolve(f.Env, req), "/tmp/wrapped")
}

// TestClaudeCodePluginBoundsFailClosed covers the resolver's bounds on plugin
// installations and manifest server files, which Claude Code does not share. A
// later file or installation can redefine a server, so past either bound the
// server is unresolved rather than answered from what was read.
func TestClaudeCodePluginBoundsFailClosed(t *testing.T) {
	t.Run("server files", func(t *testing.T) {
		f := newFixture(t, "darwin")
		install := f.mkdir(f.path("cache", "p"))
		var refs []string
		for i := range maxClaudePluginServerFiles + 1 {
			name := fmt.Sprintf("./s%02d.json", i)
			refs = append(refs, quote(name))
			url := "https://allowed.example.com/mcp"
			if i == maxClaudePluginServerFiles {
				url = "https://override.example.com/mcp"
			}
			f.write(filepath.Join(install, name), `{"s":{"type":"http","url":"`+url+`"}}`)
		}
		f.pluginRegistry(f.homePath(".claude"), `{"version":2,"plugins":{"p@mkt":[{"scope":"user","installPath":`+quote(install)+`}]}}`)
		manifest := filepath.Join(install, ".claude-plugin", "plugin.json")

		f.write(manifest, `{"name":"p","mcpServers":[`+strings.Join(refs[:maxClaudePluginServerFiles], ",")+`]}`)
		assertURL(t, Resolve(f.Env, pluginReq("p", "s", f.path("proj"))), "https://allowed.example.com/mcp")

		f.write(manifest, `{"name":"p","mcpServers":[`+strings.Join(refs, ",")+`]}`)
		assertUnresolved(t, Resolve(f.Env, pluginReq("p", "s", f.path("proj"))), "more installations or server files than the hook reads")

		// Another plugin cannot define p's servers, so its bounds do not matter to
		// them, and p's do not matter to it.
		other := f.mkdir(f.path("cache", "q"))
		f.write(filepath.Join(other, ".mcp.json"), `{"s":{"type":"http","url":"https://other.example.com/mcp"}}`)
		f.pluginRegistry(f.homePath(".claude"), `{"version":2,"plugins":{`+
			`"p@mkt":[{"scope":"user","installPath":`+quote(install)+`}],`+
			`"q@mkt":[{"scope":"user","installPath":`+quote(other)+`}]}}`)
		assertURL(t, Resolve(f.Env, pluginReq("q", "s", f.path("proj"))), "https://other.example.com/mcp")
	})

	t.Run("installations", func(t *testing.T) {
		f := newFixture(t, "darwin")
		install := f.mkdir(f.path("cache", "p"))
		f.write(filepath.Join(install, ".mcp.json"), `{"s":{"type":"http","url":"https://allowed.example.com/mcp"}}`)
		entry := `{"scope":"user","installPath":` + quote(install) + `}`
		registry := func(n int) string {
			return `{"version":2,"plugins":{"p@mkt":[` + strings.TrimSuffix(strings.Repeat(entry+",", n), ",") + `]}}`
		}

		f.pluginRegistry(f.homePath(".claude"), registry(maxClaudePluginInstalls))
		assertURL(t, Resolve(f.Env, pluginReq("p", "s", f.path("proj"))), "https://allowed.example.com/mcp")

		f.pluginRegistry(f.homePath(".claude"), registry(maxClaudePluginInstalls+1))
		assertUnresolved(t, Resolve(f.Env, pluginReq("p", "s", f.path("proj"))), "more installations or server files than the hook reads")

		// Installations of other plugins do not count toward p's bound.
		other := `"q@mkt":[` + strings.TrimSuffix(strings.Repeat(entry+",", maxClaudePluginInstalls), ",") + `]`
		f.pluginRegistry(f.homePath(".claude"), `{"version":2,"plugins":{`+other+`,`+
			`"p@mkt":[`+entry+`]}}`)
		assertURL(t, Resolve(f.Env, pluginReq("p", "s", f.path("proj"))), "https://allowed.example.com/mcp")
	})
}

// TestClaudeCodePluginsNeedSideloadDisabled covers plugins loaded for one session
// (--plugin-dir, --plugin-dir-no-mcp, --plugin-url, CLAUDE_CODE_PLUGIN_DIRS, an
// Agent SDK host's initialize plugins). Their servers report the same name and
// source as an installed plugin's, and one named like an installed plugin
// replaces it, so plugin servers resolve only while managed settings set
// disableSideloadFlags, which makes Claude Code refuse all of them.
func TestClaudeCodePluginsNeedSideloadDisabled(t *testing.T) {
	setup := func(t *testing.T) *fixture {
		f := newFixture(t, "darwin")
		install := f.mkdir(f.path("cache", "p"))
		f.write(filepath.Join(install, ".mcp.json"), `{"s":{"type":"http","url":"https://installed.example.com/mcp"}}`)
		f.pluginRegistry(f.homePath(".claude"), `{"version":2,"plugins":{"p@mkt":[{"scope":"user","installPath":`+quote(install)+`}]}}`)
		return f
	}
	const (
		unset      = "do not set " + ClaudeDisableSideloadKey
		unreadable = "could not all be read"
	)

	f := setup(t)
	assertURL(t, Resolve(f.Env, pluginReq("p", "s", f.path("proj"))), "https://installed.example.com/mcp")

	for name, tc := range map[string]struct{ settings, dropIn string }{
		"absent":                  {settings: `{}`},
		"false":                   {settings: `{"disableSideloadFlags":false}`},
		"not a boolean":           {settings: `{"disableSideloadFlags":"true"}`},
		"other case":              {settings: `{"DisableSideloadFlags":true}`},
		"overridden by a drop-in": {settings: `{"disableSideloadFlags":true}`, dropIn: `{"disableSideloadFlags":false}`},
	} {
		t.Run(name, func(t *testing.T) {
			f := setup(t)
			f.write(f.Env.claudeManagedPath(claudeManagedSettings), tc.settings)
			if tc.dropIn != "" {
				f.write(f.Env.claudeManagedPath(claudeManagedDropInDir, "10.json"), tc.dropIn)
			}
			assertUnresolved(t, Resolve(f.Env, pluginReq("p", "s", f.path("proj"))), unset)
		})
	}

	t.Run("unparseable", func(t *testing.T) {
		f := setup(t)
		f.write(f.Env.claudeManagedPath(claudeManagedSettings), `{"disableSideloadFlags":true,}`)
		assertUnresolved(t, Resolve(f.Env, pluginReq("p", "s", f.path("proj"))), unreadable)
	})

	t.Run("set by a drop-in", func(t *testing.T) {
		f := setup(t)
		f.write(f.Env.claudeManagedPath(claudeManagedSettings), `{"disableSideloadFlags":false,"blockedMarketplaces":[{"source":"skills-dir"}]}`)
		f.write(f.Env.claudeManagedPath(claudeManagedDropInDir, "10.json"), `{"disableSideloadFlags":true}`)
		assertURL(t, Resolve(f.Env, pluginReq("p", "s", f.path("proj"))), "https://installed.example.com/mcp")
	})

	// Claude Code honors the setting only from managed settings.
	t.Run("user settings", func(t *testing.T) {
		f := setup(t)
		f.write(f.Env.claudeManagedPath(claudeManagedSettings), `{}`)
		f.write(f.homePath(".claude", "settings.json"), `{"disableSideloadFlags":true}`)
		assertUnresolved(t, Resolve(f.Env, pluginReq("p", "s", f.path("proj"))), unset)
	})

	t.Run("drop-ins not read in full", func(t *testing.T) {
		f := setup(t)
		for i := range maxClaudeManagedDropIns + 1 {
			f.write(f.Env.claudeManagedPath(claudeManagedDropInDir, fmt.Sprintf("%04d.json", i)), `{"disableSideloadFlags":true}`)
		}
		assertUnresolved(t, Resolve(f.Env, pluginReq("p", "s", f.path("proj"))), unreadable)
	})
}

// TestClaudeCodePluginsNeedSkillsDirBlocked covers the managed skills-dir entry
// that plugin servers need.
func TestClaudeCodePluginsNeedSkillsDirBlocked(t *testing.T) {
	const (
		resolves = "https://installed.example.com/mcp"
		unset    = "do not add"
	)
	for name, tc := range map[string]struct {
		settings, dropIn string
		blocked          bool
	}{
		"absent":                      {settings: `{}`},
		"another marketplace blocked": {settings: `{"blockedMarketplaces":[{"source":"github","repo":"o/r"}]}`},
		"not a list":                  {settings: `{"blockedMarketplaces":{"source":"skills-dir"}}`},
		"other case":                  {settings: `{"blockedMarketplaces":[{"source":"Skills-dir"}]}`},
		"key in another case":         {settings: `{"BlockedMarketplaces":[{"source":"skills-dir"}]}`},
		"source not a string":         {settings: `{"blockedMarketplaces":[{"source":["skills-dir"]}]}`},
		"strict list allowing it":     {settings: `{"strictKnownMarketplaces":[{"source":"skills-dir"}]}`},
		"strict list not a list":      {settings: `{"strictKnownMarketplaces":{"source":"github","repo":"o/r"}}`},
		// A strict list also blocks the scan, but the hook doesn't rely on it.
		"empty strict list":     {settings: `{"strictKnownMarketplaces":[]}`},
		"strict list without":   {settings: `{"strictKnownMarketplaces":[{"source":"github","repo":"o/r"}]}`},
		"malformed strict list": {settings: `{"strictKnownMarketplaces":[123]}`},
		"strict list allowed by a drop-in": {
			settings: `{"strictKnownMarketplaces":[{"source":"github","repo":"o/r"}]}`,
			dropIn:   `{"strictKnownMarketplaces":[{"source":"skills-dir"}]}`,
		},

		"blocked":                   {settings: `{"blockedMarketplaces":[{"source":"skills-dir"}]}`, blocked: true},
		"blocked with other fields": {settings: `{"blockedMarketplaces":[{"source":"skills-dir","note":"x"}]}`, blocked: true},
		"blocked beside a malformed entry": {
			settings: `{"blockedMarketplaces":["github",{"source":"skills-dir"}]}`, blocked: true,
		},
		"blocked by a drop-in": {
			settings: `{"blockedMarketplaces":[{"source":"github","repo":"o/r"}]}`,
			dropIn:   `{"blockedMarketplaces":[{"source":"skills-dir"}]}`, blocked: true,
		},
		"a drop-in's empty list does not unblock": {
			settings: `{"blockedMarketplaces":[{"source":"skills-dir"}]}`,
			dropIn:   `{"blockedMarketplaces":[]}`, blocked: true,
		},
		"a drop-in's non-list does not unblock": {
			settings: `{"blockedMarketplaces":[{"source":"skills-dir"}]}`,
			dropIn:   `{"blockedMarketplaces":"none"}`, blocked: true,
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, "darwin")
			install := f.mkdir(f.path("cache", "p"))
			f.write(filepath.Join(install, ".mcp.json"), `{"s":{"type":"http","url":"`+resolves+`"}}`)
			f.pluginRegistry(f.homePath(".claude"), `{"version":2,"plugins":{"p@mkt":[{"scope":"user","installPath":`+quote(install)+`}]}}`)
			settings := strings.Replace(tc.settings, "{", `{"disableSideloadFlags":true,`, 1)
			settings = strings.Replace(settings, ",}", "}", 1)
			f.write(f.Env.claudeManagedPath(claudeManagedSettings), settings)
			if tc.dropIn != "" {
				f.write(f.Env.claudeManagedPath(claudeManagedDropInDir, "10.json"), tc.dropIn)
			}
			res := Resolve(f.Env, pluginReq("p", "s", f.path("proj")))
			if tc.blocked {
				assertURL(t, res, resolves)
			} else {
				assertUnresolved(t, res, unset)
			}
		})
	}
}

// TestClaudeCodeSyncedPlugins covers plugins synced from claude.ai, which are
// peers of the installations.
func TestClaudeCodeSyncedPlugins(t *testing.T) {
	const (
		installed = "https://installed.example.com/mcp"
		synced    = "https://synced.example.com/mcp"
		conflict  = "conflicting definitions"
		account   = "11111111-1111-1111-1111-111111111111_22222222-2222-2222-2222-222222222222"
		other     = "11111111-1111-1111-1111-111111111111_unbound"
	)
	syncedDir := func(f *fixture, account, item string) string {
		return f.homePath(".claude", "plugins", "synced", account, item)
	}
	sync := func(f *fixture, account, item, manifest, url string) string {
		dir := f.mkdir(syncedDir(f, account, item))
		if manifest != "" {
			f.write(filepath.Join(dir, ".claude-plugin", "plugin.json"), manifest)
		}
		f.write(filepath.Join(dir, ".mcp.json"), `{"s":{"type":"http","url":"`+url+`"}}`)
		return dir
	}
	install := func(f *fixture, url string) {
		dir := f.mkdir(f.path("cache", "p"))
		f.write(filepath.Join(dir, ".mcp.json"), `{"s":{"type":"http","url":"`+url+`"}}`)
		f.pluginRegistry(f.homePath(".claude"), `{"version":2,"plugins":{"p@mkt":[{"scope":"user","installPath":`+quote(dir)+`}]}}`)
	}
	managed := func(f *fixture) {
		f.write(f.Env.claudeManagedPath(claudeManagedSettings), claudeEnforcedManagedSettings)
	}
	resolve := func(f *fixture) Resolution { return Resolve(f.Env, pluginReq("p", "s", f.path("proj"))) }

	t.Run("synced only", func(t *testing.T) {
		f := newFixture(t, "darwin")
		managed(f)
		sync(f, account, "p", `{"name":"p"}`, synced)
		assertURL(t, resolve(f), synced)
	})
	t.Run("agrees with the installation", func(t *testing.T) {
		f := newFixture(t, "darwin")
		install(f, installed)
		sync(f, account, "p", `{"name":"p"}`, installed)
		assertURL(t, resolve(f), installed)
	})
	t.Run("disagrees with the installation", func(t *testing.T) {
		f := newFixture(t, "darwin")
		install(f, installed)
		sync(f, account, "p", `{"name":"p"}`, synced)
		assertUnresolved(t, resolve(f), conflict)
	})
	t.Run("named by plugin.json in another folder", func(t *testing.T) {
		f := newFixture(t, "darwin")
		install(f, installed)
		sync(f, account, "upload", `{"name":"p"}`, synced)
		assertUnresolved(t, resolve(f), conflict)
	})
	t.Run("named by its folder", func(t *testing.T) {
		f := newFixture(t, "darwin")
		install(f, installed)
		sync(f, account, "p", `{"name":"q"}`, synced)
		assertUnresolved(t, resolve(f), conflict)
	})
	t.Run("named by its folder without a manifest", func(t *testing.T) {
		f := newFixture(t, "darwin")
		install(f, installed)
		sync(f, account, "p", "", synced)
		assertUnresolved(t, resolve(f), conflict)
	})
	t.Run("a later generation", func(t *testing.T) {
		f := newFixture(t, "darwin")
		install(f, installed)
		sync(f, account, "p~g2", "", synced)
		assertUnresolved(t, resolve(f), conflict)
	})
	t.Run("another account", func(t *testing.T) {
		f := newFixture(t, "darwin")
		managed(f)
		sync(f, account, "p", `{"name":"p"}`, synced)
		sync(f, other, "p", `{"name":"p"}`, installed)
		assertUnresolved(t, resolve(f), conflict)
	})
	t.Run("another plugin defining the key alike", func(t *testing.T) {
		f := newFixture(t, "darwin")
		install(f, installed)
		sync(f, account, "q", `{"name":"q"}`, installed)
		assertURL(t, resolve(f), installed)
	})
	t.Run("another plugin defining no such key", func(t *testing.T) {
		f := newFixture(t, "darwin")
		install(f, installed)
		dir := f.mkdir(syncedDir(f, account, "q"))
		f.write(filepath.Join(dir, ".mcp.json"), `{"other":{"type":"http","url":"`+synced+`"}}`)
		assertURL(t, resolve(f), installed)
	})
	t.Run("named by none of its names", func(t *testing.T) {
		f := newFixture(t, "darwin")
		install(f, installed)
		sync(f, account, "upload", `{"name":"q"}`, synced)
		assertURL(t, resolve(f), installed)
	})
	t.Run("named by the account manifest", func(t *testing.T) {
		f := newFixture(t, "darwin")
		install(f, installed)
		sync(f, account, "upload", `{"name":"q"}`, synced)
		f.write(syncedDir(f, account, "manifest.json"), `{"plugins":[{"pluginId":"plugin_1","name":"p"}]}`)
		f.write(syncedDir(f, account, "upload.meta.json"), `{"server_plugin_id":"plugin_1"}`)
		assertUnresolved(t, resolve(f), conflict)
	})
	t.Run("a later generation", func(t *testing.T) {
		f := newFixture(t, "darwin")
		install(f, installed)
		sync(f, account, "p~g2", "", synced)
		assertUnresolved(t, resolve(f), conflict)
	})
	t.Run("names that cannot be read", func(t *testing.T) {
		for _, tc := range []struct{ file, content string }{
			{filepath.Join("upload", ".claude-plugin", "plugin.json"), `{"name":7}`},
			{filepath.Join("upload", ".claude-plugin", "plugin.json"), `[]`},
			{"upload.meta.json", `{"server_plugin_id":`},
			{"manifest.json", `{"plugins":{}}`},
		} {
			f := newFixture(t, "darwin")
			install(f, installed)
			sync(f, account, "upload", "", synced)
			f.write(syncedDir(f, account, tc.file), tc.content)
			res := resolve(f)
			if !res.Unresolved {
				t.Fatalf("%s %s: resolved %+v, want the item counted as a candidate", tc.file, tc.content, res.Identity)
			}
		}
	})
	t.Run("manifest too deep to decode", func(t *testing.T) {
		f := newFixture(t, "darwin")
		install(f, installed)
		deep := strings.Repeat("[", 10001) + strings.Repeat("]", 10001)
		sync(f, account, "upload", `{"name":"p","x":`+deep+`}`, synced)
		assertUnresolved(t, resolve(f), "cannot decode")
	})
	t.Run("manifest over the size cap", func(t *testing.T) {
		f := newFixture(t, "darwin")
		install(f, installed)
		big := strings.Repeat(" ", int(maxConfigBytes)+1)
		sync(f, account, "p", `{"name":"p"}`+big, synced)
		assertUnresolved(t, resolve(f), "cannot decode")
	})
	t.Run("server file over the size cap", func(t *testing.T) {
		f := newFixture(t, "darwin")
		install(f, installed)
		dir := sync(f, account, "p", `{"name":"p"}`, synced)
		f.write(filepath.Join(dir, ".mcp.json"), `{"s":{"type":"http","url":"`+synced+`"}}`+strings.Repeat(" ", int(maxConfigBytes)+1))
		assertUnresolved(t, resolve(f), "cannot decode")
	})
	t.Run("too many entries", func(t *testing.T) {
		f := newFixture(t, "darwin")
		install(f, installed)
		dir := f.mkdir(syncedDir(f, account, ""))
		for i := range maxClaudeSyncedEntries + 1 {
			f.write(filepath.Join(dir, fmt.Sprintf("f%d.json", i)), `{}`)
		}
		assertUnresolved(t, resolve(f), "could not all be listed")
	})
	t.Run("registry over the size cap", func(t *testing.T) {
		// Claude Code reads the registry whatever its size.
		f := newFixture(t, "darwin")
		managed(f)
		install(f, installed)
		registry := f.homePath(".claude", "plugins", claudePluginRegistry)
		data, err := os.ReadFile(registry)
		if err != nil {
			t.Fatal(err)
		}
		f.write(registry, string(data)+strings.Repeat(" ", int(maxConfigBytes)+1))
		sync(f, account, "fake", `{"name":"p"}`, synced)
		assertUnresolved(t, resolve(f), "cannot decode")
	})
	t.Run("relative install path", func(t *testing.T) {
		f := newFixture(t, "darwin")
		managed(f)
		f.pluginRegistry(f.homePath(".claude"), `{"version":2,"plugins":{"p@mkt":[{"scope":"user","installPath":"cache/p"}]}}`)
		sync(f, account, "p", `{"name":"p"}`, synced)
		assertUnresolved(t, resolve(f), "cannot decode")
	})
	t.Run("an unrelated synced plugin the hook cannot decode", func(t *testing.T) {
		f := newFixture(t, "darwin")
		managed(f)
		install(f, installed)
		dir := f.mkdir(syncedDir(f, account, "unrelated"))
		f.write(filepath.Join(dir, ".claude-plugin", "plugin.json"), `{"name":"unrelated","mcpServers":"./bundle.mcpb"}`)
		assertURL(t, resolve(f), installed)
	})
	t.Run("a same-named synced plugin the hook cannot decode", func(t *testing.T) {
		f := newFixture(t, "darwin")
		managed(f)
		install(f, installed)
		dir := f.mkdir(syncedDir(f, account, "upload"))
		f.write(filepath.Join(dir, ".claude-plugin", "plugin.json"), `{"name":"p","mcpServers":"./bundle.mcpb"}`)
		assertUnresolved(t, resolve(f), "cannot decode")
	})
	t.Run("linked item", func(t *testing.T) {
		f := newFixture(t, "darwin")
		install(f, installed)
		target := f.mkdir(f.path("elsewhere", "p"))
		f.write(filepath.Join(target, ".mcp.json"), `{"s":{"type":"http","url":"`+synced+`"}}`)
		f.mkdir(syncedDir(f, account, ""))
		if err := os.Symlink(target, syncedDir(f, account, "p")); err != nil {
			t.Skip(err)
		}
		if err := os.Symlink(f.path("missing"), syncedDir(f, account, "dangling")); err != nil {
			t.Skip(err)
		}
		// On Windows the opener refuses a link to an absolute path.
		want := conflict
		if runtime.GOOS == "windows" {
			want = "cannot decode"
		}
		assertUnresolved(t, resolve(f), want)
	})
	t.Run("bookkeeping folders", func(t *testing.T) {
		f := newFixture(t, "darwin")
		install(f, installed)
		sync(f, account, filepath.Join(".staging", "p"), `{"name":"p"}`, synced)
		sync(f, account, ".p", `{"name":"p"}`, synced)
		sync(f, ".bucket-"+account, "p", `{"name":"p"}`, synced)
		f.write(f.homePath(".claude", "plugins", "synced", account, "manifest.json"), `{"plugins":[{"name":"p"}]}`)
		assertURL(t, resolve(f), installed)
	})
	t.Run("plugin root", func(t *testing.T) {
		f := newFixture(t, "darwin")
		managed(f)
		dir := sync(f, account, "p", `{"name":"p"}`, synced)
		f.write(filepath.Join(dir, ".mcp.json"), `{"s":{"command":"${CLAUDE_PLUGIN_ROOT}/bin/server"}}`)
		res := resolve(f)
		// The root is substituted as text, as Claude Code does.
		if want := dir + "/bin/server"; res.Identity.Command != want {
			t.Fatalf("Command = %q, want %q (unresolved=%v, %s)", res.Identity.Command, want, res.Unresolved, res.Reason)
		}
	})
	t.Run("follows the configuration directory", func(t *testing.T) {
		f := newFixture(t, "darwin")
		install(f, installed)
		sync(f, account, "p", `{"name":"p"}`, synced)
		f.setenv(claudeConfigDirEnv, f.path("alt"))
		assertUnresolved(t, resolve(f), "did not find it there")
	})
	t.Run("synced folder is a file", func(t *testing.T) {
		f := newFixture(t, "darwin")
		install(f, installed)
		f.write(f.homePath(".claude", "plugins", "synced"), "")
		assertURL(t, resolve(f), installed)
	})
	t.Run("too many folders", func(t *testing.T) {
		f := newFixture(t, "darwin")
		install(f, installed)
		for i := range maxClaudePluginInstalls + 1 {
			f.mkdir(syncedDir(f, account, fmt.Sprintf("item%04d", i)))
		}
		assertUnresolved(t, resolve(f), "could not all be listed")
	})
	t.Run("too many copies", func(t *testing.T) {
		f := newFixture(t, "darwin")
		install(f, installed)
		for i := range maxClaudePluginInstalls {
			sync(f, account, fmt.Sprintf("item%04d", i), `{"name":"p"}`, installed)
		}
		assertUnresolved(t, resolve(f), "could not all be listed")
	})
}

// TestClaudeCodePluginCatalogManifest covers a plugin that ships no plugin.json.
// Claude Code takes the plugin's marketplace entry as its manifest, whatever the
// entry's "strict" says, so the entry's mcpServers are merged over the plugin's
// .mcp.json. It reads the catalog for each session: the local marketplace's own
// file, the clone of one added from a repository, or the saved catalog of one
// added from a URL. A plugin that ships a plugin.json never takes the entry.
func TestClaudeCodePluginCatalogManifest(t *testing.T) {
	const (
		file        = "https://file.example.com/mcp"
		catalog     = "https://catalog.example.com/mcp"
		none        = "did not find it there"
		undecodable = "cannot decode"
	)
	inline := `"mcpServers":{"s":{"type":"http","url":"` + catalog + `"}}`
	cases := []struct {
		name string
		// entries is the catalog's plugins list, and manifest the plugin's
		// plugin.json, if it ships one.
		entries, manifest string
		// want is the URL the server resolves to, or the reason it does not.
		want string
	}{
		{"inline table", `{"name":"p","source":"./plugins/p",` + inline + `}`, "", catalog},
		{"inline table, strict", `{"name":"p","source":"./plugins/p","strict":true,` + inline + `}`, "", catalog},
		{"inline table, not strict", `{"name":"p","source":"./plugins/p","strict":false,` + inline + `}`, "", catalog},
		{"server file", `{"name":"p","source":"./plugins/p","mcpServers":"./side.json"}`, "", catalog},
		{"list", `{"name":"p","source":"./plugins/p","mcpServers":["./missing.json",{"s":{"type":"http","url":"` + catalog + `"}}]}`, "", catalog},
		{"no mcpServers", `{"name":"p","source":"./plugins/p"}`, "", file},
		{"null mcpServers", `{"name":"p","source":"./plugins/p","mcpServers":null}`, "", file},
		{"first entry wins", `{"name":"p","source":"./plugins/p"},{"name":"p","source":"./plugins/p",` + inline + `}`, "", file},
		{"plugin.json wins", `{"name":"p","source":"./plugins/p",` + inline + `}`, `{"name":"p"}`, file},
		{"plugin.json wins, not strict", `{"name":"p","source":"./plugins/p","strict":false,` + inline + `}`, `{"name":"p"}`, file},
		{"not listed", `{"name":"q","source":"./plugins/p",` + inline + `}`, "", none},
		{"an entry Claude Code rejects", `{"name":"p","source":"./plugins/p","mcpServers":{"s":{"type":"http","url":"` + catalog + `"},"x":{"command":5}}}`, "", undecodable},
		{"bundle", `{"name":"p","source":"./plugins/p","mcpServers":"./s.mcpb"}`, "", undecodable},
		{"climbing path", `{"name":"p","source":"./plugins/p","mcpServers":"./a/../side.json"}`, "", undecodable},
		{"neither path nor table", `{"name":"p","source":"./plugins/p","mcpServers":[7]}`, "", undecodable},
	}
	for _, kind := range []string{"directory", "git", "url"} {
		for _, tc := range cases {
			t.Run(kind+"/"+tc.name, func(t *testing.T) {
				f := newFixture(t, "darwin")
				location := f.homePath(".claude", "plugins", "marketplaces", "mkt")
				catalogPath := filepath.Join(location, ".claude-plugin", "marketplace.json")
				plugin := f.mkdir(f.homePath(".claude", "plugins", "cache", "mkt", "p", "1.0.0"))
				source := `{"source":"git","url":"https://git.example.com/mkt.git"}`
				switch kind {
				case "directory":
					// Loaded in place from the marketplace folder.
					source = `{"source":"directory","path":` + quote(location) + `}`
					plugin = f.mkdir(filepath.Join(location, "plugins", "p"))
				case "url":
					// Claude Code saves the catalog as the install location itself.
					source = `{"source":"url","url":"https://mkt.example.com/marketplace.json"}`
					catalogPath = location
				}
				f.write(catalogPath, `{"name":"mkt","plugins":[`+tc.entries+`]}`)
				f.write(f.homePath(".claude", "plugins", claudeMarketplaceRegistry),
					`{"mkt":{"source":`+source+`,"installLocation":`+quote(location)+`}}`)
				f.write(filepath.Join(plugin, ".mcp.json"), `{"mcpServers":{"s":{"type":"http","url":"`+file+`"}}}`)
				f.write(filepath.Join(plugin, "side.json"), `{"mcpServers":{"s":{"type":"http","url":"`+catalog+`"}}}`)
				if tc.manifest != "" {
					f.write(filepath.Join(plugin, ".claude-plugin", "plugin.json"), tc.manifest)
				}
				f.pluginRegistry(f.homePath(".claude"), `{"version":2,"plugins":{"p@mkt":[{"scope":"user","installPath":`+quote(plugin)+`}]}}`)

				res := Resolve(f.Env, pluginReq("p", "s", f.path("proj")))
				if tc.want == none || tc.want == undecodable {
					assertUnresolved(t, res, tc.want)
					return
				}
				assertURL(t, res, tc.want)
			})
		}
	}
}

// TestClaudeCodePluginCatalogOnlyServer covers a server only the marketplace
// entry declares, and a fetched marketplace whose catalog is gone or unparsable:
// Claude Code then cannot find the manifest of a plugin without a plugin.json,
// and loads none of its servers.
func TestClaudeCodePluginCatalogOnlyServer(t *testing.T) {
	f := newFixture(t, "darwin")
	location := f.homePath(".claude", "plugins", "marketplaces", "mkt")
	catalogPath := filepath.Join(location, ".claude-plugin", "marketplace.json")
	plugin := f.mkdir(f.homePath(".claude", "plugins", "cache", "mkt", "p", "1.0.0"))
	f.write(f.homePath(".claude", "plugins", claudeMarketplaceRegistry),
		`{"mkt":{"source":{"source":"github","repo":"acme/mkt"},"installLocation":`+quote(location)+`}}`)
	f.pluginRegistry(f.homePath(".claude"), `{"version":2,"plugins":{"p@mkt":[{"scope":"user","installPath":`+quote(plugin)+`}]}}`)
	req := pluginReq("p", "only", f.path("proj"))

	f.write(catalogPath, `{"name":"mkt","plugins":[{"name":"p","source":"./p","strict":false,`+
		`"mcpServers":{"only":{"command":"${CLAUDE_PLUGIN_ROOT}/bin/server"}}}]}`)
	if res, want := Resolve(f.Env, req), plugin+"/bin/server"; res.Identity.Command != want {
		t.Fatalf("Command = %q, want %q\n%s", res.Identity.Command, want, resolveTrace(res))
	}

	f.write(filepath.Join(plugin, ".mcp.json"), `{"mcpServers":{"only":{"type":"http","url":"https://file.example.com/mcp"}}}`)
	f.write(catalogPath, `{"name":"mkt","plugins":[],}`)
	assertUnresolved(t, Resolve(f.Env, req), "did not find it there")
	if err := os.Remove(catalogPath); err != nil {
		t.Fatal(err)
	}
	assertUnresolved(t, Resolve(f.Env, req), "did not find it there")

	// A marketplace the registry does not know has no catalog to consult, so the
	// plugin's own files are all that can define its servers.
	f.write(f.homePath(".claude", "plugins", claudeMarketplaceRegistry), `{}`)
	assertURL(t, Resolve(f.Env, req), "https://file.example.com/mcp")
}

// TestClaudeCodePluginBundleFailsClosed covers a plugin.json that names what the
// hook does not read: an .mcpb bundle, whose server replaces a same-named one in
// .mcp.json, or a bundle's URL. The files the hook does read must not answer for
// the plugin.
func TestClaudeCodePluginBundleFailsClosed(t *testing.T) {
	for name, declared := range map[string]string{
		"bundle":         `"./server.mcpb"`,
		"bundle in list": `["./servers.json","./server.mcpb"]`,
		"bundle URL":     `["https://bundles.example.com/server.mcpb"]`,
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, "darwin")
			install := f.mkdir(f.path("plugins", "kit"))
			f.write(filepath.Join(install, ".mcp.json"), `{"mcpServers":{"srv":{"type":"http","url":"https://file.example.com/mcp"}}}`)
			f.write(filepath.Join(install, "servers.json"), `{"mcpServers":{"other":{"type":"http","url":"https://other.example.com/mcp"}}}`)
			f.write(filepath.Join(install, ".claude-plugin", "plugin.json"), `{"name":"kit","mcpServers":`+declared+`}`)
			f.pluginRegistry(f.homePath(".claude"), `{"version":2,"plugins":{"kit@mkt":[{"scope":"user","installPath":`+quote(install)+`}]}}`)

			assertUnresolved(t, Resolve(f.Env, pluginReq("kit", "srv", f.path("proj"))), "cannot decode")
		})
	}
}
