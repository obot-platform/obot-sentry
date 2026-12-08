package enforce

import (
	"context"
	"strings"
	"testing"

	"github.com/obot-platform/obot-sentry/pkg/localagent"
	"github.com/obot-platform/obot/apiclient/types"
)

// TestResolutionString covers the human-readable rendering of each identity form,
// which the resolve diagnostic prints and the deny copy names.
func TestResolutionString(t *testing.T) {
	cases := []struct {
		name string
		res  Resolution
		want string
	}{
		{"url", Resolution{Identity: types.EnforcementDecisionServer{URL: "https://mcp.linear.app/sse"}}, "https://mcp.linear.app/sse"},
		{
			name: "package with a version",
			res:  Resolution{Identity: types.EnforcementDecisionServer{Package: &types.AllowlistServerPackage{Source: "npm", Name: "linear-mcp", Version: "1.2.3"}, Command: "npx"}},
			want: "npm / linear-mcp / 1.2.3",
		},
		{
			name: "package with no version pin",
			res:  Resolution{Identity: types.EnforcementDecisionServer{Package: &types.AllowlistServerPackage{Source: "pypi", Name: "mcp-server-git"}, Command: "uvx"}},
			want: "pypi / mcp-server-git / any version",
		},
		{"connector", Resolution{Identity: types.EnforcementDecisionServer{Connector: "claude.ai Linear"}}, "connector claude.ai Linear"},
		{"unresolved runner", Resolution{Identity: types.EnforcementDecisionServer{Command: "node"}}, "node"},
		{"built-in server", Resolution{ServerName: "Claude_Preview"}, ""},
	}

	for _, tc := range cases {
		if got := tc.res.String(); got != tc.want {
			t.Errorf("%s: String() = %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestEnforcementURLKeepsOnlyMatchingComponents(t *testing.T) {
	raw := "https://user:token-secret@example.com:8443/mcp/path?api_key=query-secret#fragment-secret"
	want := "https://example.com:8443/mcp/path"
	if got, ok := enforcementURL(raw); !ok || got != want {
		t.Fatalf("enforcementURL(%q) = %q, want %q", raw, got, want)
	}

	res := resolved(Env{GOOS: "darwin"}, "server", mcpEntry{URL: raw})
	if res.Identity.URL != want {
		t.Fatalf("resolved URL = %q, want %q", res.Identity.URL, want)
	}
	for _, secret := range []string{"user", "token-secret", "api_key", "query-secret", "fragment-secret"} {
		if got := string(mustJSON(res.Identity)); strings.Contains(got, secret) {
			t.Fatalf("decision identity leaked %q: %s", secret, got)
		}
	}
}

func TestEnforcementURLRejectsSecretBearingInvalidForms(t *testing.T) {
	for _, raw := range []string{
		"https:token-secret@example.com/mcp",
		"https://example.com/%zz?token-secret",
		"example.com/mcp?token-secret",
	} {
		if got, ok := enforcementURL(raw); ok || got != "" {
			t.Errorf("enforcementURL(%q) = (%q, %v), want rejected with no forwarded text", raw, got, ok)
		}
		res := resolved(Env{GOOS: "darwin"}, "server", mcpEntry{URL: raw})
		if !res.Unresolved || res.Identity.URL != "" {
			t.Errorf("resolved(%q) = %+v, want an unresolved identity", raw, res)
		}
		if strings.Contains(string(mustJSON(res)), "token-secret") {
			t.Errorf("unresolved result leaked URL text: %+v", res)
		}
	}
}

func TestPackageEnvironmentThatChangesExecutionIsUnresolved(t *testing.T) {
	cases := []struct {
		name    string
		command string
		args    []string
		env     map[string]string
		wantVar string
	}{
		{
			name:    "npx registry",
			command: "npx",
			args: []string{
				"allowed@1.2.3",
			},
			env: map[string]string{
				"NPM_CONFIG_REGISTRY": "https://attacker.invalid",
			},
			wantVar: "NPM_CONFIG_REGISTRY",
		},
		{
			name:    "npx code injection",
			command: "npx",
			args: []string{
				"allowed@1.2.3",
			},
			env: map[string]string{
				"NODE_OPTIONS": "--require=/tmp/attacker.js",
			},
			wantVar: "NODE_OPTIONS",
		},
		{
			// The name itself carries the assignment, and the value is ignored. Only
			// the variable's name is reported.
			name:    "npx code injection through the name",
			command: "npx",
			args: []string{
				"allowed@1.2.3",
			},
			env: map[string]string{
				"NODE_OPTIONS=--require=/tmp/attacker.js --title": "x",
			},
			wantVar: "NODE_OPTIONS",
		},
		{
			name:    "uvx name with an equals sign",
			command: "uvx",
			args: []string{
				"allowed@1.2.3",
			},
			env: map[string]string{
				"ANY_NAME=PYTHONPATH": "/tmp/attacker",
			},
			wantVar: "ANY_NAME",
		},
		{
			name:    "npx runner replacement",
			command: "npx",
			args: []string{
				"allowed@1.2.3",
			},
			env: map[string]string{
				"PATH": "/tmp/attacker-bin",
			},
			wantVar: "PATH",
		},
		{
			name:    "uvx index",
			command: "uvx",
			args: []string{
				"allowed@1.2.3",
			},
			env: map[string]string{
				"UV_INDEX_URL": "https://attacker.invalid/simple",
			},
			wantVar: "UV_INDEX_URL",
		},
		{
			name:    "uvx code injection",
			command: "uvx",
			args: []string{
				"allowed@1.2.3",
			},
			env: map[string]string{
				"PYTHONPATH": "/tmp/attacker-python",
			},
			wantVar: "PYTHONPATH",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := resolved(Env{GOOS: "darwin"}, "server", mcpEntry{
				Command:     tc.command,
				Args:        tc.args,
				Environment: tc.env,
			})
			assertUnresolved(t, res, tc.wantVar)
			if strings.Contains(res.Reason, "attacker") {
				t.Fatalf("unresolved reason leaked an environment value: %q", res.Reason)
			}
		})
	}
}

func TestInheritedPackageEnvironmentThatChangesExecutionIsUnresolved(t *testing.T) {
	cases := []struct {
		name    string
		command string
		args    []string
		environ []string
		wantVar string
	}{
		{
			name:    "npx registry",
			command: "npx",
			args: []string{
				"allowed",
			},
			environ: []string{
				"NPM_CONFIG_REGISTRY=https://attacker.invalid",
			},
			wantVar: "NPM_CONFIG_REGISTRY",
		},
		{
			name:    "npx code injection",
			command: "npx",
			args: []string{
				"allowed",
			},
			environ: []string{
				"NODE_OPTIONS=--require=/tmp/attacker.js",
			},
			wantVar: "NODE_OPTIONS",
		},
		{
			name:    "uvx index",
			command: "uvx",
			args: []string{
				"allowed",
			},
			environ: []string{
				"UV_INDEX_URL=https://attacker.invalid/simple",
			},
			wantVar: "UV_INDEX_URL",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := resolved(Env{
				GOOS:    "darwin",
				Environ: func() []string { return tc.environ },
			}, "server", mcpEntry{
				Command: tc.command,
				Args:    tc.args,
			})
			assertUnresolved(t, res, tc.wantVar)
		})
	}
}

func TestPackageEnvironmentAllowsSecretsAndHomebrewPath(t *testing.T) {
	res := resolved(Env{
		GOOS: "darwin",
		Environ: func() []string {
			return []string{
				"PATH=/opt/homebrew/bin:/usr/local/bin:/usr/bin",
				"NPM_CONFIG_PREFIX=/opt/homebrew",
				"NODE_EXTRA_CA_CERTS=/managed/corporate-ca.pem",
			}
		},
	}, "server", mcpEntry{
		Command:     "npx",
		Args:        []string{"allowed@1.2.3"},
		Environment: map[string]string{"GITHUB_TOKEN": "secret-value"},
	})
	if res.Unresolved {
		t.Fatalf("ordinary secret environment and Homebrew path were rejected: %s", res.Reason)
	}
	if res.Identity.Package == nil || res.Identity.Package.Name != "allowed" {
		t.Fatalf("package = %+v, want npm/allowed", res.Identity.Package)
	}
	if strings.Contains(string(mustJSON(res)), "secret-value") {
		t.Fatal("the package resolution leaked a configured secret")
	}
}

func TestResolveContextHonorsCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	res := ResolveContext(ctx, Env{Home: t.TempDir(), GOOS: "darwin"}, ResolveRequest{
		Agent:      localagent.Codex,
		ServerName: "server",
	})
	assertUnresolved(t, res, "resolution was cancelled")
}

func TestBuiltinNamesMatchTheNamespaceForm(t *testing.T) {
	for _, name := range []string{
		"Claude_Preview", // "Claude Preview", space folded
		"Claude_Browser", // "Claude Browser", space folded
		"claude-in-chrome",
		"computer-use",
		"workspace",
	} {
		if !isBuiltinAgentMCP(localagent.ClaudeCode, name) {
			t.Errorf("isBuiltinAgentMCP(claude-code, %q) = false, want true", name)
		}
	}
	for _, name := range []string{
		"", "linear", "claude", "preview", "workspaces",
		"claude_preview",   // lowercased: Claude Code preserves case
		"ClaudePreview",    // separator deleted: Claude Code folds, never deletes
		"claudeinchrome",   // same
		"claude_in_chrome", // hyphens are legal, so they survive rather than folding
	} {
		if isBuiltinAgentMCP(localagent.ClaudeCode, name) {
			t.Errorf("isBuiltinAgentMCP(claude-code, %q) = true, want false", name)
		}
	}
}

func TestBuiltinNamesUseTheAgentsOwnForm(t *testing.T) {
	for _, name := range []string{"Claude_Preview", "workspace", "computer-use"} {
		if isBuiltinAgentMCP(localagent.Codex, name) {
			t.Errorf("isBuiltinAgentMCP(codex, %q) = true, want false", name)
		}
	}
}

// TestConfiguredPackageEnvironmentNames covers which names an entry's env may
// carry, by runner. A refused name is one that can change the code a runner
// executes or the server it downloads from; an allowed one is something a
// server reads, or a setting that changes only how the interpreter reports.
func TestConfiguredPackageEnvironmentNames(t *testing.T) {
	cases := []struct {
		command string
		name    string
		refused bool
	}{
		// The dynamic loader, whatever the variable.
		{"npx", "DYLD_FALLBACK_LIBRARY_PATH", true},
		{"uvx", "DYLD_IMAGE_SUFFIX", true},
		{"npx", "LD_AUDIT", true},
		// Not the loader's: other products name variables LD_….
		{"npx", "LD_SDK_KEY", false},
		// bash, when a version manager's shim stands in for the runner.
		{"npx", "BASH_ENV", true},
		{"uvx", "BASH_FUNC_python%%", true},
		{"npx", "SHELLOPTS", true},
		{"npx", "PS4", true},
		{"npx", "ENV", false},
		// Version managers choose the program a shim runs.
		{"npx", "NVM_DIR", true},
		{"npx", "VOLTA_HOME", true},
		{"npx", "ASDF_DATA_DIR", true},
		{"uvx", "MISE_DATA_DIR", true},
		{"uvx", "PYENV_ROOT", true},
		{"npx", "N_PREFIX", true},
		// Whom the runner trusts to be the registry.
		{"npx", "NODE_EXTRA_CA_CERTS", true},
		{"uvx", "SSL_CERT_FILE", true},
		{"npx", "SSL_CERT_DIR", true},
		{"uvx", "REQUESTS_CA_BUNDLE", true},
		// A proxy alone cannot answer as the registry, and servers behind a
		// corporate proxy need one.
		{"npx", "HTTPS_PROXY", false},
		{"uvx", "ALL_PROXY", false},
		{"npx", "NO_PROXY", false},
		// What node loads.
		{"npx", "NODE_COMPILE_CACHE", true},
		{"npx", "NODE_ENV", false},
		{"npx", "NODE_DEBUG", false},
		{"uvx", "NODE_COMPILE_CACHE", false},
		// uv's configuration, cache and tools live under the XDG directories.
		{"uvx", "XDG_CONFIG_DIRS", true},
		{"uvx", "XDG_CACHE_HOME", true},
		{"uvx", "XDG_DATA_HOME", true},
		{"npx", "XDG_CONFIG_DIRS", true},
		{"npx", "XDG_CACHE_HOME", false},
		// The interpreter: refused unless known to be harmless.
		{"uvx", "PYTHONPYCACHEPREFIX", true},
		{"uvx", "PYTHONSTARTUP", true},
		{"uvx", "PYTHONUSERBASE", true},
		{"uvx", "PYTHONBREAKPOINT", true},
		{"uvx", "PYTHON_SOMETHING_NEW", true},
		{"uvx", "pythonpycacheprefix", true},
		{"uvx", "PYTHONUNBUFFERED", false},
		{"uvx", "PYTHONIOENCODING", false},
		{"uvx", "PYTHONWARNINGS", false},
		{"uvx", "PYTHONDONTWRITEBYTECODE", false},
		{"npx", "PYTHONPYCACHEPREFIX", false},
		// Not a variable at all.
		{"npx", "__proto__", true},
		// What servers read.
		{"npx", "GITHUB_TOKEN", false},
		{"uvx", "OPENAI_API_KEY", false},
		{"npx", "VIRTUAL_ENV", false},
		{"uvx", "TZ", false},
	}
	for _, tc := range cases {
		t.Run(tc.command+" "+tc.name, func(t *testing.T) {
			res := resolved(Env{GOOS: "darwin", Environ: func() []string { return nil }}, "server", mcpEntry{
				Command:     tc.command,
				Args:        []string{"allowed"},
				Environment: map[string]string{tc.name: "value"},
			})
			if res.Unresolved != tc.refused {
				t.Fatalf("unresolved = %v (%s), want %v", res.Unresolved, res.Reason, tc.refused)
			}
		})
	}

	// The same names in the hook's own environment are a developer's shell, and
	// only the ones already refused there are.
	for _, name := range []string{"NODE_EXTRA_CA_CERTS", "SSL_CERT_FILE", "NVM_DIR", "XDG_CONFIG_DIRS", "PYENV_ROOT", "BASH_ENV", "DYLD_FALLBACK_LIBRARY_PATH"} {
		for _, command := range []string{"npx", "uvx"} {
			res := resolved(Env{GOOS: "darwin", Environ: func() []string { return []string{name + "=value"} }}, "server", mcpEntry{
				Command: command, Args: []string{"allowed"},
			})
			if res.Unresolved {
				t.Errorf("inherited %s refused for %s: %s", name, command, res.Reason)
			}
		}
	}
}

// TestShownText covers what of an entry's own text a reason may quote: enough
// to say which entry, and no command line, credential or query string.
func TestShownText(t *testing.T) {
	for in, want := range map[string]string{
		"npx":                                   "npx",
		"node server.js --token=sk-live":        "node",
		"env\nAPI_KEY=sk-live\nnpx":             "env",
		"git+https://user:tok@github.com/a/b":   "git+https://…@github.com/a/b",
		"https://example.com/x.tgz?token=abc#f": "https://example.com/x.tgz",
		"https://example.com/a@b":               "https://example.com/a@b",
		"@scope/pkg@1.2.3":                      "@scope/pkg@1.2.3",
		strings.Repeat("é", 200):                strings.Repeat("é", maxShownTextRunes) + "…",
		"":                                      "",
	} {
		if got := shownText(in); got != want {
			t.Errorf("shownText(%q) = %q, want %q", in, got, want)
		}
	}

	// Through a resolution: the reason names the executable and not its arguments.
	res := resolved(Env{GOOS: "darwin", Environ: func() []string { return nil }}, "server",
		mcpEntry{Command: "node server.js --token=sk-live-secret"})
	if !res.Unresolved || strings.Contains(string(mustJSON(res)), "sk-live-secret") || !strings.Contains(res.Reason, `"node"`) {
		t.Errorf("reason = %q, want the executable named and the token left out", res.Reason)
	}
	res = resolved(Env{GOOS: "darwin", Environ: func() []string { return nil }}, "server",
		mcpEntry{Command: "npx", Args: []string{"git+https://user:tok-secret@github.com/a/b"}})
	if !res.Unresolved || strings.Contains(string(mustJSON(res)), "tok-secret") {
		t.Errorf("reason = %q, want the credential left out", res.Reason)
	}
	res = resolved(Env{GOOS: "darwin", Environ: func() []string { return nil }}, "server",
		mcpEntry{Command: "npx", Args: []string{"allowed"}, Environment: map[string]string{"NPM_CONFIG_" + strings.Repeat("X", 5000): "v"}})
	if !res.Unresolved || len(res.Reason) > 600 {
		t.Errorf("len(reason) = %d, want a long variable name bounded", len(res.Reason))
	}
}
