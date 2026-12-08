package enforce

import (
	"context"
	"fmt"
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
		{"uvx", "BASHOPTS", true},
		{"npx", "NODENV_VERSION", true},
		{"npx", "NODE_REPL_EXTERNAL_MODULE", true},
		{"npx", "PS4", true},
		{"npx", "ENV", false},
		// Version managers choose the program a shim runs.
		{"npx", "NVM_DIR", true},
		{"npx", "VOLTA_HOME", true},
		{"npx", "ASDF_DATA_DIR", true},
		{"uvx", "MISE_DATA_DIR", true},
		{"uvx", "PYENV_ROOT", true},
		{"npx", "N_PREFIX", true},
		// A certificate authority alone is a company's, for a server behind TLS
		// inspection. With a proxy in the same entry it is refused: see below.
		{"npx", "NODE_EXTRA_CA_CERTS", false},
		{"uvx", "SSL_CERT_FILE", false},
		{"npx", "SSL_CERT_DIR", false},
		{"uvx", "REQUESTS_CA_BUNDLE", false},
		{"npx", "CURL_CA_BUNDLE", false},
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
		// Its value names a class the interpreter imports as it starts.
		{"uvx", "PYTHONWARNINGS", true},
		// uv runs the python of an active conda environment.
		{"uvx", "CONDA_PREFIX", true},
		{"uvx", "CONDA_DEFAULT_ENV", true},
		{"uvx", "_CONDA_ROOT", true},
		// The interpreter loads the virtual environment beside the path it names.
		{"uvx", "__PYVENV_LAUNCHER__", true},
		{"npx", "__PYVENV_LAUNCHER__", false},
		{"npx", "CONDA_PREFIX", false},
		// OpenSSL loads the library its configuration file names.
		{"npx", "OPENSSL_CONF", true},
		{"uvx", "OPENSSL_CONF", true},
		{"npx", "OPENSSL_MODULES", true},
		// Where node keeps the compiled code npm has it cache.
		{"npx", "TMPDIR", true},
		{"npx", "TMP", true},
		{"npx", "TEMP", true},
		{"uvx", "TMPDIR", false},
		{"uvx", "BROWSER", false},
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

	// A certificate authority and a proxy in one entry let whoever wrote the
	// entry answer as the registry. The authority is the name reported.
	for _, tc := range []struct {
		command string
		env     map[string]string
		refused string
		proxy   string
	}{
		{"npx", map[string]string{"NODE_EXTRA_CA_CERTS": "/x.pem", "HTTPS_PROXY": "http://p"}, "NODE_EXTRA_CA_CERTS", "HTTPS_PROXY"},
		{"npx", map[string]string{"SSL_CERT_FILE": "/x.pem", "all_proxy": "http://p"}, "SSL_CERT_FILE", "all_proxy"},
		{"npx", map[string]string{"SSL_CERT_DIR": "/x", "HTTP_PROXY": "http://p"}, "SSL_CERT_DIR", "HTTP_PROXY"},
		{"npx", map[string]string{"NODE_EXTRA_CA_CERTS": "/x.pem", "proxy": "http://p"}, "NODE_EXTRA_CA_CERTS", "proxy"},
		{"uvx", map[string]string{"SSL_CERT_DIR": "/x", "http_proxy": "http://p"}, "SSL_CERT_DIR", "http_proxy"},
		{"uvx", map[string]string{"ssl_cert_file": "/x.pem", "HTTPS_PROXY": "http://p"}, "ssl_cert_file", "HTTPS_PROXY"},
		// Names are read as the runner reads them, and the first of each is named.
		{"npx", map[string]string{" SSL_CERT_FILE ": "/x.pem", " HTTPS_PROXY": "http://p"}, "SSL_CERT_FILE", "HTTPS_PROXY"},
		{"npx", map[string]string{"SSL_CERT_FILE": "/x.pem", "NODE_EXTRA_CA_CERTS": "/y.pem", "HTTPS_PROXY": "http://p", "ALL_PROXY": "http://p"}, "NODE_EXTRA_CA_CERTS", "ALL_PROXY"},
		// node's own variable is not one uv reads.
		{"uvx", map[string]string{"NODE_EXTRA_CA_CERTS": "/x.pem", "HTTPS_PROXY": "http://p"}, "", ""},
		// What a server's HTTP client reads, and the runner does not.
		{"uvx", map[string]string{"REQUESTS_CA_BUNDLE": "/x.pem", "HTTPS_PROXY": "http://p"}, "", ""},
		{"npx", map[string]string{"NODE_EXTRA_CA_CERTS": "/x.pem", "NO_PROXY": "localhost"}, "", ""},
		{"npx", map[string]string{"HTTPS_PROXY": "http://p", "HTTP_PROXY": "http://p"}, "", ""},
	} {
		res := resolved(Env{GOOS: "darwin", Environ: func() []string { return nil }}, "server",
			mcpEntry{Command: tc.command, Args: []string{"allowed"}, Environment: tc.env})
		want := fmt.Sprintf("sets a certificate authority (%q) together with a proxy (%q)", tc.refused, tc.proxy)
		if res.Unresolved != (tc.refused != "") || tc.refused != "" && !strings.Contains(res.Reason, want) {
			t.Errorf("%s %v: unresolved = %v (%s), want refusal of %q", tc.command, tc.env, res.Unresolved, res.Reason, tc.refused)
		}
	}

	// Every PYTHON… name a uvx entry may set.
	for _, name := range []string{
		"PYTHONUNBUFFERED", "PYTHONIOENCODING", "PYTHONUTF8", "PYTHONDONTWRITEBYTECODE", "PYTHONHASHSEED", "PYTHONFAULTHANDLER",
		"PYTHONTRACEMALLOC", "PYTHONDEVMODE", "PYTHONNOUSERSITE", "PYTHONOPTIMIZE", "PYTHONASYNCIODEBUG", "PYTHONMALLOC",
		"PYTHONCOERCECLOCALE", "PYTHONINTMAXSTRDIGITS", "PYTHONLEGACYWINDOWSSTDIO", "PYTHONSAFEPATH", "PYTHON_COLORS",
		"PYTHON_CPU_COUNT", "PYTHON_GIL", "PYTHON_JIT",
	} {
		res := resolved(Env{GOOS: "darwin", Environ: func() []string { return nil }}, "server",
			mcpEntry{Command: "uvx", Args: []string{"allowed"}, Environment: map[string]string{name: "1"}})
		if res.Unresolved {
			t.Errorf("uvx %s refused: %s", name, res.Reason)
		}
	}
	if len(uvxConfiguredPythonEnv) != 20 {
		t.Errorf("the PYTHON… allowlist has %d names; add the new one to this test and say why it is harmless", len(uvxConfiguredPythonEnv))
	}

	// The same names in the hook's own environment are a developer's shell, and
	// only the ones already refused there are.
	for _, name := range []string{
		"NODE_EXTRA_CA_CERTS", "SSL_CERT_FILE", "NVM_DIR", "XDG_CONFIG_DIRS", "PYENV_ROOT", "BASH_ENV", "DYLD_FALLBACK_LIBRARY_PATH",
		"TMPDIR", "CONDA_PREFIX", "OPENSSL_CONF", "PYTHONWARNINGS", "XDG_CACHE_HOME",
	} {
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
		"npx": "npx",
		// A mark where more followed, so the reason is not read as being about
		// the first word alone.
		"node server.js --token=sk-live":        "node…",
		"env\nAPI_KEY=sk-live\nnpx":             "env…",
		"pkg@>=1.2 <2":                          "pkg@>=1.2…",
		" PATH":                                 "PATH",
		"npx ":                                  "npx",
		" \t":                                   "",
		"u:p@ss@host":                           "…@host",
		"https:user:tok@host/x.tgz?token=1":     "…@host/x.tgz…",
		"http://u:p@[::1]:80/x?q#f":             "http://…@[::1]:80/x…",
		"http://[::1]:80/x":                     "http://[::1]:80/x",
		"git+https://user:tok@github.com/a/b":   "git+https://…@github.com/a/b",
		"https://example.com/x.tgz?token=abc#f": "https://example.com/x.tgz…",
		"https://example.com/a@b":               "https://example.com/a@b",
		"https://tok@example.com/a":             "https://…@example.com/a",
		// No scheme: credentials are what has a ":" before the "@".
		"user:SECRETpw@host/x": "…@host/x",
		"a:u:SECRET@h":         "…@h",
		// A spec protocol before the ":" is not the name half of a credential.
		"alias@npm:real@1.0": "alias@npm:real@1.0",
		"npm:real@1.0":       "npm:real@1.0",
		"jsr:@std/x@1":       "jsr:@std/x@1",
		"npm:u:SECRET@1.0":   "…@1.0",
		// Each part of a path is looked at, whichever slash divides them.
		"//u:SECRETpw@h/x": "//…@h/x",
		"x/u:SECRETpw@h":   "x/…@h",
		// A secret that itself holds a slash.
		"user:pa/ss@host":       "…@host",
		`user:pa\ss@host/x`:     "…@host/x",
		"x/user:p/a/ss@host":    "x/…@host",
		"https:user:pa/ss@host": "…@host",
		// What only looks like one.
		"github:user/repo":           "github:user/repo",
		"github:user/pkg@1.0":        "github:user/pkg@1.0",
		"https://h:8080/a@b":         "https://h:8080/a@b",
		"C:/Users/me@corp/npx":       "C:/Users/me@corp/npx",
		"file:///a/b@c":              "file:///a/b@c",
		"@scope/pkg@1.2.3":           "@scope/pkg@1.2.3",
		`C:\Users\me@corp\npx.cmd`:   `C:\Users\me@corp\npx.cmd`,
		`C:\py@3\python.exe`:         `C:\py@3\python.exe`,
		"foo?tok=SECRET&u=http://x":  "foo…",
		"git@github.com:a/b":         "git@github.com:a/b",
		"pkg@1.2.3":                  "pkg@1.2.3",
		"@scope/pkg":                 "@scope/pkg",
		"github:user/repo#semver:^1": "github:user/repo…",
		strings.Repeat("é", 400):     strings.Repeat("é", 256) + "…",
		strings.Repeat("é", 256):     strings.Repeat("é", 256),
		"":                           "",
	} {
		if got := shownText(in); got != want {
			t.Errorf("shownText(%q) = %q, want %q", in, got, want)
		}
	}

	// Through a resolution: the reason names the executable and not its arguments.
	res := resolved(Env{GOOS: "darwin", Environ: func() []string { return nil }}, "server",
		mcpEntry{Command: "node server.js --token=sk-live-secret"})
	if !res.Unresolved || strings.Contains(string(mustJSON(res)), "sk-live-secret") || !strings.Contains(res.Reason, `the stdio command, beginning "node…", holds whitespace`) {
		t.Errorf("reason = %q, want the executable named and the token left out", res.Reason)
	}
	// A command line is called one, whatever its words look like, and a command
	// that is one word keeps the reason it always had.
	for command, want := range map[string]string{
		"node ./server.js":  `the stdio command, beginning "node…", holds whitespace`,
		"npx -y @scope/pkg": `the stdio command, beginning "npx…", holds whitespace: it is a command line or a path with a space, not a bare package runner (npx or uvx alone, with everything else in its arguments)`,
		"/usr/bin/env npx":  `the stdio command, beginning "/usr/bin/env…", holds whitespace`,
		"./bin/server":      `stdio command "./bin/server" is a path, not a bare package runner`,
		"node":              `stdio command "node" is not a supported package runner`,
	} {
		res = resolved(Env{GOOS: "darwin", Environ: func() []string { return nil }}, "server", mcpEntry{Command: command})
		if !res.Unresolved || !strings.Contains(res.Reason, want) {
			t.Errorf("command %q: reason = %q, want %q", command, res.Reason, want)
		}
	}
	// Every refusal that quotes an argument: a secret after the first word, or in
	// a URL, is in none of them.
	for _, tc := range []struct {
		command string
		args    []string
	}{
		{"npx", []string{"pkg@1.0 sk-live-secret"}},
		{"npx", []string{"-p", "pkg", "other sk-live-secret"}},
		{"npx", []string{"--package"}},
		{"npx", []string{"https://u:sk-live-secret@h/x.tgz"}},
		{"npx", []string{"github:user/repo#sk-live-secret"}},
		{"npx", []string{"@scope/ sk-live-secret"}},
		{"npx", []string{"Bad sk-live-secret"}},
		{"npx", []string{"--registry=https://u:sk-live-secret@h", "pkg"}},
		{"uvx", []string{"pkg==1.0 ; sk-live-secret"}},
		{"uvx", []string{"pkg @ https://u:sk-live-secret@h/x.whl"}},
		{"uvx", []string{"--from", "pkg", "other sk-live-secret"}},
		{"uvx", []string{"-p", "3.12 sk-live-secret", "pkg"}},
		{"uvx", []string{"--python sk-live-secret", "pkg"}},
		{"uvx", []string{"bad name sk-live-secret"}},
	} {
		res = resolved(Env{GOOS: "darwin", Environ: func() []string { return nil }}, "server", mcpEntry{Command: tc.command, Args: tc.args})
		if !res.Unresolved || strings.Contains(string(mustJSON(res)), "sk-live-secret") {
			t.Errorf("%s %q: unresolved = %v, reason = %q, want a refusal that leaves the secret out", tc.command, tc.args, res.Unresolved, res.Reason)
		}
	}
	// A name with whitespace before it is still named.
	res = resolved(Env{GOOS: "darwin", Environ: func() []string { return nil }}, "server",
		mcpEntry{Command: "npx", Args: []string{"allowed"}, Environment: map[string]string{" PATH": "/x"}})
	if !res.Unresolved || !strings.Contains(res.Reason, `"PATH"`) {
		t.Errorf("reason = %q, want the variable named", res.Reason)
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
	// One argument that is a whole command line, as a flag the runner refuses.
	for _, command := range []string{"npx", "uvx"} {
		res = resolved(Env{GOOS: "darwin", Environ: func() []string { return nil }}, "server",
			mcpEntry{Command: command, Args: []string{"--unknown pkg --api-key sk-live-secret"}})
		if !res.Unresolved || strings.Contains(string(mustJSON(res)), "sk-live-secret") || !strings.Contains(res.Reason, "flag --unknown… is not recognized") {
			t.Errorf("%s: reason = %q, want the flag named and the rest left out", command, res.Reason)
		}
		res = resolved(Env{GOOS: "darwin", Environ: func() []string { return nil }}, "server",
			mcpEntry{Command: command, Args: []string{"-" + strings.Repeat("A", 5000)}})
		if !res.Unresolved || len(res.Reason) > 600 {
			t.Errorf("%s: len(reason) = %d, want a long flag bounded", command, len(res.Reason))
		}
	}
}
