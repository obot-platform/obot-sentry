package enforce

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"unicode"

	"github.com/obot-platform/obot/apiclient/types"
)

// Package-runner identity is derived from a configuration entry, but both npx
// and uvx also accept environment variables that can redirect package resolution
// or inject code before the named package starts. These checks deliberately do
// not inspect executable ownership: user-local and Homebrew installations are
// valid. They constrain only configured and inherited process environment.

var commonConfiguredPackageEnv = map[string]struct{}{
	"PATH":                  {}, // selects a different npx/uvx executable
	"PATHEXT":               {}, // changes Windows executable selection
	"COMSPEC":               {}, // changes the command processor for .cmd shims
	"LD_PRELOAD":            {}, // injects a library before the runner starts
	"LD_LIBRARY_PATH":       {}, // redirects native library loading
	"DYLD_INSERT_LIBRARIES": {},
	"DYLD_LIBRARY_PATH":     {},
	"DYLD_FRAMEWORK_PATH":   {},
	"HOME":                  {}, // redirects per-user package-manager config
	"USERPROFILE":           {},
	"APPDATA":               {},
	"LOCALAPPDATA":          {},
	"XDG_CONFIG_HOME":       {},
	// A second place uv reads uv.toml from, which can name another index. Run
	// with uvx 0.13: a uv.toml under it sent the package request to that index.
	"XDG_CONFIG_DIRS": {},
	"LD_AUDIT":        {}, // loads a library into the runner, as LD_PRELOAD does
	// bash reads these before a script's first line, and exported functions
	// replace the commands it runs. npx and uvx are shell scripts when a version
	// manager's shim stands in for them.
	"BASH_ENV":  {},
	"SHELLOPTS": {},
	"BASHOPTS":  {},
	"PS4":       {},
	"N_PREFIX":  {}, // where the n version manager finds node
	// Not a variable. An agent written in JavaScript that copies its
	// configured env by assignment makes the value the prototype of the
	// environment it passes on, and every name in it a variable. Names are
	// upper-cased before they are looked up here.
	"__PROTO__": {},
}

// commonConfiguredPackageEnvPrefixes are families of variables, refused whole
// in a configured entry: the dynamic loader's on macOS, exported bash
// functions, and the settings of version managers whose shims stand in for npx
// and uvx and choose the program that really runs.
var commonConfiguredPackageEnvPrefixes = []string{
	"DYLD_", "BASH_FUNC_", "ASDF_", "MISE_", "VOLTA_", "NVM_", "NODENV_", "PYENV_",
	// OpenSSL reads a configuration file named by OPENSSL_CONF, and loads the
	// library a provider section of it names. Run with npx 11 and uvx 0.13: a
	// library named that way was loaded into the runner and into the server.
	"OPENSSL_",
}

// npxConfiguredPackageEnv are refused in a configured npx entry only. Like
// NODE_OPTIONS they change what node loads or whom it trusts, but a developer's
// own shell sets them for ordinary reasons, so an inherited one is left alone.
var npxConfiguredPackageEnv = map[string]struct{}{
	"NODE_COMPILE_CACHE":        {}, // a directory of compiled code node loads in place of source
	"NODE_REPL_EXTERNAL_MODULE": {},
	// npm turns node's compile cache on, and with no NODE_COMPILE_CACHE node
	// keeps it under the temporary directory. So these name the same directory
	// of compiled code by another route. Run with npx 11 on node 24: the cache
	// was created under TMPDIR, and a forged entry in such a cache ran in place
	// of the module's source.
	"TMPDIR": {},
	"TMP":    {},
	"TEMP":   {},
}

// Certificate authorities a runner trusts for the registry, and the proxies it
// reaches the registry through. Either alone is ordinary on a managed network:
// an entry names the company's authority so that a server works behind TLS
// inspection, or the company's proxy. Together, in one entry, they let whoever
// wrote the entry answer as the registry, so that pair is what is refused.
// The variables that only a server's own HTTP client reads, such as
// REQUESTS_CA_BUNDLE, are not here: the runners do not read them.
var (
	npxCertificateAuthorityEnv = map[string]struct{}{
		"NODE_EXTRA_CA_CERTS": {},
		"SSL_CERT_FILE":       {},
		"SSL_CERT_DIR":        {},
	}
	uvxCertificateAuthorityEnv = map[string]struct{}{
		"SSL_CERT_FILE": {},
		"SSL_CERT_DIR":  {},
	}
	registryProxyEnv = map[string]struct{}{
		"HTTP_PROXY":  {},
		"HTTPS_PROXY": {},
		"ALL_PROXY":   {},
		"PROXY":       {}, // npm's fallback, for a registry that is not https
	}
)

// uvxConfiguredPythonEnv are the PYTHON… variables a configured uvx entry may
// set: ones that change how the interpreter reports or buffers, not what it
// loads. Every other PYTHON… name is refused, because the interpreter keeps
// adding ones that name code or places to load it from. Run with uvx 0.13:
// PYTHONPYCACHEPREFIX reached the tool's interpreter, which then reads compiled
// modules from that directory.
//
// PYTHONWARNINGS is not here, though "ignore" is a common value. Its value
// names a warning category, which the interpreter imports as it starts, and
// importing a standard-library module can do anything that module does: run
// with uvx 0.13, a category in antigravity opened a web browser, which is
// whatever program BROWSER names. Only names are read here, so a harmless value
// cannot be told from that one.
var uvxConfiguredPythonEnv = map[string]struct{}{
	"PYTHONUNBUFFERED":         {},
	"PYTHONIOENCODING":         {},
	"PYTHONUTF8":               {},
	"PYTHONDONTWRITEBYTECODE":  {},
	"PYTHONHASHSEED":           {},
	"PYTHONFAULTHANDLER":       {},
	"PYTHONTRACEMALLOC":        {},
	"PYTHONDEVMODE":            {},
	"PYTHONNOUSERSITE":         {},
	"PYTHONOPTIMIZE":           {},
	"PYTHONASYNCIODEBUG":       {},
	"PYTHONMALLOC":             {},
	"PYTHONCOERCECLOCALE":      {},
	"PYTHONINTMAXSTRDIGITS":    {},
	"PYTHONLEGACYWINDOWSSTDIO": {},
	"PYTHONSAFEPATH":           {},
	"PYTHON_COLORS":            {},
	"PYTHON_CPU_COUNT":         {},
	"PYTHON_GIL":               {},
	"PYTHON_JIT":               {},
}

var commonInheritedPackageEnv = map[string]struct{}{
	"LD_PRELOAD":            {},
	"LD_LIBRARY_PATH":       {},
	"DYLD_INSERT_LIBRARIES": {},
	"DYLD_LIBRARY_PATH":     {},
	"DYLD_FRAMEWORK_PATH":   {},
}

var npxExactPackageEnv = map[string]struct{}{
	"NODE_OPTIONS":                 {},
	"NODE_PATH":                    {},
	"NODE_TLS_REJECT_UNAUTHORIZED": {},
}

var uvxExactPackageEnv = map[string]struct{}{
	"PYTHONHOME": {},
	"PYTHONPATH": {},
}

// Inherited package-manager configuration is intentionally narrower than the
// configured-entry check. Developer shells commonly carry identity-neutral
// settings such as NPM_CONFIG_PREFIX or UV_NO_CACHE; rejecting every prefix
// member would break those installations. These are the inherited values that
// directly redirect a source or inject execution behavior.
var npxInheritedConfigEnv = map[string]struct{}{
	"NPM_CONFIG_REGISTRY":     {},
	"NPM_CONFIG_USERCONFIG":   {},
	"NPM_CONFIG_GLOBALCONFIG": {},
	"NPM_CONFIG_NODE_OPTIONS": {},
	"NPM_CONFIG_SCRIPT_SHELL": {},
	"NPM_CONFIG_SHELL":        {},
	"COREPACK_NPM_REGISTRY":   {},
}

var uvxInheritedConfigEnv = map[string]struct{}{
	"UV_INDEX":              {},
	"UV_INDEX_URL":          {},
	"UV_DEFAULT_INDEX":      {},
	"UV_EXTRA_INDEX_URL":    {},
	"UV_FIND_LINKS":         {},
	"UV_KEYRING_PROVIDER":   {},
	"UV_CONSTRAINT":         {},
	"UV_OVERRIDE":           {},
	"UV_PROJECT":            {},
	"UV_DIRECTORY":          {},
	"UV_PYTHON":             {},
	"UV_TOOL_DIR":           {},
	"UV_PYTHON_INSTALL_DIR": {},
}

func unsafeConfiguredPackageEnv(run runner, env map[string]string) (string, bool) {
	for _, name := range slices.Sorted(maps.Keys(env)) {
		if packageEnvAffectsIdentity(run, name, true) {
			return name, true
		}
	}
	return "", false
}

// registryStandInEnv finds a certificate authority and a proxy set in the same
// entry, and returns the first of each by name.
func registryStandInEnv(run runner, env map[string]string) (authority, proxy string, ok bool) {
	authorities := npxCertificateAuthorityEnv
	if run == runnerUVX {
		authorities = uvxCertificateAuthorityEnv
	}
	for _, name := range slices.Sorted(maps.Keys(env)) {
		upper := strings.ToUpper(strings.TrimSpace(name))
		if _, found := authorities[upper]; found && authority == "" {
			authority = name
		}
		if _, found := registryProxyEnv[upper]; found && proxy == "" {
			proxy = name
		}
	}
	return authority, proxy, authority != "" && proxy != ""
}

// malformedPackageEnvName finds a configured name that is not a variable's name
// at all, and returns the part of it that is.
//
// A process environment is a list of NAME=value strings, and an agent builds
// each from a configured name and its value. A name that holds "=" is
// therefore another variable: {"NODE_OPTIONS=--require x": "y"} sets
// NODE_OPTIONS, and would pass a check of the whole name. Probed on
// cursor-agent 2026.12.04, where a server started with a variable set this
// way. No variable's name holds "=", or a NUL, so such an entry is refused
// whatever it would set. Only the part before it is returned: the rest is a
// value, which never leaves the device.
func malformedPackageEnvName(env map[string]string) (string, bool) {
	for _, name := range slices.Sorted(maps.Keys(env)) {
		if i := strings.IndexAny(name, "=\x00"); i >= 0 {
			return shownText(name[:i]), true
		}
	}
	return "", false
}

func unsafeInheritedPackageEnv(run runner, environ []string) (string, bool) {
	names := make([]string, 0, len(environ))
	for _, assignment := range environ {
		name, value, ok := strings.Cut(assignment, "=")
		if !ok || strings.TrimSpace(value) == "" {
			continue
		}
		if packageEnvAffectsIdentity(run, name, false) {
			names = append(names, name)
		}
	}
	if len(names) == 0 {
		return "", false
	}
	slices.Sort(names)
	return names[0], true
}

func packageEnvAffectsIdentity(run runner, name string, configured bool) bool {
	name = strings.ToUpper(strings.TrimSpace(name))
	if name == "" {
		return false
	}
	if configured {
		if _, ok := commonConfiguredPackageEnv[name]; ok {
			return true
		}
		for _, prefix := range commonConfiguredPackageEnvPrefixes {
			if strings.HasPrefix(name, prefix) {
				return true
			}
		}
	} else if _, ok := commonInheritedPackageEnv[name]; ok {
		return true
	}

	switch run {
	case runnerNPX:
		if _, ok := npxExactPackageEnv[name]; ok {
			return true
		}
		if configured {
			if _, ok := npxConfiguredPackageEnv[name]; ok {
				return true
			}
			return strings.HasPrefix(name, "NPM_CONFIG_") || strings.HasPrefix(name, "COREPACK_")
		}
		_, ok := npxInheritedConfigEnv[name]
		return ok
	case runnerUVX:
		if _, ok := uvxExactPackageEnv[name]; ok {
			return true
		}
		if configured {
			if strings.HasPrefix(name, "PYTHON") {
				_, allowed := uvxConfiguredPythonEnv[name]
				return !allowed
			}
			// uv keeps its cache, its tools and its managed interpreters under the
			// XDG directories, and reads configuration from them: the same things
			// the UV_ variables that name those places are refused for.
			if strings.HasPrefix(name, "XDG_") {
				return true
			}
			// uv looks for an interpreter in an active conda environment. Run
			// with uvx 0.13: with CONDA_PREFIX and CONDA_DEFAULT_ENV set it ran
			// the python under that prefix.
			if strings.HasPrefix(name, "CONDA_") || strings.HasPrefix(name, "_CONDA_") {
				return true
			}
			// On macOS the interpreter takes this as the path of the launcher
			// that started it, and loads the virtual environment beside it. Run
			// with uvx 0.13 and a uv-managed python: a .pth file in a directory
			// named this way ran as the interpreter started.
			if name == "__PYVENV_LAUNCHER__" {
				return true
			}
			return strings.HasPrefix(name, "UV_")
		}
		_, ok := uvxInheritedConfigEnv[name]
		return ok
	default:
		return false
	}
}

type runner int

const (
	runnerNPX runner = iota
	runnerUVX
)

func parseRunner(command string, goos string) (runner, error) {
	command = strings.TrimSpace(command)
	if command == "" {
		return 0, fmt.Errorf("the MCP server entry has no command")
	}
	if strings.ContainsFunc(command, unicode.IsSpace) {
		// A whole command line in the command field. Which of its words is a path
		// or a runner is not the point: the runner has to stand alone.
		return 0, fmt.Errorf("the stdio command, beginning %q, holds whitespace: it is a command line or a path with a space, not a bare package runner (npx or uvx alone, with everything else in its arguments)", shownText(command))
	}
	if strings.ContainsAny(command, `/\`) {
		return 0, fmt.Errorf("stdio command %q is a path, not a bare package runner", shownText(command))
	}

	name := command
	if goos == "windows" {
		// Windows resolves npx/uvx through a shim, so a config entry legitimately
		// names npx.cmd or uvx.exe, and executable names are case-insensitive.
		// Both relaxations are Windows-only: on macOS a trailing .cmd is not the
		// runner.
		name = strings.ToLower(name)
		for _, ext := range []string{".cmd", ".exe"} {
			if trimmed, ok := strings.CutSuffix(name, ext); ok {
				name = trimmed
				break
			}
		}
	}

	switch name {
	case "npx":
		return runnerNPX, nil
	case "uvx":
		return runnerUVX, nil
	default:
		return 0, fmt.Errorf("stdio command %q is not a supported package runner", shownText(command))
	}
}

// resolvePackage derives the canonical package identity a stdio MCP server
// launches, from the entry's command and arguments.
func resolvePackage(command string, args []string, goos string) (*types.AllowlistServerPackage, error) {
	run, err := parseRunner(command, goos)
	if err != nil {
		return nil, err
	}
	inv, err := runnerInvocation(run, args)
	if err != nil {
		return nil, err
	}

	var pkg *types.AllowlistServerPackage
	switch run {
	case runnerNPX:
		pkg, err = npmPackage(inv.spec)
	default:
		pkg, err = pypiPackage(inv.spec)
	}
	if err != nil {
		return nil, err
	}
	if inv.viaFlag {
		if err := checkFlagCommand(run, inv.command, pkg); err != nil {
			return nil, err
		}
	}
	return pkg, nil
}

// packageInvocation is what a package runner's arguments say about what runs.
type packageInvocation struct {
	spec string
	// viaFlag means the spec came from npx -p or uvx --from, so command is the
	// first positional.
	viaFlag bool
	command string
	// identityArgs counts the leading arguments that decide what runs.
	identityArgs int
}

// runnerInvocation parses a package runner's arguments.
func runnerInvocation(run runner, args []string) (packageInvocation, error) {
	if run == runnerNPX {
		return npxSpec(args)
	}
	return uvxSpec(args)
}

// packageIdentityArgs returns how many leading arguments decide what a stdio
// entry runs, or 0 when the command isn't a supported runner or its arguments
// don't parse.
func packageIdentityArgs(command string, args []string, goos string) int {
	run, err := parseRunner(command, goos)
	if err != nil {
		return 0
	}
	inv, err := runnerInvocation(run, args)
	if err != nil {
		return 0
	}
	return inv.identityArgs
}

// checkFlagCommand requires the command that npx -p or uvx --from runs to be the
// package's own name. Both runners run any command with the package's
// executables first on PATH, so the package alone doesn't identify what runs.
func checkFlagCommand(run runner, command string, pkg *types.AllowlistServerPackage) error {
	flag := "--from"
	if run == runnerNPX {
		flag = "--package"
	}
	if command == "" {
		return fmt.Errorf("%s %s was given no command to run", runnerName(run), flag)
	}
	var matches bool
	switch run {
	case runnerNPX:
		_, unscoped, scoped := strings.Cut(pkg.Name, "/")
		if !scoped {
			unscoped = pkg.Name
		}
		matches = command == unscoped
	default:
		matches = validPyPIName(command) == nil && canonicalPyPIName(command) == pkg.Name
	}
	if !matches {
		return fmt.Errorf("%s %s runs command %q, which is not the package's own name, so the package does not identify the code that runs",
			runnerName(run), flag, shownText(command))
	}
	return nil
}

func runnerName(run runner) string {
	if run == runnerNPX {
		return "npx"
	}
	return "uvx"
}

// npxBooleanFlags are npx flags that cannot change which package runs.
var npxBooleanFlags = map[string]struct{}{
	"-y":               {},
	"--yes":            {},
	"-q":               {},
	"--quiet":          {},
	"--silent":         {},
	"--offline":        {},
	"--prefer-offline": {},
	"--no-install":     {},
}

// npxRejectedFlags name why each disallowed npx flag defeats package identity.
// A flag that is not listed here and is not allowed above is refused as
// unrecognized, so a future npm flag fails closed rather than silently
// resolving to the wrong package.
var npxRejectedFlags = map[string]string{
	"-c":                    "runs an arbitrary command string, so the package that executes is not the positional argument",
	"--call":                "runs an arbitrary command string, so the package that executes is not the positional argument",
	"--node-options":        "can require arbitrary code into the process",
	"--registry":            "redirects where the package is fetched from",
	"--userconfig":          "redirects where the package is fetched from",
	"--globalconfig":        "redirects where the package is fetched from",
	"--prefix":              "redirects where the package is fetched from",
	"--cache":               "redirects where the package is fetched from",
	"--ignore-existing":     "changes which copy of the package runs",
	"--shell":               "runs the spec through a shell",
	"--shell-auto-fallback": "runs the spec through a shell",
	"--npm":                 "substitutes the package manager that resolves the spec",
}

// npxSpec parses npx arguments. With -p, the first positional is the command, not
// the spec. More than one -p is ambiguous.
func npxSpec(args []string) (packageInvocation, error) {
	var (
		inv        = packageInvocation{identityArgs: len(args)}
		positional string
		seen       bool
		endOfFlags bool
	)
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case endOfFlags || !strings.HasPrefix(arg, "-") || arg == "-":
			if !seen {
				seen, positional = true, arg
				inv.identityArgs = i + 1
			}
			// npx passes every later positional to the package as its own
			// arguments, so they say nothing about identity.
			endOfFlags = true
		case arg == "--":
			endOfFlags = true
		case arg == "-p" || arg == "--package":
			if inv.viaFlag {
				return packageInvocation{}, fmt.Errorf("npx was given more than one --package spec, so the MCP server is ambiguous")
			}
			if i+1 >= len(args) {
				return packageInvocation{}, fmt.Errorf("npx flag %s has no value", shownText(arg))
			}
			inv.viaFlag, inv.spec = true, args[i+1]
			i++
		case strings.HasPrefix(arg, "--package="):
			if inv.viaFlag {
				return packageInvocation{}, fmt.Errorf("npx was given more than one --package spec, so the MCP server is ambiguous")
			}
			inv.viaFlag, inv.spec = true, strings.TrimPrefix(arg, "--package=")
		default:
			if err := rejectFlag("npx", arg, npxBooleanFlags, npxRejectedFlags); err != nil {
				return packageInvocation{}, err
			}
		}
	}

	if inv.viaFlag {
		inv.command = positional
		return inv, nil
	}
	if positional == "" {
		return packageInvocation{}, fmt.Errorf("npx was given no package to run")
	}
	inv.spec = positional
	return inv, nil
}

// uvxBooleanFlags are uvx flags that cannot change which package runs.
var uvxBooleanFlags = map[string]struct{}{
	"-q":         {},
	"--quiet":    {},
	"-n":         {},
	"--no-cache": {},
	"--offline":  {},
}

// In uvx, -p means --python, not --package as in npx.
var uvxPythonFlags = map[string]struct{}{
	"-p":       {},
	"--python": {},
}

// uvxRejectedFlags name why each disallowed uvx flag defeats package identity.
var uvxRejectedFlags = map[string]string{
	"--with":              "brings additional packages into the environment, so more than the named package runs",
	"--with-editable":     "brings additional packages into the environment, so more than the named package runs",
	"--with-requirements": "brings additional packages into the environment, so more than the named package runs",
	"--index":             "redirects package resolution",
	"--index-url":         "redirects package resolution",
	"--extra-index-url":   "redirects package resolution",
	"--default-index":     "redirects package resolution",
	"--find-links":        "redirects package resolution",
	"--index-strategy":    "redirects package resolution",
	"--keyring-provider":  "redirects package resolution",
	"--constraints":       "can change which version resolves",
	"--overrides":         "can change which version resolves",
	"--refresh":           "changes which copy of the package runs",
	"--refresh-package":   "changes which copy of the package runs",
	"--isolated":          "changes the environment the package runs in",
	"--project":           "changes the environment the package runs in",
	"--no-project":        "changes the environment the package runs in",
	"--directory":         "changes the environment the package runs in",
	"--native-tls":        "changes how packages are fetched",
}

// uvxSpec parses uvx arguments. With --from, the first positional is the command,
// not the spec.
func uvxSpec(args []string) (packageInvocation, error) {
	var (
		inv        = packageInvocation{identityArgs: len(args)}
		positional string
		seen       bool
		endOfFlags bool
	)
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case endOfFlags || !strings.HasPrefix(arg, "-") || arg == "-":
			if !seen {
				seen, positional = true, arg
				inv.identityArgs = i + 1
			}
			endOfFlags = true
		case arg == "--":
			endOfFlags = true
		case arg == "--from":
			if inv.viaFlag {
				return packageInvocation{}, fmt.Errorf("uvx was given more than one --from spec, so the MCP server is ambiguous")
			}
			if i+1 >= len(args) {
				return packageInvocation{}, fmt.Errorf("uvx flag --from has no value")
			}
			inv.viaFlag, inv.spec = true, args[i+1]
			i++
		case strings.HasPrefix(arg, "--from="):
			if inv.viaFlag {
				return packageInvocation{}, fmt.Errorf("uvx was given more than one --from spec, so the MCP server is ambiguous")
			}
			inv.viaFlag, inv.spec = true, strings.TrimPrefix(arg, "--from=")
		default:
			if _, ok := uvxPythonFlags[arg]; ok {
				if i+1 >= len(args) {
					return packageInvocation{}, fmt.Errorf("uvx flag %s has no value", shownText(arg))
				}
				if err := validPythonRequest(arg, args[i+1]); err != nil {
					return packageInvocation{}, err
				}
				i++
				continue
			}
			if name, value, ok := strings.Cut(arg, "="); ok {
				if _, known := uvxPythonFlags[name]; known {
					if err := validPythonRequest(name, value); err != nil {
						return packageInvocation{}, err
					}
					continue
				}
			}
			if err := rejectFlag("uvx", arg, uvxBooleanFlags, uvxRejectedFlags); err != nil {
				return packageInvocation{}, err
			}
		}
	}

	if inv.viaFlag {
		inv.command = positional
		return inv, nil
	}
	if positional == "" {
		return packageInvocation{}, fmt.Errorf("uvx was given no package to run")
	}
	inv.spec = positional
	return inv, nil
}

// validPythonRequest refuses an interpreter path for uvx -p, because that
// interpreter runs before the package does.
func validPythonRequest(flag, value string) error {
	if value == "" || strings.HasPrefix(value, ".") || !onlyChars(value, "@.+-_!*,<>=~") {
		return fmt.Errorf("uvx flag %s value %q is not a Python version request, so the interpreter that runs the package cannot be identified", flag, shownText(value))
	}
	return nil
}

// onlyChars reports whether s holds only ASCII letters, digits, and the given
// punctuation.
func onlyChars(s, punct string) bool {
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case r < 0x80 && strings.ContainsRune(punct, r):
		default:
			return false
		}
	}
	return true
}

// rejectFlag accepts a known identity-neutral boolean flag and refuses anything
// else, with the specific reason when one is recorded.
func rejectFlag(command, arg string, allowed map[string]struct{}, rejected map[string]string) error {
	if _, ok := allowed[arg]; ok {
		return nil
	}
	name, _, hasValue := strings.Cut(arg, "=")
	if reason, ok := rejected[name]; ok {
		return fmt.Errorf("%s flag %s is not allowed: it %s", command, shownText(name), reason)
	}
	if hasValue {
		if _, ok := allowed[name]; ok {
			return fmt.Errorf("%s flag %s does not take a value", command, shownText(name))
		}
	}
	return fmt.Errorf("%s flag %s is not recognized, so the MCP server cannot be identified", command, shownText(name))
}

// rejectedSpecPrefixes are spec forms that name something other than a registry
// package: a local path, a git or archive URL, or an alias.
var rejectedSpecPrefixes = []string{".", "/", "~", "github:", "git+", "file:", "npm:", "http:", "https:"}

// checkRegistrySpec refuses a spec that does not name a published package.
func checkRegistrySpec(spec string) error {
	if spec == "" {
		return fmt.Errorf("the MCP server's package spec is empty")
	}
	if strings.Contains(spec, "://") {
		return fmt.Errorf("package spec %q is a URL, not a registry package", shownText(spec))
	}
	for _, prefix := range rejectedSpecPrefixes {
		if strings.HasPrefix(spec, prefix) {
			return fmt.Errorf("package spec %q is not a registry package", shownText(spec))
		}
	}
	return nil
}

// An allowlist entry with no version matches any version, so a version must still
// name the package. npm's "npm:other", "file:", "github:" and URL versions, and
// uv's "name @ url", install other code under the same name. These character
// sets rule them out, and also refuse npm ranges that need a space.
const (
	npmVersionPunct  = ".+-_^~<>=|*"
	pypiVersionPunct = ".+-_!*,<>=~"
)

// npmPackage parses `[@scope/]name[@version]` into a canonical npm identity.
func npmPackage(spec string) (*types.AllowlistServerPackage, error) {
	spec = strings.TrimSpace(spec)
	if err := checkRegistrySpec(spec); err != nil {
		return nil, err
	}
	// A slash outside a scope is npm's user/repo GitHub shorthand.
	if strings.Contains(spec, "/") && !strings.HasPrefix(spec, "@") {
		return nil, fmt.Errorf("package spec %q is a GitHub shorthand, not a registry package", shownText(spec))
	}

	name, version := spec, ""
	// The version separator is the first @ after the scope's slash for a scoped
	// spec, and the first @ at a non-zero index otherwise.
	searchFrom := 1
	if strings.HasPrefix(spec, "@") {
		slash := strings.Index(spec, "/")
		if slash < 0 {
			return nil, fmt.Errorf("package spec %q is a scope with no package name", shownText(spec))
		}
		searchFrom = slash + 1
	}
	if at := strings.Index(spec[searchFrom:], "@"); at >= 0 {
		cut := searchFrom + at
		name, version = spec[:cut], spec[cut+1:]
	}

	name = canonicalNPMName(name)
	if err := validNPMName(name); err != nil {
		return nil, err
	}
	if !onlyChars(version, npmVersionPunct) {
		return nil, fmt.Errorf("package spec %q has version %q, which is not a version, range or dist-tag, so it may name other code than the package", shownText(spec), shownText(version))
	}
	return &types.AllowlistServerPackage{
		Source:  types.AllowlistServerPackageSourceNPM,
		Name:    name,
		Version: version,
	}, nil
}

// pypiVersionOperators split a PEP 508 requirement into name and version,
// longest-first so `>=` wins over `>` at the same position.
//
// drop is how much of the operator is cut from the reported version: `==` is the
// exact-version form and is dropped, while every other operator is part of the
// constraint and stays in the string. Versions are reported verbatim either way
// — the evaluator compares them as exact strings, and an empty version means
// "any version".
var pypiVersionOperators = []struct {
	op   string
	drop int
}{
	{"==", 2},
	{">=", 0},
	{"<=", 0},
	{"~=", 0},
	{"!=", 0},
	{">", 0},
	{"<", 0},
}

// pypiPackage parses `name[==version]` (or another PEP 508 operator, or `@`)
// into a canonical PyPI identity.
func pypiPackage(spec string) (*types.AllowlistServerPackage, error) {
	spec = strings.TrimSpace(spec)
	if err := checkRegistrySpec(spec); err != nil {
		return nil, err
	}
	if strings.Contains(spec, "[") {
		// Extras pull additional distributions into the environment, which is the
		// same property that makes --with unacceptable.
		return nil, fmt.Errorf("package extras are not supported")
	}

	name, version := spec, ""
	cut, drop := -1, 0
	for _, o := range pypiVersionOperators {
		if i := strings.Index(spec, o.op); i > 0 && (cut < 0 || i < cut) {
			cut, drop = i, o.drop
		}
	}
	if cut < 0 {
		if i := strings.Index(spec, "@"); i > 0 {
			// `pkg@1.2.3` is uv's shorthand for an exact version, so the separator
			// is not part of the version.
			cut, drop = i, 1
		}
	}
	if cut >= 0 {
		name, version = spec[:cut], spec[cut+drop:]
	}

	if err := validPyPIName(name); err != nil {
		return nil, err
	}
	if !onlyChars(version, pypiVersionPunct) {
		return nil, fmt.Errorf("package spec %q has version %q, which is not a version or version specifier, so it may name other code than the package", shownText(spec), shownText(version))
	}
	return &types.AllowlistServerPackage{
		Source:  types.AllowlistServerPackageSourcePyPI,
		Name:    canonicalPyPIName(name),
		Version: version,
	}, nil
}

func canonicalNPMName(name string) string {
	return strings.ToLower(strings.TrimSpace(name))
}

// canonicalPyPIName applies PEP 503 normalization: lowercase, then collapse
// every run of -, _, and . to a single -. PyPI itself treats the results as the
// same project, so `Mcp_Server.Git` and `mcp-server-git` must not be two
// different strings to the evaluator.
func canonicalPyPIName(name string) string {
	name = strings.ToLower(strings.TrimSpace(name))
	var (
		b       strings.Builder
		lastSep bool
	)
	b.Grow(len(name))
	for _, r := range name {
		if r == '-' || r == '_' || r == '.' {
			if !lastSep {
				b.WriteByte('-')
				lastSep = true
			}
			continue
		}
		b.WriteRune(r)
		lastSep = false
	}
	return b.String()
}

// validNPMName checks a canonicalized npm name, which may carry a leading
// @scope/ and is otherwise restricted to lowercase alphanumerics, dot, dash, and
// underscore.
func validNPMName(name string) error {
	if name == "" {
		return fmt.Errorf("the MCP server's package spec has no package name")
	}
	body := name
	if scope, rest, ok := strings.Cut(name, "/"); ok {
		if !strings.HasPrefix(scope, "@") || len(scope) < 2 || rest == "" {
			return fmt.Errorf("package name %q is not a valid npm name", shownText(name))
		}
		if err := validNPMNameChars(scope[1:]); err != nil {
			return fmt.Errorf("package name %q is not a valid npm name", shownText(name))
		}
		body = rest
	}
	if err := validNPMNameChars(body); err != nil {
		return fmt.Errorf("package name %q is not a valid npm name", shownText(name))
	}
	return nil
}

func validNPMNameChars(s string) error {
	if s == "" {
		return fmt.Errorf("empty")
	}
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '.', r == '-', r == '_':
		default:
			return fmt.Errorf("invalid character %q", r)
		}
	}
	return nil
}

// validPyPIName checks a PyPI name before canonicalization: alphanumerics, dot,
// dash, and underscore in any case.
func validPyPIName(name string) error {
	if name == "" {
		return fmt.Errorf("the MCP server's package spec has no package name")
	}
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '-', r == '_':
		default:
			return fmt.Errorf("package name %q is not a valid PyPI name", shownText(name))
		}
	}
	return nil
}

// maxShownTextRunes bounds a piece of configuration quoted in a reason.
const maxShownTextRunes = 256

// shownText prepares a piece of an MCP entry for quoting in a reason, which is
// sent to Obot. It is there to say which entry or which spec was refused, so
// it keeps the first word, drops what a URL carries after its path and the
// credentials before its host, and is bounded, with "…" where it left something
// out. A command line, a token in a git URL or a megabyte of name tells an
// administrator nothing more.
func shownText(s string) string {
	// The first word, with a mark when more followed it, so that a reason about
	// "pkg@>=1.2…" is not read as being about "pkg@>=1.2".
	s = strings.TrimLeftFunc(s, unicode.IsSpace)
	cut := false
	if i := strings.IndexFunc(s, unicode.IsSpace); i >= 0 {
		s, cut = s[:i], strings.TrimSpace(s[i:]) != ""
	}
	// What follows "?" or "#" is a query or a fragment, wherever it is.
	if i := strings.IndexAny(s, "?#"); i >= 0 {
		s, cut = s[:i], true
	}
	// After a scheme, whatever comes before the "@" of the host is a credential.
	if scheme := strings.Index(s, "://"); scheme >= 0 {
		start := scheme + 3
		host := s[start:]
		if slash := strings.Index(host, "/"); slash >= 0 {
			host = host[:slash]
		}
		if at := strings.LastIndex(host, "@"); at >= 0 {
			s = s[:start] + "…" + s[start+at:]
		}
	}
	s = redactedAcrossParts(s)
	// Anywhere else, "name:secret@" within one part of a path is one. The parts
	// are taken apart at "/" and "\\" and put back as they were.
	var out strings.Builder
	for len(s) > 0 {
		end := strings.IndexAny(s, `/\`)
		part, sep := s, ""
		if end >= 0 {
			part, sep = s[:end], s[end:end+1]
		}
		out.WriteString(redactedPart(part))
		out.WriteString(sep)
		s = s[len(part)+len(sep):]
	}
	s = out.String()
	if runes := []rune(s); len(runes) > maxShownTextRunes {
		return string(runes[:maxShownTextRunes]) + "…"
	}
	if cut {
		s += "…"
	}
	return s
}

// redactedAcrossParts handles a secret that itself holds a "/" or "\\", as in
// "user:pa/ss@host": a part with "name:" in it and no "@" after, followed by a
// later part with the "@". Everything from that part to the "@" is replaced.
// A spec protocol, a port number, a URL scheme and a drive letter are not the
// start of one, so "github:user/repo", "host:8080/a@b", "https://h/a@b" and
// "C:\\Users\\me@corp" are left alone. Other text that fits the shape is
// replaced too: what is lost then is detail in a reason.
func redactedAcrossParts(s string) string {
	start := 0
	for start < len(s) {
		end := len(s)
		if i := strings.IndexAny(s[start:], `/\`); i >= 0 {
			end = start + i
		}
		part := s[start:end]
		colon := strings.Index(part, ":")
		if colon >= 0 && !strings.Contains(part[colon:], "@") && end < len(s) {
			prefix, secret := part[:colon], part[colon+1:]
			if i := strings.LastIndex(prefix, "@"); i >= 0 {
				prefix = prefix[i+1:]
			}
			_, protocol := specProtocols[strings.ToLower(prefix)]
			port := secret != "" && strings.Trim(secret, "0123456789") == ""
			// "C:" before a slash, or "https:" before two.
			opener := secret == "" && (len(prefix) == 1 || strings.HasPrefix(s[end:], "//"))
			if !protocol && !port && !opener {
				if at := strings.Index(s[end:], "@"); at >= 0 {
					return s[:start] + "…" + s[end+at:]
				}
			}
		}
		start = end + 1
	}
	return s
}

// specProtocols are the prefixes a package spec may carry before a ":", which
// are not the name half of a credential: "npm:real@1.0" is a package.
var specProtocols = map[string]struct{}{
	"npm": {}, "jsr": {}, "github": {}, "gitlab": {}, "bitbucket": {}, "gist": {},
	"file": {}, "link": {}, "workspace": {},
}

// redactedPart replaces "name:secret" before the last "@" of one part of a
// path. It leaves alone "pkg@1.2.3", "@scope", "git@host:path", which have no
// ":" before the "@", and "npm:real@1.0" and "alias@npm:real@1.0", where what
// precedes the ":" is a spec protocol.
func redactedPart(part string) string {
	at := strings.LastIndex(part, "@")
	if at <= 0 {
		return part
	}
	before := part[:at]
	colon := strings.Index(before, ":")
	if colon < 0 {
		return part
	}
	prefix := before[:colon]
	if i := strings.LastIndex(prefix, "@"); i >= 0 {
		prefix = prefix[i+1:]
	}
	if _, ok := specProtocols[strings.ToLower(prefix)]; ok && !strings.Contains(before[colon+1:], ":") {
		return part
	}
	return "…" + part[at:]
}
