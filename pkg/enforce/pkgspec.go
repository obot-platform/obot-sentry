package enforce

import (
	"fmt"
	"maps"
	"slices"
	"strings"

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
	names := slices.Sorted(maps.Keys(env))
	for _, name := range names {
		if packageEnvAffectsIdentity(run, name, true) {
			return name, true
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
	} else if _, ok := commonInheritedPackageEnv[name]; ok {
		return true
	}

	switch run {
	case runnerNPX:
		if _, ok := npxExactPackageEnv[name]; ok {
			return true
		}
		if configured {
			return strings.HasPrefix(name, "NPM_CONFIG_") || strings.HasPrefix(name, "COREPACK_")
		}
		_, ok := npxInheritedConfigEnv[name]
		return ok
	case runnerUVX:
		if _, ok := uvxExactPackageEnv[name]; ok {
			return true
		}
		if configured {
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
	if strings.ContainsAny(command, `/\`) {
		return 0, fmt.Errorf("stdio command %q is a path, not a bare package runner", command)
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
		return 0, fmt.Errorf("stdio command %q is not a supported package runner", command)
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

// packageInvocation is what a package runner's arguments say about the code it
// runs.
type packageInvocation struct {
	// spec is the package spec.
	spec string
	// viaFlag reports that the spec came from npx's -p/--package or uvx's --from.
	// The first positional is then not the package but the command to run, which
	// is command.
	viaFlag bool
	command string
	// identityArgs is how many leading arguments decide what runs: the runner's
	// flags, the spec, and the command. Every later argument is passed to the
	// server as its own.
	identityArgs int
}

// runnerInvocation parses a package runner's arguments.
func runnerInvocation(run runner, args []string) (packageInvocation, error) {
	if run == runnerNPX {
		return npxSpec(args)
	}
	return uvxSpec(args)
}

// packageIdentityArgs returns how many of a stdio entry's leading arguments
// decide what it runs: the runner's flags, the package spec, and the command
// named after npx -p or uvx --from. It is zero for a command that is not a
// supported runner, or whose arguments do not parse; such an entry is
// unresolved for that reason, whatever its arguments hold.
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

// checkFlagCommand checks the command that npx -p/--package or uvx --from runs.
//
// Both runners install the package and then run the command with the package's
// executables first on PATH, so the command can be any program at all, such as
// `npx -p allowed-pkg node -e ...` or `uvx --from allowed-pkg python -c ...`:
// the package identifies only what was installed, not what runs. The one command
// accepted is the package's own name, the common form for a package whose
// executable shares its name (`uvx --from mcp-server-fetch mcp-server-fetch`):
// npm's unscoped name exactly, or a name that normalizes to the PyPI name. A
// package that lacks such an executable lets the runner find the name on PATH,
// which the hook already trusts to find the runner itself. Any other command
// fails closed, as does the flag with no command after it.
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
			runnerName(run), flag, command)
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

// npxSpec parses npx arguments.
//
// -p/--package supplies the spec, and the first positional is then the command
// to run (see checkFlagCommand); without it the first positional is the spec.
// More than one -p is ambiguous about which is the server.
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
				return packageInvocation{}, fmt.Errorf("npx flag %s has no value", arg)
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

// uvxPythonFlags select the interpreter, and are the only accepted uvx flags
// that take a value. -p is --python here, NOT --package: in npx the same letter
// selects the package. The two flag tables share no entries for exactly this
// reason. The value must be a version request (see validPythonRequest).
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

// uvxSpec parses uvx arguments.
//
// With --from, the first positional is the command to run rather than the
// package (see checkFlagCommand). Without it, the first positional is the spec.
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
					return packageInvocation{}, fmt.Errorf("uvx flag %s has no value", arg)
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

// validPythonRequest checks the value of uvx -p/--python. uv takes a version
// request such as "3.11", "cpython@3.12" or ">=3.10", an interpreter name it
// looks up on PATH such as "python3.11", or a path to any interpreter. A path
// runs an interpreter the configuration chose rather than one uv installs or
// finds, and that interpreter can execute anything before the package does, so
// only the characters of a version request or a bare name are accepted: no path
// separator, drive colon, home tilde, whitespace, or ${...} reference.
func validPythonRequest(flag, value string) error {
	if value == "" || strings.HasPrefix(value, ".") || !onlyChars(value, "@.+-_!*,<>=~") {
		return fmt.Errorf("uvx flag %s value %q is not a Python version request, so the interpreter that runs the package cannot be identified", flag, value)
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
		return fmt.Errorf("%s flag %s is not allowed: it %s", command, name, reason)
	}
	if hasValue {
		if _, ok := allowed[name]; ok {
			return fmt.Errorf("%s flag %s does not take a value", command, name)
		}
	}
	return fmt.Errorf("%s flag %s is not recognized, so the MCP server cannot be identified", command, name)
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
		return fmt.Errorf("package spec %q is a URL, not a registry package", spec)
	}
	for _, prefix := range rejectedSpecPrefixes {
		if strings.HasPrefix(spec, prefix) {
			return fmt.Errorf("package spec %q is not a registry package", spec)
		}
	}
	return nil
}

// The version part of a spec is reported to Obot verbatim, and an allowlist
// entry with no version admits any of them, so a version must be one that still
// names the package. npm's version part is not only a version: "npm:other@1"
// installs the package other under the requested name, and "file:", "github:",
// git and tarball URLs install whatever they point at, all while the name in
// front still reads as the allowlisted package. uv's "name @ url" direct
// reference does the same for PyPI.
//
// So a version may hold only letters, digits, and the punctuation of versions,
// ranges and tags: no colon, slash, backslash, whitespace, "@", "#", or ${...}
// reference, which also leaves out every alias and URL form. That refuses a few
// real ranges, such as npm's ">=1.2 <2" and "1 || 2", which need a space; a
// refused spec is unresolved, never misidentified. Local paths without a slash
// still pass, such as npm's "pkg@." or "pkg@x.tgz" and uv's "pkg@x" for a
// non-PEP 440 x; docs/enforcement.md lists them as a known limitation.
const (
	// npmVersionPunct covers semver (1.2.3-beta.1+build), x-ranges (1.x, *),
	// comparators (^ ~ < > =), hyphen-free alternation (1||2), and dist-tags.
	npmVersionPunct = ".+-_^~<>=|*"
	// pypiVersionPunct covers PEP 440 versions (1.0.post1, 2!1.0, 1.0+local),
	// specifiers (== >= <= ~= != < > === and the * of a prefix match), and
	// comma-separated specifier lists.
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
		return nil, fmt.Errorf("package spec %q is a GitHub shorthand, not a registry package", spec)
	}

	name, version := spec, ""
	// The version separator is the first @ after the scope's slash for a scoped
	// spec, and the first @ at a non-zero index otherwise.
	searchFrom := 1
	if strings.HasPrefix(spec, "@") {
		slash := strings.Index(spec, "/")
		if slash < 0 {
			return nil, fmt.Errorf("package spec %q is a scope with no package name", spec)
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
		return nil, fmt.Errorf("package spec %q has version %q, which is not a version, range or dist-tag, so it may name other code than the package", spec, version)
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
		return nil, fmt.Errorf("package spec %q has version %q, which is not a version or version specifier, so it may name other code than the package", spec, version)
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
			return fmt.Errorf("package name %q is not a valid npm name", name)
		}
		if err := validNPMNameChars(scope[1:]); err != nil {
			return fmt.Errorf("package name %q is not a valid npm name", name)
		}
		body = rest
	}
	if err := validNPMNameChars(body); err != nil {
		return fmt.Errorf("package name %q is not a valid npm name", name)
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
			return fmt.Errorf("package name %q is not a valid PyPI name", name)
		}
	}
	return nil
}
