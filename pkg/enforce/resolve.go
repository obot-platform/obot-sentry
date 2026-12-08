package enforce

import (
	"context"
	"fmt"
	"net/url"
	"strings"

	"github.com/obot-platform/obot-sentry/pkg/localagent"
	"github.com/obot-platform/obot/apiclient/types"
)

// mcpEntry is the entirety of an MCP server configuration entry the resolver
// reads: a URL, or a command plus its arguments and configured environment.
type mcpEntry struct {
	URL         string            `json:"url" toml:"url"`
	Command     string            `json:"command" toml:"command"`
	Args        []string          `json:"args" toml:"args"`
	Environment map[string]string `json:"env" toml:"env"`
	// runnerUnverifiable says why the entry's command, arguments and Environment
	// are not the whole of what decides which code a package runner executes,
	// when they are not. Only Cursor's decoder sets it (see cursorServerEntry).
	runnerUnverifiable string
	// transport is the type field, as written, of a Cursor entry that has both a
	// command and a url, where it decides which one Cursor uses. Only Cursor's
	// decoder sets it.
	transport string
}

// TraceStep records one source the resolver consulted. The trace is what makes
// "why was this denied" answerable without adding logging to the hot path.
type TraceStep struct {
	// Path is the file that was consulted.
	Path string
	// Key names the location within the file, such as "mcpServers" or
	// `projects["/Users/me/proj"]`. Empty when the file itself is the source.
	Key string
	// Exists reports whether the file was present.
	Exists bool
	// Matched reports whether the server was found here. Normally at most one
	// step in a trace matches, and it is the last step — but a Cursor name
	// declared in more than one scope records a match per scope, because two
	// FOUND lines are the whole diagnostic for that denial (see resolveCursor).
	Matched bool
	// Note carries the detail behind a step: why a present file yielded nothing,
	// or which lookup form matched.
	Note string
}

// Resolution is what the resolver concluded about a call's target server, plus
// the evidence behind it.
type Resolution struct {
	ServerName string
	// Identity is the resolved server. Empty for a built-in agent server, which
	// has no URL, package, or command but is still fully identified by name.
	Identity types.EnforcementDecisionServer
	// Unresolved reports that we could not establish what the call targets.
	// Obot is told, and Obot decides; this is never a verdict of its own.
	Unresolved bool
	// Reason names the specific cause, and is populated only when Unresolved.
	Reason string
	// Trace lists every source consulted, in order.
	Trace []TraceStep
}

// String renders the human-readable summary of a resolved identity, for the
// resolve diagnostic and for deny copy.
func (r Resolution) String() string {
	switch {
	case r.Identity.URL != "":
		return r.Identity.URL
	case r.Identity.Package != nil:
		version := r.Identity.Package.Version
		if version == "" {
			version = "any version"
		}
		return fmt.Sprintf("%s / %s / %s", r.Identity.Package.Source, r.Identity.Package.Name, version)
	case r.Identity.Connector != "":
		return "connector " + r.Identity.Connector
	case r.Identity.Command != "":
		return r.Identity.Command
	default:
		return ""
	}
}

// ResolveRequest is what the per-agent resolvers need from a decoded hook
// payload.
type ResolveRequest struct {
	// Agent is the agent that issued the call.
	Agent localagent.Agent
	// ServerName is the server hint from the tool name; for Cursor the display
	// name from the payload, and for Claude Code the configuration key from its
	// mcp_server field.
	ServerName string
	// ServerSource is Claude Code's mcp_server.source: the scope it loaded the
	// server from.
	ServerSource string
	// CWD is the working directory the call was made from.
	CWD string
	// ProjectDir is the directory a Claude Code session was started or resumed
	// in, from the CLAUDE_PROJECT_DIR Claude Code gives the hook. Claude Code's
	// local and project servers resolve only with it.
	ProjectDir string
	// WorkspaceRoots are Cursor's open workspace roots. They are the only project
	// context a Cursor payload carries: it sends no usable cwd.
	WorkspaceRoots []string
	// CursorLaunch is what a Cursor payload said the server launches. The hook
	// always sets it; nil is the payload-free diagnostic, which has nothing to
	// check the configuration against.
	CursorLaunch *CursorLaunch
}

// CursorLaunch is what Cursor's beforeMCPExecution payload reports it launched
// for the server: Command for a stdio server, URL (repeated as ServerURL) for a
// remote one.
type CursorLaunch struct {
	Command   string
	URL       string
	ServerURL string
}

// Resolve maps a server name to a concrete server identity by reading the
// agent's own MCP configuration.
//
// It answers "what does this name point to", never "would the agent have run
// it". Anything that only governs whether a server starts is either unreachable
// for us or a source of false denies. The one deliberate exception is Claude
// Code's managed MCP config, whose server set the agent documents as
// non-overridable — see claudecode.go.
//
// A file that is absent, unreadable, or malformed is skipped rather than fatal,
// except for Cursor, where a file that cannot be read leaves every name
// unresolved (see resolveCursor).
// When no source matches, the result is marked unresolved with a specific reason
// and reported to Obot anyway; the resolver never decides.
func Resolve(env Env, req ResolveRequest) Resolution {
	return ResolveContext(context.Background(), env, req)
}

// ResolveContext is Resolve with cancellation and a per-resolution config
// snapshot. The hook path uses it so local resolution observes its deadline.
func ResolveContext(ctx context.Context, env Env, req ResolveRequest) Resolution {
	tr := &tracer{}
	res := resolve(ctx, newConfigLoader(), env, req, tr)
	res.Trace = tr.steps
	return res
}

func resolve(ctx context.Context, loader *configLoader, env Env, req ResolveRequest, tr *tracer) Resolution {
	serverName := strings.TrimSpace(req.ServerName)
	if req.Agent == localagent.ClaudeCode || req.Agent == localagent.Cursor {
		// Claude Code's mcp_server.name and Cursor's mcp_server_name are the
		// configuration key exactly as written, whitespace included; see
		// classifyClaudeCodePreTool and resolveCursor.
		serverName = req.ServerName
	}
	if err := ctx.Err(); err != nil {
		return unresolved(serverName, "MCP server resolution was cancelled")
	}
	if serverName == "" {
		return unresolved("", "the tool call did not name an MCP server")
	}
	if reason, overridden := env.homeOverridden(); overridden && req.Agent != localagent.ClaudeCode {
		// Codex, Cursor and Kiro each read user configuration from the home
		// directory, where a server can be defined or redefined. Claude Code
		// decides for itself: it reports which scope a server came from, only
		// some of those are under the home directory, and CLAUDE_CONFIG_DIR can
		// take them out of it.
		return unresolved(serverName, reason)
	}
	var res Resolution
	switch req.Agent {
	case localagent.ClaudeCode:
		res = resolveClaudeCode(ctx, loader, env, req, serverName, tr)
	case localagent.Codex:
		res = resolveCodex(ctx, loader, env, serverName, tr)
	case localagent.Cursor:
		res = resolveCursor(ctx, loader, env, req, serverName, tr)
	case localagent.Kiro:
		// The diagnostic has no session, so only the given directory is a root.
		roots, rootsIncomplete := kiroWorkspaceRoots(ctx, loader, env, "", req.CWD)
		res = resolveKiroKey(ctx, newKiroConfig(ctx, loader, env, roots, rootsIncomplete), env, serverName, tr)
	default:
		return unresolved(serverName, fmt.Sprintf("unsupported agent %q", req.Agent))
	}
	if ctx.Err() != nil {
		return unresolved(serverName, "MCP server resolution was cancelled")
	}
	return res
}

// resolved converts a matched configuration entry into a Resolution. A package
// runner that cannot be resolved strictly (resolvePackage) yields an unresolved
// result that still carries the executable, so the decision-log row says what
// ran.
//
// matchedKey is the configuration key the lookup matched, and it is the name
// reported on every path through here — including the unresolved ones. "Matched
// but unresolvable", where the entry was found and its command is not npx or
// uvx, is still a match; reporting the tool-name hint there would name a server
// that appears in no configuration file.
func resolved(env Env, matchedKey string, entry mcpEntry) Resolution {
	if rawURL := strings.TrimSpace(entry.URL); rawURL != "" {
		safeURL, ok := enforcementURL(rawURL)
		if !ok {
			return unresolved(matchedKey, "the MCP server entry has an invalid URL")
		}
		return Resolution{ServerName: matchedKey, Identity: types.EnforcementDecisionServer{URL: safeURL}}
	}

	command := strings.TrimSpace(entry.Command)
	if command == "" {
		return unresolved(matchedKey, "the MCP server entry has neither a URL nor a command")
	}

	// Only ever the executable, never the arguments: MCP args routinely carry API
	// keys and inline environment assignments, and truncating on the device means
	// a secret never crosses the wire in the first place.
	return resolvedStdio(env, matchedKey, entry, executableOf(command))
}

// resolvedStdio resolves a stdio entry to the package its runner launches,
// refusing one whose environment can change which code that is. executable is
// what the decision-log row says ran.
func resolvedStdio(env Env, matchedKey string, entry mcpEntry, executable string) Resolution {
	fail := func(reason string) Resolution {
		res := unresolved(matchedKey, reason)
		res.Identity.Command = executable
		return res
	}
	command := strings.TrimSpace(entry.Command)
	pkg, err := resolvePackage(command, entry.Args, env.GOOS)
	if err != nil {
		return fail(err.Error())
	}
	run, _ := parseRunner(command, env.GOOS) // resolvePackage already accepted it.
	if prefix, ok := malformedPackageEnvName(entry.Environment); ok {
		return fail(fmt.Sprintf(
			"a stdio package runner environment variable name, beginning %q, holds \"=\" or a NUL, so it sets a variable other than the one it names", prefix))
	}
	if name, ok := unsafeConfiguredPackageEnv(run, entry.Environment); ok {
		return fail(fmt.Sprintf(
			"stdio package runner environment variable %q can change which code executes", shownText(name)))
	}
	if authority, proxy, ok := registryStandInEnv(run, entry.Environment); ok {
		return fail(fmt.Sprintf(
			"the entry's environment sets a certificate authority (%q) together with a proxy (%q), and together they can stand in for the package registry; remove one from the entry, or set it in the environment the agent starts in",
			shownText(authority), shownText(proxy)))
	}
	if entry.runnerUnverifiable != "" {
		return fail(entry.runnerUnverifiable)
	}
	if name, ok := unsafeInheritedPackageEnv(run, env.environ()); ok {
		return fail(fmt.Sprintf(
			"inherited environment variable %q can change which code the stdio package runner executes", shownText(name)))
	}
	return Resolution{
		ServerName: matchedKey,
		Identity: types.EnforcementDecisionServer{
			Package: pkg,
			Command: executable,
		},
	}
}

// enforcementURL keeps exactly the URL components Obot's evaluator uses:
// scheme, host (including an explicit port), and path. Credentials, queries,
// and fragments do not participate in matching and must not leave the device.
func enforcementURL(raw string) (string, bool) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Hostname() == "" || u.Opaque != "" {
		return "", false
	}
	// Reconstruct rather than mutate so no future url.URL field can
	// accidentally carry data outside the evaluator's dimensions.
	safe := url.URL{
		Scheme:  u.Scheme,
		Host:    u.Host,
		Path:    u.Path,
		RawPath: u.RawPath,
	}
	return safe.String(), true
}

// builtinAgentMCPServers is the per-agent set of MCP servers that ship inside the
// agent itself. A call to one of these appears in no configuration file, so it is
// reported by name alone and gated behind Obot's "Allow all built-in agent MCP
// servers" toggle. This table must agree with obot's pkg/enforcement copy. Nothing
// here enforces that agreement — there is no lockstep test across the two
// repositories — so a name added on one side has to be added on the other by hand.
//
// Claude Code is the only agent here. resolveClaudeCode checks a name before
// reading anything, by exact name and the sources each built-in is reported
// from (see claudeBuiltinSources), so a configured server that shares a name is
// still resolved from its configuration.
//
// Codex's built-ins are not here, because Codex does let a configured server
// take a built-in name, and Codex Desktop itself configures node_repl. They are
// handled in resolveCodex, after configuration is read: a call is built-in when
// its matched key is exactly a built-in name or when nothing matched, and a key
// that only folds to one (node-repl) keeps its identity. See
// codexBuiltinMCPServers.
var builtinAgentMCPServers = map[localagent.Agent]map[string]struct{}{
	localagent.ClaudeCode: {
		"computer-use":                 {},
		"claude-in-chrome":             {},
		"Claude Browser":               {},
		"Claude Preview":               {},
		"Claude Code iOS Simulator":    {},
		"Claude Code Android Emulator": {},
		"workspace":                    {},
		"terminal":                     {},
		"visualize":                    {},
		"mcp-registry":                 {},
		"scheduled-tasks":              {},
		"ccd_connectors":               {},
		"ccd_directory":                {},
		"ccd_host":                     {},
		"ccd_pr":                       {},
		"ccd_session":                  {},
		"ccd_session_mgmt":             {},
		"ccd_settings":                 {},
		"ccd_sidebar":                  {},
		"ccd_turn":                     {},
		"ccd_view":                     {},
		"ccd_window":                   {},
	},
}

// isBuiltinAgentMCP reports whether serverName names a built-in MCP server of
// agent.
func isBuiltinAgentMCP(agent localagent.Agent, serverName string) bool {
	if serverName == "" {
		return false
	}
	servers, ok := builtinAgentMCPServers[agent]
	if !ok {
		return false
	}
	_, _, ok = matchName(lookup{names: []string{serverName}, form: agentNamespaceForm(agent)}, servers)
	return ok
}

// agentNamespaceForm is the transform an agent applies when building a tool
// namespace from a server name. Cursor has none: it reports names verbatim.
func agentNamespaceForm(agent localagent.Agent) namespaceForm {
	switch agent {
	case localagent.ClaudeCode:
		return formClaudeCode
	case localagent.Codex:
		return formCodex
	default:
		return nil
	}
}

// notFound is the terminal result when no configuration source matched. A
// built-in agent MCP server is reported by name — it has no URL, package, or
// command, and its name is what the built-in toggle matches on — and everything
// else is unresolved.
func notFound(agent localagent.Agent, serverName, reason string) Resolution {
	if isBuiltinAgentMCP(agent, serverName) {
		return Resolution{ServerName: serverName}
	}
	return unresolved(serverName, reason)
}

// unresolved builds a Resolution reporting that the target could not be
// established. Reason strings are the useful product of this path — they land in
// the decision log and are the first thing an administrator reads — so they name
// the specific cause.
func unresolved(serverName, reason string) Resolution {
	return Resolution{ServerName: serverName, Unresolved: true, Reason: reason}
}

// executableOf keeps only the executable of a stdio command, mirroring the
// backend's own truncation. A quoted path containing spaces is cut at the first
// space: a cosmetic loss, never a secret.
func executableOf(command string) string {
	fields := strings.Fields(command)
	if len(fields) == 0 {
		return ""
	}
	return fields[0]
}

// tracer accumulates the resolution trace.
type tracer struct {
	steps []TraceStep
}

// miss records a consulted source that did not yield the server.
func (t *tracer) miss(path, key string, res loadResult) {
	note := res.note()
	if res == loadOK && note == "" {
		note = "no match"
	}
	t.steps = append(t.steps, TraceStep{
		Path:   path,
		Key:    key,
		Exists: res != loadAbsent,
		Note:   note,
	})
}

// hit records the source that yielded the server. note describes which lookup
// form matched, when more than one was tried.
func (t *tracer) hit(path, key, note string) {
	t.steps = append(t.steps, TraceStep{
		Path:    path,
		Key:     key,
		Exists:  true,
		Matched: true,
		Note:    note,
	})
}
