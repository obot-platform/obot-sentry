package enforce

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/obot-platform/obot-sentry/pkg/localagent"
	"github.com/obot-platform/obot/apiclient/types"
)

// cursorPluginPrefix begins the name Cursor gives a server a plugin registers:
// plugin-<plugin>-<server>.
const cursorPluginPrefix = "plugin-"

// cursorExtensionPrefix begins the name Cursor reports for a server an IDE
// extension registers through vscode.cursor.mcp.registerServer:
// extension-<name>.
const cursorExtensionPrefix = "extension-"

// resolveCursor resolves a Cursor beforeMCPExecution display name.
//
// The configuration entry is still where the identity comes from, but it is not
// trusted on its own. mcp.json is a file the user, or the agent itself, can
// rewrite at any moment, while the hook reads it only when a tool is called, so
// what it says then need not be what Cursor launched: a server already running
// keeps running after its entry is pointed at an allowlisted URL. The payload
// reports what Cursor did launch (see cursorMCPPayload), so an entry answers
// for a call only when the two agree.
//
// That report is only as good as the name: Cursor looks it up by server name,
// so it is evidence about a call only when one server has that name. Names that
// a second source can also produce are therefore not identified at all: a
// plugin's, an extension's, and one that scopes define differently.
//
// The payload carries no environment, so the entry remains the only place the
// environment checks can look. That leaves one thing unchecked: an entry whose
// env was removed after its server started resolves as if it never had one.
func resolveCursor(ctx context.Context, loader *configLoader, env Env, req ResolveRequest, displayName string, tr *tracer) Resolution {
	if strings.HasPrefix(displayName, cursorPluginPrefix) {
		// A plugin's server and an mcp.json key of the same name are one server to
		// Cursor, and the plugin's definition is the one that runs: probed on
		// cursor-agent 2026.12.04, where plugin p1's server "plugsrv" and an
		// mcp.json key "plugin-p1-plugsrv" loaded as a single server that carried
		// the plugin's env. The key could therefore repeat a plugin's command and
		// leave out the env that plugin sets, and the payload would agree with it.
		// Plugin files are not read, so nothing by such a name is identified.
		return unresolved(displayName, fmt.Sprintf(
			"MCP server %q is named as a Cursor plugin's server, and the hook does not read plugin configuration", displayName))
	}

	if strings.HasPrefix(displayName, cursorExtensionPrefix) {
		// An extension's server is defined in the extension's code, with whatever
		// env it chooses, and is reported under the same name as an mcp.json key
		// spelled extension-<name>. Probed on Cursor 3.33.17: an extension
		// registered "extnpx" as an npx package with NODE_OPTIONS set, an mcp.json
		// key "extension-extnpx" named the same package with no env, both loaded,
		// and calls to either arrived as "extension-extnpx" with the same command.
		// The key agreed with the payload and answered for the extension's server.
		// Nothing in the payload tells the two apart, so neither is identified.
		return unresolved(displayName, fmt.Sprintf(
			"MCP server %q is named as a server a Cursor extension registers, and the hook cannot read what an extension launches", displayName))
	}

	// No form: Cursor's beforeMCPExecution reports the configuration key verbatim,
	// so only an exact match means anything. Probed on Cursor 3.13.25 against nine
	// deliberately awkward keys — mixed case, dots, an at-sign, a space, leading and
	// trailing hyphens — and every one came back byte-identical. This event names the
	// server; it does not build a tool namespace.
	names := lookup{names: cursorLookupNames(displayName)}
	peers := cursorMatches(ctx, cursorScopes(loader, env, req), names, tr)
	if len(peers) == 0 {
		// The display name is reported even on a miss: it is the only thing naming the
		// server in a decision-log row, and it is what the "allow all tools in this MCP
		// server" button binds to.
		return notFound(localagent.Cursor, displayName, fmt.Sprintf(
			"MCP server %q was not found in any Cursor MCP configuration", displayName))
	}

	// The matched key, not the display name: Cursor's display name can carry a
	// user- prefix, and reporting it would name a server that appears nowhere in
	// the user's configuration.
	if m, ok := agree(peers); ok {
		return resolvedCursor(env, m.key, m.entry, req.CursorLaunch, displayName)
	}
	// The scopes define the name differently, and the payload may not choose
	// between them (see cursorScopes).
	return ambiguous(localagent.Cursor, displayName)
}

// cursorMatches returns every scope's declaration of the name. All Cursor scopes
// are peers, so unlike resolveScopes there is no rank to stop at.
func cursorMatches(ctx context.Context, scopes []scope, names lookup, tr *tracer) []match {
	var peers []match
	for _, s := range scopes {
		set, res := s.load(ctx)
		if res != loadOK {
			tr.miss(s.path, s.traceKey(""), res)
			continue
		}
		entry, key, ok := matchName(names, set)
		if !ok {
			tr.miss(s.path, s.traceKey(""), res)
			continue
		}
		tr.hit(s.path, s.traceKey(key), names.note(key))
		peers = append(peers, match{key: key, entry: entry})
	}
	return peers
}

// resolvedCursor converts a matched mcp.json entry into a Resolution, checking
// it against what the payload says Cursor launched.
//
// The payload, not the entry, says which transport ran. An entry may carry both
// a command and a url, and which one Cursor uses depends on its type field: the
// command with no type or "stdio", the url with "http". Reading that rule out of
// the entry would be one more place to disagree with Cursor; the payload reports
// the outcome.
func resolvedCursor(env Env, matchedKey string, entry mcpEntry, launch *CursorLaunch, displayName string) Resolution {
	command, rawURL := strings.TrimSpace(entry.Command), strings.TrimSpace(entry.URL)
	if launch == nil {
		// The payload-free diagnostic. An entry with one transport resolves as it
		// would for a call whose payload agrees with it.
		if command != "" && rawURL != "" {
			return unresolved(matchedKey,
				"the MCP server entry has both a command and a URL, and which one Cursor uses is only known from a tool call's payload")
		}
		return resolved(env, matchedKey, entry)
	}

	reportedCommand, reportedURL, reason := launch.reported(displayName)
	if reason != "" {
		return unresolved(matchedKey, reason)
	}
	// Cursor 3.13 and earlier sent the server's name as command, and no url.
	// Nothing can be checked against that. It is not waved through as an old
	// client either: a server whose key is its own command line sends the same
	// thing from a current Cursor.
	unreported := reportedURL == "" && reportedCommand == displayName

	mismatch := func(executable, reason string) Resolution {
		if unreported {
			executable = executableOf(command)
			reason = fmt.Sprintf(
				"Cursor did not report what MCP server %q launches, so its configuration entry cannot be checked; update Cursor", matchedKey)
		}
		res := unresolved(matchedKey, reason)
		res.Identity.Command = executable
		return res
	}

	if reportedURL != "" {
		launched, ok := enforcementURL(reportedURL)
		if !ok {
			return unresolved(matchedKey, "Cursor reported an invalid URL for the MCP server")
		}
		// Compared as Obot will match them: scheme, host and path. Cursor reports
		// the URL after interpolation, so a ${env:…} reference in the entry's host
		// or path leaves the two different, which is the right answer for an
		// identity that the file alone does not state. One in the query string,
		// where credentials go, is not part of the identity and does not matter.
		configured, ok := enforcementURL(rawURL)
		if !ok || configured != launched {
			return mismatch("", fmt.Sprintf(
				"Cursor reported a URL for MCP server %q that its configuration entry does not declare; the entry may have changed since Cursor loaded it",
				matchedKey))
		}
		return Resolution{ServerName: matchedKey, Identity: types.EnforcementDecisionServer{URL: configured}}
	}

	// The executable Cursor ran, which is what the decision-log row should say
	// whether or not the entry agrees.
	executable := executableOf(reportedCommand)
	if command == "" {
		return mismatch(executable, fmt.Sprintf(
			"Cursor reported a command for MCP server %q, and its configuration entry declares none; the entry may have changed since Cursor loaded it",
			matchedKey))
	}
	changed := fmt.Sprintf(
		"Cursor reported a command for MCP server %q that does not launch what its configuration entry names; the entry may have changed since Cursor loaded it",
		matchedKey)
	res := resolvedStdio(env, matchedKey, entry, executable)
	if res.Identity.Package == nil {
		// Not a package the entry identifies, so there is no identity for the
		// payload to confirm, and the entry's own reason stands.
		return res
	}
	// The reported command is the entry's command and arguments joined by spaces,
	// which cannot be split back into the same arguments. It does not need to be:
	// read as a runner invocation in its own right it must name the same package,
	// and every word of it is checked as strictly as an entry's arguments are, so
	// an argument that hid a second word shows here as that word.
	words := strings.Fields(reportedCommand)
	launched, err := resolvePackage(words[0], words[1:], env.GOOS)
	if err != nil || *launched != *res.Identity.Package {
		return mismatch(executable, changed)
	}
	return res
}

// reported returns the one transport the payload names: a command or a URL.
// reason is set when it names neither or both, or names two URLs.
func (l *CursorLaunch) reported(displayName string) (command, rawURL, reason string) {
	command = strings.TrimSpace(l.Command)
	rawURL, serverURL := strings.TrimSpace(l.URL), strings.TrimSpace(l.ServerURL)
	switch {
	case rawURL == "":
		rawURL = serverURL
	case serverURL != "" && serverURL != rawURL:
		return "", "", "Cursor reported two different URLs for the MCP server"
	}
	switch {
	case rawURL != "" && command != "" && command != displayName:
		return "", "", "Cursor reported both a command and a URL for the MCP server"
	case rawURL != "":
		return "", rawURL, ""
	case command == "":
		return "", "", "Cursor did not report what the MCP server launches, so its configuration entry cannot be checked; update Cursor"
	}
	return command, "", ""
}

// cursorScopes returns every Cursor mcp.json as a peer of the others, in order:
// each open workspace root, then the user-level file.
//
// No scope may outrank another. Two servers that share a name across scopes send
// the same server name, and ~/.cursor/mcp.json is user-writable, so settling such
// a name by search order would be a self-service bypass: shadow an allowlisted
// project server's name in user scope, call the user-scope one, and the
// allowlisted identity is what gets reported and permitted.
//
// The payload's report of what was launched does not settle it either. Cursor
// fills that in by server name, not from the server the call goes to. Probed on
// Cursor 3.33.17 with two servers both reported as "extension-extprobe", one
// registered by an extension and one an mcp.json key: a call the extension's
// process answered carried the mcp.json entry's command. Between two servers of
// one name the payload describes one of them, not necessarily the one that ran.
func cursorScopes(loader *configLoader, env Env, req ResolveRequest) []scope {
	paths := make([]string, 0, len(req.WorkspaceRoots)+1)
	for _, root := range req.WorkspaceRoots {
		if root = strings.TrimSpace(root); filepath.IsAbs(root) {
			paths = append(paths, filepath.Join(filepath.Clean(root), ".cursor", "mcp.json"))
		}
	}
	paths = append(paths, env.homePath(".cursor", "mcp.json"))

	scopes := make([]scope, 0, len(paths))
	seen := make(map[string]struct{}, len(paths))
	for _, path := range paths {
		if _, ok := seen[path]; ok {
			continue
		}
		seen[path] = struct{}{}
		scopes = append(scopes, scope{path: path, key: mcpServersKey, load: cursorServers(loader, path)})
	}
	return scopes
}

// cursorServers reads the mcpServers table of a Cursor mcp.json by exact key.
//
// Cursor reads its keys case-sensitively: probed on cursor-agent 2026.12.04, an
// entry with "command" and decoys "Command", "Args" and "URL" ran the lowercase
// command. encoding/json matches struct tags case-insensitively and merges a
// repeated key, so decoding through tagged structs would let a decoy answer for
// an entry, or a second "MCPSERVERS" table add to the first.
func cursorServers(loader *configLoader, path string) func(context.Context) (serverSet, loadResult) {
	return func(ctx context.Context) (serverSet, loadResult) {
		if ctx.Err() != nil {
			return nil, loadUnusable
		}
		if cached, ok := loader.jsonServerSets[path]; ok {
			return cached.set, cached.res
		}
		var raw json.RawMessage
		res := loader.loadJSON(ctx, path, &raw)
		if ctx.Err() != nil {
			return nil, loadUnusable
		}
		var set serverSet
		if res == loadOK {
			members, ok := exactObject(raw)
			table, tableOK := objectMember(members, mcpServersKey)
			if !ok || !tableOK {
				res = loadUnusable
			} else {
				set = make(serverSet, len(table))
				for name, entry := range table {
					set[name] = cursorServerEntry(entry)
				}
			}
		}
		loader.jsonServerSets[path] = cachedServerSet{set: set, res: res}
		return set, res
	}
}

// cursorServerEntry decodes one mcp.json entry by exact key. Like decodeServers
// it never drops a key: an entry that cannot be decoded is a configured server
// that identifies nothing, which is a match rather than an invitation for
// another scope to answer for it.
//
// A field of the wrong JSON type is left empty, with one exception. An env that
// is not a record of strings, or an envFile, means the environment the server
// gets is not the one read here, and that is recorded rather than dropped: the
// payload does not report an environment, so the entry is the only evidence
// there is of one.
func cursorServerEntry(raw json.RawMessage) mcpEntry {
	members, ok := exactObject(raw)
	if !ok {
		return mcpEntry{}
	}
	var entry mcpEntry
	entry.Command, _, _ = exactString(members, "command")
	entry.URL, _, _ = exactString(members, "url")
	entry.Args, _ = optionalStrings(members, "args")
	if entry.Environment, ok = optionalStringMap(members, "env"); !ok && !jsonNull(members["env"]) {
		entry.envUnverifiable = "the MCP server entry's env could not be read, so the stdio package runner's environment cannot be checked"
	}
	if envFile, present := members["envFile"]; present && !jsonNull(envFile) {
		// Cursor's IDE loads the file into the server's environment. It can set
		// NODE_OPTIONS as well as env can, and it can change after the server
		// starts, so its contents are not something to read and vouch for.
		entry.envUnverifiable = "the MCP server entry sets envFile, so the stdio package runner's environment cannot be checked"
	}
	return entry
}

func jsonNull(raw json.RawMessage) bool {
	return string(bytes.TrimSpace(raw)) == "null"
}

func cursorLookupNames(displayName string) []string {
	if trimmed, ok := strings.CutPrefix(displayName, "user-"); ok && trimmed != "" {
		return []string{displayName, trimmed}
	}
	return []string{displayName}
}
