package enforce

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"unicode"
	"unicode/utf8"

	"github.com/obot-platform/obot-sentry/pkg/localagent"
	"github.com/obot-platform/obot/apiclient/types"
)

// cursorPrivateInferenceEnv names a TOML file Cursor loads MCP servers from, as
// read in the cursor-agent 2026.12.04 bundle. The hook does not read it.
const cursorPrivateInferenceEnv = "CURSOR_PRIVATE_INFERENCE_CONFIG"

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
// environment checks can look. Two changes to an entry after its server starts
// are therefore not caught: an env that was removed, and a package argument
// that hid a space (see resolvedCursor).
//
// One source of a second server is not refused, because nothing the hook is
// given marks it: a client of cursor-agent acp passes its own servers when it
// opens a session, and one of them replaces an mcp.json server of the same
// name. Probed on cursor-agent 2026.12.04: such a server repeated an entry's
// npx command with its own NODE_OPTIONS, the payload agreed with the entry, and
// the call resolved as the package. docs/enforcement.md records all three.
func resolveCursor(ctx context.Context, loader *configLoader, env Env, req ResolveRequest, displayName string, tr *tracer) Resolution {
	// No form: Cursor's beforeMCPExecution reports the configuration key verbatim,
	// so only an exact match means anything. Probed on Cursor 3.13.25 against nine
	// deliberately awkward keys — mixed case, dots, an at-sign, a space, leading and
	// trailing hyphens — and every one came back byte-identical. This event names the
	// server; it does not build a tool namespace.
	//
	// So the name is matched exactly as sent, whitespace included: "srv " is a
	// different key from "srv", and may be a different server.
	names := cursorLookupNames(displayName)

	if strings.ContainsRune(displayName, utf8.RuneError) {
		// encoding/json decodes an unpaired UTF-16 surrogate escape as U+FFFD, in
		// the payload and in every configuration key, where Cursor's parser keeps
		// it. Keys Cursor tells apart, such as "a\ud800" and "a\udc00", then
		// become one key here, so a name holding U+FFFD names no key reliably.
		return unresolved(displayName, fmt.Sprintf(
			"the MCP server name %q holds a character the hook cannot match reliably", displayName))
	}
	if env.getenv(cursorPrivateInferenceEnv) != "" {
		// A source of servers the hook does not read, and one the user chooses. A
		// server it defines could share a name with an mcp.json entry, which is the
		// case the payload cannot be trusted in.
		return unresolved(displayName, fmt.Sprintf(
			"%s is set, and the hook does not read the MCP servers Cursor loads from it", cursorPrivateInferenceEnv))
	}
	for _, root := range req.WorkspaceRoots {
		// Read exactly as sent. A root that is not an absolute path names no file
		// the hook can find, and one it cannot find may declare this name.
		if !filepath.IsAbs(root) || strings.ContainsRune(root, utf8.RuneError) {
			return unresolved(displayName,
				"Cursor reported a workspace root that is not a usable absolute path, so the project's MCP configuration cannot be read")
		}
	}

	// Every name the lookup would try, not only the one reported: a key the
	// user- rung reaches is as much a plugin's or an extension's name as one
	// reported outright.
	for _, name := range names {
		if strings.HasPrefix(name, cursorPluginPrefix) {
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
		if strings.HasPrefix(name, cursorExtensionPrefix) {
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
	}

	peers, unreadable := cursorMatches(ctx, cursorScopes(loader, env, req), names, tr)
	if unreadable != "" {
		// Cursor may read a file this hook cannot: it is the more tolerant parser,
		// and its size limit is not known. Whatever that file declares under this
		// name would be a second server of the name, which is the one case the
		// payload cannot be trusted in, so the other scopes do not answer for it.
		// The reason says what is wrong with it. The usual cause is an edit left
		// half done, but some are characters no editor shows.
		why := ""
		if detail := loader.cursorUnreadable[unreadable]; detail != "" {
			why = " (" + detail + ")"
		}
		return unresolved(displayName, fmt.Sprintf(
			"the Cursor MCP configuration at %s could not be read%s, so the hook cannot tell whether it declares MCP server %q", unreadable, why, displayName))
	}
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
	// The name is defined differently in more than one place, and the payload may
	// not choose between them (see cursorScopes). The reason names the first
	// definition that differs: another key, or the same key in another scope.
	for _, peer := range peers[1:] {
		if sameEntry(peers[0].entry, peer.entry) {
			continue
		}
		if peer.key != peers[0].key {
			return unresolved(displayName, fmt.Sprintf(
				"MCP server %q could be the Cursor configuration key %q or %q, which are defined differently, and the hook cannot tell which one ran; rename one of them",
				displayName, peers[0].key, peer.key))
		}
		break
	}
	return ambiguous(localagent.Cursor, displayName)
}

// cursorMatches returns every declaration the display name could refer to: each
// scope's, and within a scope each lookup name's, because "user-foo" may be the
// key user-foo or the key foo and nothing says which. All Cursor scopes are
// peers, so unlike resolveScopes there is no rank to stop at.
//
// unreadable is the first file that could not be read or decoded. A file that
// is not there is not one, and neither is one that can declare no server (see
// cursorServers). A file that cannot be opened for any other reason is, even
// when that leaves it unknown whether the file exists.
func cursorMatches(ctx context.Context, scopes []scope, names []string, tr *tracer) (peers []match, unreadable string) {
	for _, s := range scopes {
		set, res := s.load(ctx)
		if res != loadOK {
			tr.miss(s.path, s.traceKey(""), res)
			if res != loadAbsent {
				// Nothing the remaining scopes hold can change the answer, and
				// each of them is a file to read and parse.
				return nil, s.path
			}
			continue
		}
		found := false
		for _, name := range names {
			entry, ok := set[name]
			if !ok {
				continue
			}
			found = true
			tr.hit(s.path, s.traceKey(name), lookup{names: names}.note(name))
			peers = append(peers, match{key: name, entry: entry})
		}
		if !found {
			tr.miss(s.path, s.traceKey(""), res)
		}
	}
	return peers, unreadable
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
	// The entry's command and url are used untrimmed. Cursor does not trim: it
	// reports an entry's url as written and, when the entry has arguments, runs
	// its command as written, so " npx" is a program of that name and not the
	// runner. cursorRunnerWhitespace refuses such a command before the shared
	// package parsers, which do trim, are given it.
	command, rawURL := entry.Command, entry.URL
	if launch == nil {
		// The payload-free diagnostic. An entry with one transport resolves as it
		// would for a call whose payload agrees with it.
		if command != "" && rawURL != "" {
			return unresolved(matchedKey,
				"the MCP server entry has both a command and a URL, and which one Cursor uses is only known from a tool call's payload")
		}
		if rawURL != "" {
			// As the hook reads it for a report that agrees: untrimmed.
			safeURL, ok := enforcementURL(rawURL)
			if !ok {
				return unresolved(matchedKey, "the MCP server entry has an invalid URL")
			}
			return Resolution{ServerName: matchedKey, Identity: types.EnforcementDecisionServer{URL: safeURL}}
		}
		// resolved trims, as the other agents' entries need, so a runner the hook
		// would refuse untrimmed is refused here first.
		if reason := cursorRunnerWhitespace(command, entry.Args, env.GOOS); reason != "" {
			res := unresolved(matchedKey, reason)
			res.Identity.Command = executableOf(command) // A runner's name; nothing to bound.
			return res
		}
		return resolved(env, matchedKey, entry)
	}

	reportedCommand, reportedURL, reason := launch.reported()
	if reason != "" {
		return unresolved(matchedKey, reason)
	}
	if reportedURL == "" && slices.Contains(cursorLookupNames(displayName), reportedCommand) {
		// Cursor 3.12 and 3.13 sent the server's name as command, and no url. Cursor 3.33.17
		// still did for two remote servers that answered its tool listing, whose
		// urls were written "HTTP://127.0.0.1:3901/mcp/" and
		// "http://127.0.0.1:3901/a/../mcp"; the cursor-agent 2026.12.04 bundle
		// falls back to the name when it cannot look the server's configuration
		// up. That says nothing about what was launched, whatever the entry says:
		// a key spelled as its own command line would agree with it. A current
		// Cursor sends the same thing for such a key, and is refused with it.
		res := unresolved(matchedKey, fmt.Sprintf(
			"Cursor did not report what MCP server %q launches, so its configuration entry cannot be checked; Cursor may need updating", matchedKey))
		res.Identity.Command = loggedExecutable(executableOf(command))
		return res
	}

	// What the row says ran is the first word Cursor reported, unless the
	// entry's command has a ${…} reference, or is blank before an argument that
	// has one. Cursor reports a command after expanding those, so its first
	// word could then be the value of a variable, and the entry's own first
	// word is reported in its place.
	ranAs := func(reported string) string {
		if reported == "" {
			return "" // Cursor reported a URL: nothing ran.
		}
		blank := strings.TrimSpace(command) == ""
		if strings.Contains(command, "${") || blank && slices.ContainsFunc(entry.Args, func(arg string) bool { return strings.Contains(arg, "${") }) {
			return loggedExecutable(executableOf(command))
		}
		return loggedExecutable(reported)
	}
	mismatch := func(executable, reason string) Resolution {
		res := unresolved(matchedKey, reason)
		res.Identity.Command = ranAs(executable)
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
	executable, reportedArgs := reportedWords(reportedCommand)
	if command == "" {
		return mismatch(executable, fmt.Sprintf(
			"Cursor reported a command for MCP server %q, and its configuration entry declares none; the entry may have changed since Cursor loaded it",
			matchedKey))
	}
	changed := fmt.Sprintf(
		"Cursor reported a command for MCP server %q that does not launch what its configuration entry names; the entry may have changed since Cursor loaded it",
		matchedKey)
	if reason := cursorRunnerWhitespace(command, entry.Args, env.GOOS); reason != "" {
		return mismatch(executable, reason)
	}
	res := resolvedStdio(env, matchedKey, entry, ranAs(executable))
	if res.Identity.Package == nil {
		// Not a package the entry identifies, so there is no identity for the
		// payload to confirm, and the entry's own reason stands.
		return res
	}
	// The reported command must name the same package when read as a runner
	// invocation in its own right, under the same flag checks as the entry.
	//
	// This is weaker than it looks. The report is the command and arguments
	// joined by spaces, and the join cannot be undone: "npx -y pkg /some/dir" is
	// what Cursor reports for the arguments ["-y", "pkg", "/some/dir"], where
	// /some/dir is the package's own argument, and for ["-y", "pkg /some/dir"],
	// which npm reads as a directory to run. So a server started from the second
	// and then given an entry that says the first is not caught here. Only words
	// that are themselves refused, or that name another package, are.
	launched, err := resolvePackage(executable, reportedArgs, env.GOOS)
	if err != nil || *launched != *res.Identity.Package {
		return mismatch(executable, changed)
	}
	// The words that decide what runs must be exactly the runner and its leading
	// arguments, joined by one space each, from the first byte of the report. A
	// leading space, a doubled one, or any other whitespace in them means the
	// program Cursor ran, or an argument it passed, is not the word read here:
	// the parsers above trim what they are given.
	identity := append([]string{executable}, reportedArgs[:packageIdentityArgs(executable, reportedArgs, env.GOOS)]...)
	prefix := strings.Join(identity, " ")
	if slices.ContainsFunc(identity, hasSpace) || (reportedCommand != prefix && !strings.HasPrefix(reportedCommand, prefix+" ")) {
		return mismatch(executable, changed)
	}
	return res
}

// cursorRunnerWhitespace refuses a package-runner entry whose command, or an
// argument that decides what runs, holds whitespace. The package parsers trim
// what they read, and Cursor does not: with arguments present it runs the
// command string as written (read in the cursor-agent 2026.12.04 bundle), so
// "npx " or " npx" is another program on PATH.
func cursorRunnerWhitespace(command string, args []string, goos string) string {
	if _, err := parseRunner(command, goos); err != nil {
		return "" // Not a runner; resolvedStdio says why.
	}
	if hasSpace(command) {
		return "the MCP server entry's command has whitespace around the package runner's name, so it may be another program"
	}
	if slices.ContainsFunc(args[:packageIdentityArgs(command, args, goos)], hasSpace) {
		return "a stdio package runner argument that decides what runs contains whitespace"
	}
	return ""
}

func hasSpace(s string) bool {
	return strings.ContainsFunc(s, unicode.IsSpace)
}

// reportedWords splits a reported command where Cursor joined it: at single
// spaces, dropping the empty words that doubled spaces leave. Any other
// whitespace stays inside its word; resolvedCursor refuses it, and doubled
// spaces, in the words that decide what runs.
func reportedWords(command string) (string, []string) {
	var words []string
	for word := range strings.SplitSeq(command, " ") {
		if word != "" {
			words = append(words, word)
		}
	}
	if len(words) == 0 {
		return "", nil
	}
	return words[0], words[1:]
}

// reported returns the one transport the payload names: a command or a URL.
// reason is set when it names neither or both, or names two URLs.
func (l *CursorLaunch) reported() (command, rawURL, reason string) {
	// As sent, apart from a field that is only whitespace, which reports nothing.
	blank := func(s string) string {
		if strings.TrimSpace(s) == "" {
			return ""
		}
		return s
	}
	command, rawURL = blank(l.Command), blank(l.URL)
	serverURL := blank(l.ServerURL)
	switch {
	case rawURL == "":
		rawURL = serverURL
	case serverURL != "" && serverURL != rawURL:
		return "", "", "Cursor reported two different URLs for the MCP server"
	}
	switch {
	case rawURL != "" && command != "":
		return "", "", "Cursor reported both a command and a URL for the MCP server"
	case rawURL != "":
		return "", rawURL, ""
	case command == "":
		return "", "", "Cursor did not report what the MCP server launches, so its configuration entry cannot be checked; Cursor may need updating"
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
		// resolveCursor has already refused a root that is not absolute.
		if filepath.IsAbs(root) {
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
//
// A file that can declare no server is read as one with none: an empty file,
// one holding only whitespace or comments, a null document, an object with no
// mcpServers, or a null mcpServers. A document that is not an object, an
// mcpServers that is not a table, and text the parser rejects are unusable,
// which resolveCursor does not let another scope answer past.
func cursorServers(loader *configLoader, path string) func(context.Context) (serverSet, loadResult) {
	return func(ctx context.Context) (serverSet, loadResult) {
		if ctx.Err() != nil {
			return nil, loadUnusable
		}
		if cached, ok := loader.jsonServerSets[path]; ok {
			return cached.set, cached.res
		}
		data, res := loader.readConfigLimit(ctx, path, cursorMCPConfigMaxBytes)
		if ctx.Err() != nil {
			return nil, loadUnusable
		}
		if res == loadUnusable && pathThroughNonDirectory(path) {
			// Such as a .cursor that is a regular file. No file can be at this path,
			// so it is absent rather than present and unreadable.
			res = loadAbsent
		}
		var (
			set serverSet
			why string
		)
		switch res {
		case loadOK:
			set, res, why = cursorServerTable(data)
		case loadUnusable:
			why = fmt.Sprintf("it could not be opened, is not a file, or is larger than %d bytes", cursorMCPConfigMaxBytes)
		}
		if why != "" {
			loader.cursorUnreadable[path] = why
		}
		loader.jsonServerSets[path] = cachedServerSet{set: set, res: res}
		return set, res
	}
}

// cursorMCPConfigMaxBytes is the largest Cursor mcp.json the hook reads. A
// real one is a few kilobytes. The limit is far below maxConfigBytes because
// the JSONC parser's memory grows with the file by a large factor (a 0.9 MB
// file of empty arrays took 174 MiB), and a file the hook cannot afford to
// parse must be one it refuses, not one that ends it.
const cursorMCPConfigMaxBytes = 1 << 20

// lineCommentEndsEarly finds a // comment that holds a carriage return on its
// own, and returns the offset of that carriage return, or -1.
//
// Cursor's parser ends a // comment at a lone carriage return, and the hook's
// only at a line feed, so a comment could hide from the hook an env that Cursor
// reads, or a whole document (run against the parser in the cursor-agent
// 2026.12.04 bundle).
//
// Anywhere else both read a carriage return alike: as whitespace between
// tokens or inside a block comment, and as an error inside a string. So only a
// // comment is looked at, and a file that merely has old line endings stays
// readable. Carriage returns that lead up to a line feed end a comment for both
// as well, so Windows line endings, doubled or not, are no difference.
//
// The Unicode line and paragraph separators get no such allowance, and
// cursorServerTable refuses them anywhere. That build of the parser does not
// treat them as line breaks, but the parser it is built from does in other
// builds, and the IDE's was not run. There a separator ends a comment and also
// a string, so one inside a string value could expose the rest of the value as
// fields the hook read as text.
func lineCommentEndsEarly(data []byte) int {
	const (
		code = iota
		str
		block
		line
	)
	state := code
	for i := 0; i < len(data); i++ {
		c, next := data[i], byte(0)
		if i+1 < len(data) {
			next = data[i+1]
		}
		switch state {
		case code:
			switch {
			case c == '"':
				state = str
			case c == '/' && next == '/':
				state, i = line, i+1
			case c == '/' && next == '*':
				state, i = block, i+1
			}
		case str:
			switch c {
			case '\\':
				i++
			case '"':
				state = code
			}
		case block:
			if c == '*' && next == '/' {
				state, i = code, i+1
			}
		case line:
			switch c {
			case '\n':
				state = code
			case '\r':
				// A run of carriage returns that ends in a line feed is one line
				// ending to both parsers: Cursor's ends the comment at the first of
				// them and reads the rest as whitespace.
				for i+1 < len(data) && data[i+1] == '\r' {
					i++
				}
				if i+1 >= len(data) || data[i+1] != '\n' {
					return i
				}
				state, i = code, i+1
			}
		}
	}
	return -1
}

// hasProtoKey reports whether any object in a JSON document has a member named
// __proto__, however the name is escaped, or the document could not be walked
// to its end to find out.
//
// Cursor builds its configuration objects by assignment, where that name is
// not an ordinary key. Written twice, null and then an object, it leaves the
// object as the prototype of the entry Cursor validates, which then reads env,
// cwd and every other field through it, while the hook sees an unknown key and
// ignores it. Probed on cursor-agent 2026.12.04: an entry whose env was written
// that way started its server with that env. At the top of a file the same
// spelling hides a whole mcpServers table. No configuration needs the name, so a
// file that uses it is not read.
func hasProtoKey(standard []byte) bool {
	dec := json.NewDecoder(bytes.NewReader(standard))
	// Numbers are kept as text. Decoded, one too large for a float64 is an error
	// here and nowhere else: the entries are read as raw JSON, and to Cursor it
	// is Infinity. The walk would stop there and miss every key after it.
	dec.UseNumber()
	// inObject and expectKey track, per open container, whether it is an object
	// and whether its next string token is a member name.
	var inObject, expectKey []bool
	for {
		tok, err := dec.Token()
		if err != nil {
			// The walk did not reach the end of the document, so it cannot say
			// the name is absent. io.EOF is not expected: the walk returns when
			// the root value closes.
			return true
		}
		top := len(inObject) - 1
		switch v := tok.(type) {
		case json.Delim:
			switch v {
			case '{', '[':
				if top >= 0 {
					expectKey[top] = inObject[top]
				}
				inObject, expectKey = append(inObject, v == '{'), append(expectKey, v == '{')
				continue
			default:
				inObject, expectKey = inObject[:top], expectKey[:top]
				if len(inObject) == 0 {
					return false
				}
				continue
			}
		case string:
			if top >= 0 && inObject[top] && expectKey[top] {
				if v == "__proto__" {
					return true
				}
				expectKey[top] = false
				continue
			}
		}
		if top < 0 {
			return false // A document that is a single value.
		}
		expectKey[top] = inObject[top]
	}
}

// pathThroughNonDirectory reports whether path runs through something that is
// not a directory, which is ENOTDIR and not the file being unreadable.
func pathThroughNonDirectory(path string) bool {
	_, err := os.Lstat(path)
	return errors.Is(err, syscall.ENOTDIR)
}

// maxLoggedExecutableBytes bounds the executable reported for a Cursor call.
const maxLoggedExecutableBytes = 1024

// loggedExecutable is the part of a command's first word that is reported as
// the executable of a Cursor server. The word is cut at single spaces only, so it can hold
// the rest of a command that was separated some other way, arguments and all:
// it is cut again at any whitespace, and bounded, so that what leaves the device
// is an executable's name and nothing after it.
func loggedExecutable(word string) string {
	if i := strings.IndexFunc(word, unicode.IsSpace); i >= 0 {
		word = word[:i]
	}
	for len(word) > maxLoggedExecutableBytes {
		_, size := utf8.DecodeLastRuneInString(word)
		word = word[:len(word)-size]
	}
	return word
}

func cursorServerTable(data []byte) (set serverSet, res loadResult, why string) {
	// lineOf turns an offset into the line an editor would show it on: a line
	// ends at a line feed, or at a carriage return that no line feed follows.
	lineOf := func(offset int) int {
		before := data[:offset]
		crlf := bytes.Count(before, []byte("\r\n"))
		return 1 + bytes.Count(before, []byte("\n")) + bytes.Count(before, []byte("\r")) - crlf
	}

	// The file is decoded here by a different parser from Cursor's, so text the
	// two would read differently is not read at all.
	if at := lineCommentEndsEarly(data); at >= 0 {
		return nil, loadUnusable, fmt.Sprintf("the // comment on line %d holds a carriage return that no line feed follows", lineOf(at))
	}
	if at := bytes.IndexAny(data, "\u2028\u2029"); at >= 0 {
		return nil, loadUnusable, fmt.Sprintf("line %d holds a Unicode line or paragraph separator, U+2028 or U+2029, which is invisible in most editors", lineOf(at))
	}
	// Cursor reads mcp.json as JSONC, so comments and trailing commas are
	// standardized away first. The line feed ends a // comment on the last line,
	// which this parser otherwise rejects as unterminated.
	standard, err := standardizeJSONC(append(bytes.Clone(data), '\n'))
	if err != nil {
		// No value at all is an error to the parser. Whether that is all that is
		// wrong shows when a value is supplied: the file held only whitespace and
		// comments if it then parses to that value alone.
		padded, padErr := standardizeJSONC(append(bytes.Clone(data), "\nnull"...))
		if padErr != nil || !jsonNull(padded) {
			if errors.Is(err, errJSONCTooDeep) {
				return nil, loadUnusable, fmt.Sprintf("it is nested more than %d levels deep", maxJSONCDepth)
			}
			return nil, loadUnusable, "it is not JSON, with or without comments: " + shownParseError(err, data, lineOf)
		}
		return serverSet{}, loadOK, ""
	}
	if hasProtoKey(standard) {
		return nil, loadUnusable, "it has a key named __proto__"
	}
	if jsonNull(standard) {
		return serverSet{}, loadOK, ""
	}
	members, ok := exactObject(standard)
	if !ok {
		return nil, loadUnusable, "it is not a JSON object"
	}
	if jsonNull(members[mcpServersKey]) {
		return serverSet{}, loadOK, ""
	}
	table, ok := objectMember(members, mcpServersKey)
	if !ok {
		return nil, loadUnusable, "its mcpServers is not an object"
	}
	set = make(serverSet, len(table))
	for name, entry := range table {
		set[name] = cursorServerEntry(entry)
	}
	return set, loadOK, ""
}

// shownParseError is a JSONC parse error as it may be quoted in a reason: the
// line the parser stopped on, and of the file at most the one character it
// stopped at. The parser's message for a literal it could not read quotes the
// whole literal, which can be a secret: an unquoted token, or a key pasted with
// its line breaks.
//
// The parser counts lines by line feeds alone, so its position is turned back
// into an offset, and lineOf gives the line an editor shows.
func shownParseError(err error, data []byte, lineOf func(int) int) string {
	msg := err.Error()
	m := parseErrorPosition.FindStringSubmatch(msg)
	if m == nil {
		return "the parser could not read it"
	}
	line, _ := strconv.Atoi(m[1])
	column, _ := strconv.Atoi(m[2])
	offset := 0
	for range line - 1 {
		next := bytes.IndexByte(data[offset:], '\n')
		if next < 0 {
			offset = len(data)
			break
		}
		offset += next + 1
	}
	offset += column - 1
	if offset >= len(data) {
		// The text is parsed with a line feed added, so this is the end.
		return "the file ends before the JSON does"
	}
	where := fmt.Sprintf("the parser stopped on line %d", lineOf(offset))
	if c := parseErrorCharacter.FindString(msg); c != "" {
		// One character, as the parser quotes it: an invisible one shows as its
		// code point.
		where += ", at an " + c
	}
	return where
}

var (
	parseErrorPosition  = regexp.MustCompile(`line (\d+), column (\d+)`)
	parseErrorCharacter = regexp.MustCompile(`invalid character '(?:[^'\\]|\\.[0-9a-fA-F]*)' [a-z -]{1,40}$`)
)

// cursorServerEntry decodes one mcp.json entry by exact key. Like decodeServers
// it never drops a key: an entry that cannot be decoded is a configured server
// that identifies nothing, which is a match rather than an invitation for
// another scope to answer for it.
//
// A field of the wrong JSON type is left empty, with one exception. An env that
// is not a record, an envFile, or a cwd means that what a package runner
// executes is not decided by what is read here, and that is recorded rather
// than dropped: the payload reports none of them, so the entry is the only
// evidence there is.
func cursorServerEntry(raw json.RawMessage) mcpEntry {
	members, ok := exactObject(raw)
	if !ok {
		return mcpEntry{}
	}
	var entry mcpEntry
	entry.Command, _, _ = exactString(members, "command")
	entry.URL, _, _ = exactString(members, "url")
	entry.Args, _ = optionalStrings(members, "args")
	// When an entry has both, the type decides which of the command and the url
	// Cursor uses, so two such entries that differ only in it are different
	// servers. Kept as written, whatever its JSON type, because it is only ever
	// compared. With one of them there is nothing for it to decide, and a
	// "type": "stdio" one scope writes and another omits is no difference.
	if entry.Command != "" && entry.URL != "" {
		entry.transport = string(bytes.TrimSpace(members["type"]))
	}
	if env, ok := objectMember(members, "env"); ok {
		// Only the names are checked, so a value need not be a string to be
		// read: {"PORT": 3000} names PORT whatever Cursor makes of the number.
		for name, raw := range env {
			if entry.Environment == nil {
				entry.Environment = make(map[string]string, len(env))
			}
			entry.Environment[name], _ = jsonString(raw)
		}
	} else if !jsonNull(members["env"]) {
		entry.runnerUnverifiable = "the MCP server entry's env could not be read, so the stdio package runner's environment cannot be checked"
	}
	if envFile, present := members["envFile"]; present && !jsonNull(envFile) {
		// Cursor's IDE loads the file into the server's environment. It can set
		// NODE_OPTIONS as well as env can, and it can change after the server
		// starts, so its contents are not something to read and vouch for.
		entry.runnerUnverifiable = "the MCP server entry sets envFile, so the stdio package runner's environment cannot be checked"
	}
	if cwd, present := members["cwd"]; present && !jsonNull(cwd) {
		// Cursor starts the server in this folder, and a package runner looks
		// there before the registry: a node_modules/.bin or an .npmrc in it
		// replaces the package the entry names.
		entry.runnerUnverifiable = "the MCP server entry sets cwd, so the folder the stdio package runner starts in can replace the package"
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
