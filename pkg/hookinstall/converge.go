package hookinstall

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"

	"github.com/obot-platform/obot-sentry/pkg/enforce"
	"github.com/obot-platform/obot-sentry/pkg/localagent"
	"github.com/tailscale/hujson"
)

// This file is the per-agent convergence layer: it wires the format-neutral
// editing primitives (jsonconfig.go, tomlconfig.go) into one merge function per
// agent, then decides the per-destination Status by comparing the merged result
// to the original.
//
// Every merge but Kiro's follows the same shape (mergeKiro replaces its file
// whole, and mergeKiroManagedSettings sets one value in a file of settings):
//
//   - a missing or empty file is written fresh from the typed desired document,
//     using the canonical two-space serializer so a new file is human-readable;
//   - an existing file is edited in place — obot-sentry-owned entries are filtered
//     out and exactly one current desired entry is added back per event, so a
//     stale entry (a previous obot-sentry path) is replaced and duplicate owned
//     entries collapse to one, while third-party entries and formatting survive;
//   - the result is compared to the original to report installed, updated, or
//     unchanged, and an already-current file is not rewritten (so a second run
//     is byte-identical).
//
// Ownership of an existing entry is the signal for updated-vs-installed: a
// file that already carried an obot-sentry hook is "updated", one that did not
// is "installed". The two settings files carry no marker, so there an existing
// managed key is the signal.

// ---

// mergeOutcome is the in-memory result of merging one destination: the bytes to
// write, the status to report, how many duplicate or intentionally removed
// owned entries were found, and whether the file actually needs writing.
type mergeOutcome struct {
	data    []byte
	status  Status
	dupes   int
	removed int
	write   bool
}

// mergeConfig produces the desired bytes for one destination from its existing
// content (nil when the file is absent). It dispatches to the per-agent writer
// by format and agent. A parse error (a malformed existing document or an
// incompatible field type) is returned so the caller aborts before writing.
func mergeConfig(d Destination, existing []byte, exe, goos string, enforcing bool) (mergeOutcome, error) {
	switch {
	case d.Format == FormatTOML:
		return mergeCodex(existing, exe, goos, enforcing)
	case d.Agent == localagent.ClaudeCode:
		return mergeClaude(existing, exe, goos, enforcing)
	case d.Agent == localagent.Cursor:
		return mergeCursor(existing, exe, goos, enforcing)
	case d.Agent == localagent.VSCode && d.Format == FormatJSONC:
		return mergeVSCodeSettings(existing)
	case d.Agent == localagent.VSCode:
		return mergeVSCodeHook(existing, exe, goos)
	case d.SettingsOnly && d.Agent == localagent.Kiro:
		return mergeKiroManagedSettings(existing, enforcing)
	case d.SettingsOnly:
		return mergeOutcome{}, fmt.Errorf("no settings writer for destination %q", d.Label)
	case d.Agent == localagent.Kiro:
		return mergeKiro(existing, exe, goos, enforcing)
	default:
		return mergeOutcome{}, fmt.Errorf("no merge writer for destination %q", d.Label)
	}
}

// removeConfig removes every marker-owned hook from a destination.
func removeConfig(d Destination, existing []byte) (mergeOutcome, error) {
	switch {
	case d.Agent == localagent.VSCode && d.Format == FormatJSONC:
		return mergeOutcome{data: existing, status: StatusUnchanged}, nil
	case d.SettingsOnly:
		// The setting carries no marker and the file is the administrator's,
		// so, like the VS Code settings, it is left as it is.
		return mergeOutcome{data: existing, status: StatusUnchanged}, nil
	case d.Format == FormatTOML:
		return removeCodexHooks(existing)
	case d.Agent == localagent.ClaudeCode:
		return removeJSONHooks(existing, true)
	case d.Agent == localagent.Cursor || d.Agent == localagent.VSCode:
		return removeJSONHooks(existing, false)
	case d.Agent == localagent.Kiro:
		return removeKiroHooks(existing)
	default:
		return mergeOutcome{}, fmt.Errorf("no uninstall writer for destination %q", d.Label)
	}
}

func removeJSONHooks(existing []byte, nested bool) (mergeOutcome, error) {
	if isEmptyConfig(existing) {
		return mergeOutcome{data: existing, status: StatusUnchanged}, nil
	}
	cfg, err := parseJSONConfig(existing)
	if err != nil {
		return mergeOutcome{}, err
	}
	obj, err := cfg.object()
	if err != nil {
		return mergeOutcome{}, err
	}
	hooksValue := objectMember(obj, "hooks")
	if hooksValue == nil {
		return mergeOutcome{data: existing, status: StatusUnchanged}, nil
	}
	hooks, ok := asObject(hooksValue)
	if !ok {
		return mergeOutcome{}, fmt.Errorf("config member %q is %s, want a JSON object", "hooks", kindName(hooksValue.Value))
	}
	removed, err := filterJSONHookEvents(hooks, nested, isOwnedCommand)
	if err != nil {
		return mergeOutcome{}, err
	}
	if removed == 0 {
		return mergeOutcome{data: existing, status: StatusUnchanged}, nil
	}
	// The events our hooks emptied are gone; a hooks object they leave with
	// nothing in it goes too.
	removeEmptyObjectMember(obj, "hooks")
	return mergeOutcome{data: cfg.pack(), status: StatusRemoved, removed: removed, write: true}, nil
}

func removeCodexHooks(existing []byte) (mergeOutcome, error) {
	if isEmptyConfig(existing) {
		return mergeOutcome{data: existing, status: StatusUnchanged}, nil
	}
	m, err := parseCodexTOML(existing)
	if err != nil {
		return mergeOutcome{}, err
	}
	removed, err := filterAllCodexHooks(m, isOwnedCommand)
	if err != nil {
		return mergeOutcome{}, err
	}
	if removed == 0 {
		return mergeOutcome{data: existing, status: StatusUnchanged}, nil
	}
	out, err := encodeCodexTOML(m)
	if err != nil {
		return mergeOutcome{}, err
	}
	return mergeOutcome{data: out, status: StatusRemoved, removed: removed, write: true}, nil
}

// isEmptyConfig reports whether data holds no JSON/TOML content — absent,
// whitespace-only, or just a BOM — so it is written fresh rather than edited.
func isEmptyConfig(data []byte) bool {
	return len(bytes.TrimSpace(bytes.TrimPrefix(data, []byte(utf8BOM)))) == 0
}

// mergeJSONHook is the shared JSON hook-file merge. For an empty file it emits
// newDoc through the canonical serializer; otherwise it parses the existing
// document, applies mutate (which filters owned entries and adds the desired
// ones, reporting the duplicates collapsed and whether an owned entry existed),
// and reports unchanged when the edited result is semantically identical to the
// original so the file is left untouched.
func mergeJSONHook(existing []byte, newDoc any, mutate func(*hujson.Object) (dupes int, hadOwned bool, err error)) (mergeOutcome, error) {
	if isEmptyConfig(existing) {
		b, err := marshalHookJSON(newDoc)
		if err != nil {
			return mergeOutcome{}, err
		}
		return mergeOutcome{data: b, status: StatusInstalled, write: true}, nil
	}

	cfg, err := parseJSONConfig(existing)
	if err != nil {
		return mergeOutcome{}, err
	}
	obj, err := cfg.object()
	if err != nil {
		return mergeOutcome{}, err
	}
	dupes, hadOwned, err := mutate(obj)
	if err != nil {
		return mergeOutcome{}, err
	}
	packed := cfg.pack()

	same, err := jsonSemanticEqual(existing, packed)
	if err != nil {
		return mergeOutcome{}, err
	}
	if same {
		return mergeOutcome{data: packed, status: StatusUnchanged}, nil
	}
	status := StatusInstalled
	if hadOwned {
		status = StatusUpdated
	}
	return mergeOutcome{data: packed, status: status, dupes: dupes, write: true}, nil
}

// mergeEventArray filters the obot-sentry-owned entries out of one event's array and
// appends the single desired entry, returning the duplicates collapsed (owned
// entries removed beyond the one we re-add) and whether any owned entry existed.
// filter is the layout-specific remover: filterDirectOwned for Cursor/VS Code,
// filterNestedOwned for Claude's matcher groups.
func mergeEventArray(hooks *hujson.Object, event string, desired any, filter func(*hujson.Array) int) (dupes int, hadOwned bool, err error) {
	arr, err := getOrCreateArrayMember(hooks, event)
	if err != nil {
		return 0, false, err
	}
	removed := filter(arr)
	entry, err := jsonValueFromGo(desired)
	if err != nil {
		return 0, false, err
	}
	arrayAppend(arr, entry)
	return max(0, removed-1), removed > 0, nil
}

// mergeClaude converges Claude Code's nested settings.json: one matcher-group
// entry per event, each carrying the obot-sentry command as an inner hook.
func mergeClaude(existing []byte, exe, goos string, enforcing bool) (mergeOutcome, error) {
	desired := desiredClaude(exe, goos, enforcing)
	removedHooks := 0
	out, err := mergeJSONHook(existing, desired, func(obj *hujson.Object) (int, bool, error) {
		if enforcing {
			objectSetAll(obj, claudeDisableSideloadKey, hujson.Value{Value: hujson.Bool(true)})
			if err := ensureMarketplaceBlocked(obj, claudeBlockedMarketplacesKey, claudeSkillsDirBlock); err != nil {
				return 0, false, err
			}
		}
		hooks, err := getOrCreateObjectMember(obj, "hooks")
		if err != nil {
			return 0, false, err
		}
		if !enforcing {
			removedHooks, err = filterJSONHookEvents(hooks, true, isOwnedEnforcementCommand)
			if err != nil {
				return 0, false, err
			}
		}
		events := []struct {
			key   string
			group claudeMatcherGroup
		}{
			{"PostToolUse", desired.Hooks.PostToolUse[0]},
			{"PostToolUseFailure", desired.Hooks.PostToolUseFailure[0]},
		}
		for i, event := range preToolEvents(localagent.ClaudeCode, enforcing) {
			events = append(events, struct {
				key   string
				group claudeMatcherGroup
			}{event, desired.Hooks.PreToolUse[i]})
		}
		dupes, hadOwned := 0, false
		for _, ev := range events {
			d, owned, err := mergeEventArray(hooks, ev.key, ev.group, filterNestedOwned)
			if err != nil {
				return 0, false, err
			}
			dupes += d
			hadOwned = hadOwned || owned
		}
		return dupes, hadOwned || removedHooks > 0, nil
	})
	out.removed = removedHooks
	return out, err
}

// ensureMarketplaceBlocked makes every member of obj named key a list holding
// want's source, keeping existing entries. Claude Code keeps the last of a
// repeated key, so every occurrence is fixed, and it ignores a non-list value
// (2.1.332), so one is replaced.
func ensureMarketplaceBlocked(obj *hujson.Object, key string, want claudeMarketplaceSource) error {
	entry, err := jsonValueFromGo(want)
	if err != nil {
		return err
	}
	found := false
	for i := range obj.Members {
		if memberName(obj.Members[i]) != key {
			continue
		}
		found = true
		arr, ok := asArray(&obj.Members[i].Value)
		if !ok {
			set := hujson.Value{Value: &hujson.Array{Elements: []hujson.Value{entry.Clone()}}}
			set.BeforeExtra = cloneExtra(obj.Members[i].Value.BeforeExtra)
			obj.Members[i].Value = set
			continue
		}
		if !slices.ContainsFunc(arr.Elements, func(v hujson.Value) bool { return marketplaceSource(v) == want.Source }) {
			arrayAppend(arr, entry.Clone())
		}
	}
	if !found {
		objectSet(obj, key, hujson.Value{Value: &hujson.Array{Elements: []hujson.Value{entry}}})
	}
	return nil
}

// marketplaceSource returns an entry's last "source" member, as JSON.parse keeps.
func marketplaceSource(v hujson.Value) string {
	obj, ok := asObject(&v)
	if !ok {
		return ""
	}
	source := ""
	for _, m := range obj.Members {
		if memberName(m) != "source" {
			continue
		}
		source = ""
		if lit, ok := m.Value.Value.(hujson.Literal); ok && lit.Kind() == '"' {
			source = lit.String()
		}
	}
	return source
}

// mergeCursor converges Cursor's hooks.json: direct command entries in each
// event array, plus the supported schema version forced to 1.
func mergeCursor(existing []byte, exe, goos string, enforcing bool) (mergeOutcome, error) {
	desired := desiredCursor(exe, goos, enforcing)
	removedHooks := 0
	out, err := mergeJSONHook(existing, desired, func(obj *hujson.Object) (int, bool, error) {
		objectSet(obj, "version", hujson.Value{Value: hujson.Int(cursorVersion)})
		hooks, err := getOrCreateObjectMember(obj, "hooks")
		if err != nil {
			return 0, false, err
		}
		if !enforcing {
			removedHooks, err = filterJSONHookEvents(hooks, false, isOwnedEnforcementCommand)
			if err != nil {
				return 0, false, err
			}
		}
		events := []struct {
			key   string
			entry cursorHook
		}{
			{"postToolUse", desired.Hooks.PostToolUse[0]},
			{"postToolUseFailure", desired.Hooks.PostToolUseFailure[0]},
		}
		for _, entry := range desired.Hooks.BeforeMCPExecution {
			events = append(events, struct {
				key   string
				entry cursorHook
			}{string(enforce.EventCursorBeforeMCPExecution), entry})
		}
		for _, entry := range desired.Hooks.PreToolUse {
			events = append(events, struct {
				key   string
				entry cursorHook
			}{string(enforce.EventCursorPreToolUse), entry})
		}
		dupes, hadOwned := 0, false
		for _, ev := range events {
			d, owned, err := mergeEventArray(hooks, ev.key, ev.entry, filterDirectOwned)
			if err != nil {
				return 0, false, err
			}
			dupes += d
			hadOwned = hadOwned || owned
		}
		return dupes, hadOwned || removedHooks > 0, nil
	})
	out.removed = removedHooks
	return out, err
}

// mergeVSCodeHook converges the dedicated Copilot obot-sentry.json: a single direct
// PostToolUse command entry.
func mergeVSCodeHook(existing []byte, exe, goos string) (mergeOutcome, error) {
	desired := desiredVSCode(exe, goos)
	return mergeJSONHook(existing, desired, func(obj *hujson.Object) (int, bool, error) {
		hooks, err := getOrCreateObjectMember(obj, "hooks")
		if err != nil {
			return 0, false, err
		}
		return mergeEventArray(hooks, "PostToolUse", desired.Hooks.PostToolUse[0], filterDirectOwned)
	})
}

// mergeKiro converges the dedicated Kiro obot-sentry.json by replacing the
// whole document with the desired one.
//
// Unlike the other hook files, nothing else in this file is kept. Kiro
// validates a hook file as a unit: one entry that fails its schema (an empty
// object is enough) makes it skip the file, the owned hooks included. Keeping
// entries this package does not own would let such an entry, or an unknown
// field Kiro later starts to reject, switch the hooks off for good while every
// run reported the file unchanged. The file is obot-sentry's own, and Kiro
// loads every other *.json in the directory, so a user's hooks belong in their
// own file. For the same reason a file that is not valid JSON, which Kiro also
// skips, is replaced rather than reported as an error.
func mergeKiro(existing []byte, exe, goos string, enforcing bool) (mergeOutcome, error) {
	desired := desiredKiro(exe, goos, enforcing)
	data, err := marshalHookJSON(desired)
	if err != nil {
		return mergeOutcome{}, err
	}
	if isEmptyConfig(existing) {
		return mergeOutcome{data: data, status: StatusInstalled, write: true}, nil
	}
	if strictJSONEqual(existing, data) {
		return mergeOutcome{data: existing, status: StatusUnchanged}, nil
	}

	// The counts only describe what the replaced file held, for the summary.
	owned, enforcementOwned := countKiroOwned(existing)
	out := mergeOutcome{data: data, status: StatusInstalled, write: true}
	if owned > 0 {
		out.status = StatusUpdated
	}
	if !enforcing {
		out.removed = enforcementOwned
	}
	out.dupes = max(0, owned-len(desired.Hooks)-out.removed)
	return out, nil
}

// removeKiroHooks removes every owned entry from the Kiro hook file. The file
// is left in place even when that empties it: Kiro rejects an empty hooks
// array as invalid and loads nothing from it, which is the intended result.
// A file with no hooks array to filter (not JSON, not an object, hooks of
// another type) is left as it is for the same reason: Kiro loads nothing from
// it, and install would have replaced it rather than fail.
func removeKiroHooks(existing []byte) (mergeOutcome, error) {
	unchanged := mergeOutcome{data: existing, status: StatusUnchanged}
	if isEmptyConfig(existing) {
		return unchanged, nil
	}
	cfg, err := parseJSONConfig(existing)
	if err != nil {
		return unchanged, nil
	}
	obj, err := cfg.object()
	if err != nil {
		return unchanged, nil
	}
	hooksValue := objectMember(obj, "hooks")
	if hooksValue == nil {
		return unchanged, nil
	}
	hooks, ok := asArray(hooksValue)
	if !ok {
		return unchanged, nil
	}
	removed := filterKiro(hooks, isOwnedCommand)
	if removed == 0 {
		return unchanged, nil
	}
	return mergeOutcome{data: cfg.pack(), status: StatusRemoved, removed: removed, write: true}, nil
}

// filterKiro removes the hooks whose action.command matches owned, returning
// the count removed. Entries that aren't objects, or whose action isn't a
// command, are not counted as owned. Uninstall keeps them; install replaces
// the whole file (see mergeKiro).
func filterKiro(arr *hujson.Array, owned func(string) bool) int {
	removed := 0
	kept := arr.Elements[:0]
	for i := range arr.Elements {
		if cmd, ok := kiroEntryCommand(&arr.Elements[i]); ok && owned(cmd) {
			removed++
			continue
		}
		kept = append(kept, arr.Elements[i])
	}
	arr.Elements = kept
	return removed
}

// kiroEntryCommand returns a Kiro hook's action.command.
func kiroEntryCommand(entry *hujson.Value) (string, bool) {
	obj, ok := asObject(entry)
	if !ok {
		return "", false
	}
	action := objectMember(obj, "action")
	if action == nil {
		return "", false
	}
	return entryCommand(action)
}

// Kiro's managed settings file holds a "settings" object and a "rules" array of
// permission rules. kiroCLIV2Key is one member of settings, a single key with a
// dot in its name, that the Kiro CLI reads: false makes it refuse to start its
// v2 agent engine, which runs no hooks.
const (
	kiroSettingsKey = "settings"
	kiroRulesKey    = "rules"
	kiroCLIV2Key    = "cli_v2.enabled"
)

// mergeKiroManagedSettings turns the Kiro CLI's v2 agent engine off in Kiro's
// managed settings file when enforcement is on. The v2 engine runs no hooks, so
// without this a user can leave enforcement with --v2 or a piped session. With
// the setting, kiro-cli 3.8.1 exits 5 instead of starting v2, whatever
// KIRO_HOME holds.
//
// The file is an administrator's as much as obot-sentry's, and Kiro is strict
// about it: its documentation says a file with a member it does not know is
// rejected, and it denies every tool call when the file has "settings" without
// a "rules" array. So only the one setting is written, and everything else in
// the file is kept as it is, whether or not Kiro accepts it: obot-sentry does
// not judge the rest of an administrator's file. An empty rules array (no
// rules) is added only when this run creates "settings", so that adding the
// setting does not itself start the deny-all. A file that already has
// "settings" without "rules" keeps denying every call: adding the array there
// would lift a restriction the administrator's file imposes. A file that is not strict JSON, that repeats a key so
// that the edit would not take, or whose settings or rules have another type,
// is not edited: replacing an administrator's rules is not obot-sentry's call.
// That is reported as an error. A file holding only white space is written
// fresh.
//
// With enforcement off nothing is written and an existing setting is left in
// place: it carries no marker, so it cannot be told from one an administrator
// set, which is also why uninstall leaves it.
func mergeKiroManagedSettings(existing []byte, enforcing bool) (mergeOutcome, error) {
	if !enforcing {
		return mergeOutcome{data: existing, status: StatusUnchanged}, nil
	}
	if isEmptyConfig(existing) {
		data, err := marshalHookJSON(map[string]any{
			kiroSettingsKey: map[string]any{kiroCLIV2Key: false},
			kiroRulesKey:    []any{},
		})
		if err != nil {
			return mergeOutcome{}, err
		}
		return mergeOutcome{data: data, status: StatusInstalled, write: true}, nil
	}

	before, err := decodeKiroManagedSettings(existing)
	if err != nil {
		return mergeOutcome{}, err
	}
	// Rules are owed only when this run is the one that adds "settings".
	needRules := !before.hasSettings && !before.hasRules
	if before.v2Off && !needRules {
		return mergeOutcome{data: existing, status: StatusUnchanged}, nil
	}

	cfg, err := parseJSONConfig(existing)
	if err != nil {
		return mergeOutcome{}, err
	}
	obj, err := cfg.object()
	if err != nil {
		return mergeOutcome{}, err
	}
	settings, err := getOrCreateObjectMember(obj, kiroSettingsKey)
	if err != nil {
		return mergeOutcome{}, err
	}
	objectSetAll(settings, kiroCLIV2Key, hujson.Value{Value: hujson.Bool(false)})
	if needRules {
		if _, err := getOrCreateArrayMember(obj, kiroRulesKey); err != nil {
			return mergeOutcome{}, err
		}
	}
	data := cfg.pack()

	// The edit works on the syntax tree, where a repeated key could leave a
	// parser reading another value than the one just set. Check the result the
	// way a parser reads it before it replaces an administrator's file.
	after, err := decodeKiroManagedSettings(data)
	if err != nil {
		return mergeOutcome{}, err
	}
	if !after.v2Off || after.hasRules != (before.hasRules || needRules) {
		return mergeOutcome{}, fmt.Errorf("could not set %q to false; the file may repeat a key", kiroCLIV2Key)
	}
	status := StatusInstalled
	if before.v2Set {
		status = StatusUpdated
	}
	return mergeOutcome{data: data, status: status, write: true}, nil
}

// kiroManagedState is what a strict JSON parser reads from Kiro's managed
// settings file, as far as obot-sentry's one setting goes.
type kiroManagedState struct {
	hasSettings bool // settings is present, as an object
	v2Set       bool // settings has the cli_v2.enabled key
	v2Off       bool // and it is false
	hasRules    bool // rules is present, as an array
}

// decodeKiroManagedSettings reads the file as strict JSON, the way Kiro does,
// and refuses a shape obot-sentry will not edit.
func decodeKiroManagedSettings(data []byte) (kiroManagedState, error) {
	switch {
	case bytes.HasPrefix(data, []byte(utf8BOM)):
		return kiroManagedState{}, errors.New("the file starts with a UTF-8 byte-order mark, so obot-sentry will not edit it; save it as UTF-8 without a byte-order mark (Windows PowerShell's -Encoding UTF8 adds one)")
	case bytes.HasPrefix(data, []byte{0xFF, 0xFE}), bytes.HasPrefix(data, []byte{0xFE, 0xFF}):
		return kiroManagedState{}, errors.New("the file is UTF-16 or UTF-32, so obot-sentry will not edit it; save it as UTF-8 without a byte-order mark (Windows PowerShell's Out-File and > write UTF-16)")
	}
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(data, &doc); err != nil || doc == nil {
		return kiroManagedState{}, errors.New("the file is not a JSON object, so obot-sentry will not edit it; fix or remove it")
	}
	var state kiroManagedState
	if raw, ok := doc[kiroSettingsKey]; ok {
		var settings map[string]json.RawMessage
		if err := json.Unmarshal(raw, &settings); err != nil || settings == nil {
			return kiroManagedState{}, fmt.Errorf("its %q is not an object, so obot-sentry will not edit it", kiroSettingsKey)
		}
		state.hasSettings = true
		if v, ok := settings[kiroCLIV2Key]; ok {
			state.v2Set = true
			state.v2Off = string(bytes.TrimSpace(v)) == "false"
		}
	}
	if raw, ok := doc[kiroRulesKey]; ok {
		var rules []json.RawMessage
		if err := json.Unmarshal(raw, &rules); err != nil || rules == nil {
			return kiroManagedState{}, fmt.Errorf("its %q is not an array, so obot-sentry will not edit it", kiroRulesKey)
		}
		state.hasRules = true
	}
	return state, nil
}

// strictJSONEqual reports whether a and b are the same document under strict
// JSON. Kiro reads its hook files with JSON.parse, so a comment, a trailing
// comma or a byte-order mark makes it skip the file; the lenient comparison the
// other hook files use would call such a file unchanged.
func strictJSONEqual(a, b []byte) bool {
	var va, vb any
	if json.Unmarshal(a, &va) != nil || json.Unmarshal(b, &vb) != nil {
		return false
	}
	return reflect.DeepEqual(va, vb)
}

// countKiroOwned counts the owned hooks in an existing Kiro file, and how many
// of them are enforcement hooks. A file it cannot read as a document with a
// hooks array counts as holding none.
func countKiroOwned(existing []byte) (owned, enforcement int) {
	count := func(match func(string) bool) int {
		cfg, err := parseJSONConfig(existing)
		if err != nil {
			return 0
		}
		obj, err := cfg.object()
		if err != nil {
			return 0
		}
		hooksValue := objectMember(obj, "hooks")
		if hooksValue == nil {
			return 0
		}
		hooks, ok := asArray(hooksValue)
		if !ok {
			return 0
		}
		return filterKiro(hooks, match)
	}
	return count(isOwnedCommand), count(isOwnedEnforcementCommand)
}

// mergeVSCodeSettings converges the JSONC VS Code user settings: it merges the
// obot-sentry-owned values under chat.hookFilesLocations (enable the Copilot hook
// directory, disable the three default Claude locations) without disturbing any
// custom location the operator configured. Unlike the hook files, these values
// carry no ownership marker, so an existing managed key is the updated-vs-
// installed signal.
func mergeVSCodeSettings(existing []byte) (mergeOutcome, error) {
	if isEmptyConfig(existing) {
		b, err := marshalHookJSON(newVSCodeSettings())
		if err != nil {
			return mergeOutcome{}, err
		}
		return mergeOutcome{data: b, status: StatusInstalled, write: true}, nil
	}

	cfg, err := parseJSONConfig(existing)
	if err != nil {
		return mergeOutcome{}, err
	}
	obj, err := cfg.object()
	if err != nil {
		return mergeOutcome{}, err
	}
	loc, err := getOrCreateObjectMember(obj, "chat.hookFilesLocations")
	if err != nil {
		return mergeOutcome{}, err
	}
	hadKey := false
	for _, sv := range desiredVSCodeHookLocations() {
		if objectMember(loc, sv.Key) != nil {
			hadKey = true
		}
		objectSet(loc, sv.Key, hujson.Value{Value: hujson.Bool(sv.Value)})
	}
	packed := cfg.pack()

	same, err := jsonSemanticEqual(existing, packed)
	if err != nil {
		return mergeOutcome{}, err
	}
	if same {
		return mergeOutcome{data: packed, status: StatusUnchanged}, nil
	}
	status := StatusInstalled
	if hadKey {
		status = StatusUpdated
	}
	return mergeOutcome{data: packed, status: status, write: true}, nil
}

// mergeCodex converges Codex's requirements.toml through the decode/re-encode
// cycle: force [features].hooks = true, filter the obot-sentry-owned inner hooks out
// of the PostToolUse array-of-tables, append the one desired group, and
// re-encode. The comparison is against the re-encoded original — the encoder
// normalizes formatting on first touch, so an already-normalized file with the
// desired hook re-encodes identically and reports unchanged.
func mergeCodex(existing []byte, exe, goos string, enforcing bool) (mergeOutcome, error) {
	m, err := parseCodexTOML(existing)
	if err != nil {
		return mergeOutcome{}, err
	}
	// Re-encode before mutating to get the normalized original: comparing the
	// merged output against this (not the raw bytes) means a hand-formatted file
	// that already holds the desired hook still reports unchanged.
	normalized, err := encodeCodexTOML(m)
	if err != nil {
		return mergeOutcome{}, err
	}

	if err := setCodexFeaturePins(m, codexFeaturePins()); err != nil {
		return mergeOutcome{}, err
	}

	removedHooks := 0
	if !enforcing {
		removedHooks, err = filterAllCodexHooks(m, isOwnedEnforcementCommand)
		if err != nil {
			return mergeOutcome{}, err
		}
	}

	// The desired groups, keyed by the event array they belong in.
	desired := desiredCodex(exe, goos, enforcing)
	events := []struct {
		key    string
		groups []codexHookGroup
	}{{"PostToolUse", desired.PostToolUse}}
	for i, event := range preToolEvents(localagent.Codex, enforcing) {
		events = append(events, struct {
			key    string
			groups []codexHookGroup
		}{event, desired.PreToolUse[i : i+1]})
	}

	removed := 0
	for _, ev := range events {
		r, err := filterCodexOwned(m, ev.key)
		if err != nil {
			return mergeOutcome{}, err
		}
		removed += r
	}

	hooks, ok := m["hooks"].(map[string]any)
	if !ok {
		if m["hooks"] != nil {
			return mergeOutcome{}, fmt.Errorf("codex [hooks] is %T, want a table", m["hooks"])
		}
		hooks = map[string]any{}
		m["hooks"] = hooks
	}
	for _, ev := range events {
		groups, err := tableSlice(hooks[ev.key])
		if err != nil {
			return mergeOutcome{}, fmt.Errorf("codex [[hooks.%s]] %w", ev.key, err)
		}
		hooks[ev.key] = append(groups, codexDesiredGroups(ev.groups)...)
	}

	out, err := encodeCodexTOML(m)
	if err != nil {
		return mergeOutcome{}, err
	}
	if bytes.Equal(out, normalized) {
		return mergeOutcome{data: out, status: StatusUnchanged}, nil
	}
	status := StatusInstalled
	if removed > 0 || removedHooks > 0 {
		status = StatusUpdated
	}
	return mergeOutcome{data: out, status: status, dupes: max(0, removed-1), removed: removedHooks, write: true}, nil
}
