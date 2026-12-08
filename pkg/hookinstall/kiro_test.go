package hookinstall

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/obot-platform/obot-sentry/pkg/localagent"
)

func decodeKiro(t *testing.T, data []byte) kiroDocument {
	t.Helper()
	// Strict, as Kiro reads it: JSON.parse rejects a file with a comment.
	var doc kiroDocument
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatalf("decoding Kiro hook file: %v\n%s", err, data)
	}
	return doc
}

// TestKiroFreshFile pins the whole written document against Kiro's v1 schema:
// version, a non-empty hooks array, and per hook a name, trigger, a matcher that
// compiles as a RegExp, a command action, and a timeout.
func TestKiroFreshFile(t *testing.T) {
	for _, tc := range []struct {
		goos, exe string
		audit     string
		enforce   string
	}{
		{"darwin", macExe,
			"/usr/local/bin/obot-sentry audit submit --agent kiro --phase post-tool --managed-by obot-sentry",
			"/usr/local/bin/obot-sentry enforce --agent kiro --event PreToolUse --managed-by obot-sentry || exit 2"},
		// cmd.exe runs the command, so no PowerShell call operator.
		{"windows", winExe,
			`"C:\Program Files\Obot\obot-sentry\obot-sentry.exe" audit submit --agent kiro --phase post-tool --managed-by obot-sentry`,
			`"C:\Program Files\Obot\obot-sentry\obot-sentry.exe" enforce --agent kiro --event PreToolUse --managed-by obot-sentry || exit 2`},
	} {
		t.Run(tc.goos, func(t *testing.T) {
			out, err := mergeConfig(destFor(t, localagent.Kiro, FormatJSON), nil, tc.exe, tc.goos, true)
			if err != nil {
				t.Fatal(err)
			}
			if out.status != StatusInstalled || !out.write {
				t.Fatalf("status = %s, write = %v", out.status, out.write)
			}
			doc := decodeKiro(t, out.data)
			want := kiroDocument{Version: "v1", Hooks: []kiroHook{
				{Name: "Obot audit", Trigger: "PostToolUse", Matcher: ".*", Action: kiroAction{Type: "command", Command: tc.audit}, Timeout: hookTimeout},
				{Name: "Obot tool policy", Trigger: "PreToolUse", Matcher: ".*", Action: kiroAction{Type: "command", Command: tc.enforce}, Timeout: hookTimeout},
			}}
			if got, _ := json.Marshal(doc); string(got) != string(mustMarshal(t, want)) {
				t.Fatalf("document =\n%s\nwant\n%s", got, mustMarshal(t, want))
			}
		})
	}
}

func mustMarshal(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestKiroConverges covers the lifecycle on one file: a second run is a no-op,
// dropping --enforce removes the enforcement hook, and uninstall removes ours.
func TestKiroConverges(t *testing.T) {
	d := destFor(t, localagent.Kiro, FormatJSON)
	enforced, err := mergeConfig(d, nil, macExe, "darwin", true)
	if err != nil {
		t.Fatal(err)
	}
	if doc := decodeKiro(t, enforced.data); len(doc.Hooks) != 2 {
		t.Fatalf("hooks = %+v, want audit and enforce", doc.Hooks)
	}

	again, err := mergeConfig(d, enforced.data, macExe, "darwin", true)
	if err != nil {
		t.Fatal(err)
	}
	if again.status != StatusUnchanged || again.write {
		t.Fatalf("second run status = %s, write = %v", again.status, again.write)
	}

	auditOnly, err := mergeConfig(d, enforced.data, macExe, "darwin", false)
	if err != nil {
		t.Fatal(err)
	}
	if auditOnly.status != StatusUpdated || auditOnly.removed != 1 || auditOnly.dupes != 0 {
		t.Fatalf("audit-only run = %+v", auditOnly)
	}
	doc := decodeKiro(t, auditOnly.data)
	if len(doc.Hooks) != 1 || doc.Hooks[0].Trigger != "PostToolUse" {
		t.Fatalf("audit-only hooks = %+v", doc.Hooks)
	}

	removed, err := removeConfig(d, auditOnly.data)
	if err != nil {
		t.Fatal(err)
	}
	if removed.status != StatusRemoved || removed.removed != 1 {
		t.Fatalf("uninstall = %+v", removed)
	}
}

// TestKiroReplacesWholeFile: Kiro validates a hook file as a unit, so one entry
// that fails its schema makes it skip the file, the owned hooks included. The
// file is replaced whole, so nothing a user adds to it can keep the hooks off
// across a convergence, and the run does not report the file as unchanged.
func TestKiroReplacesWholeFile(t *testing.T) {
	d := destFor(t, localagent.Kiro, FormatJSON)
	fresh, err := mergeConfig(d, nil, macExe, "darwin", true)
	if err != nil {
		t.Fatal(err)
	}
	withEntry := func(entry string) string {
		out := strings.Replace(string(fresh.data), `"hooks": [`, `"hooks": [`+entry+`,`, 1)
		if out == string(fresh.data) {
			t.Fatal("test setup: could not add an entry")
		}
		return out
	}
	for name, existing := range map[string]string{
		"empty object entry":     withEntry(`{}`),
		"entry with no action":   withEntry(`{"name": "x", "trigger": "PreToolUse"}`),
		"non-object entry":       withEntry(`7`),
		"another hook":           withEntry(`{"name": "Lint", "trigger": "PostFileSave", "action": {"type": "command", "command": "npm run lint"}}`),
		"unknown top-level key":  strings.Replace(string(fresh.data), `"version": "v1",`, `"version": "v1", "enabled": false,`, 1),
		"hooks is not an array":  `{"version": "v1", "hooks": {}}`,
		"document is not object": `[]`,
		"not JSON":               `{"version": "v1", "hooks": [`,
		"comment":                "// off\n" + string(fresh.data),
		"trailing comma":         strings.Replace(string(fresh.data), `"timeout": 30`, `"timeout": 30,`, 1),
		"byte-order mark":        "\ufeff" + string(fresh.data),
	} {
		t.Run(name, func(t *testing.T) {
			if existing == string(fresh.data) {
				t.Fatal("test setup: the file was not changed")
			}
			out, err := mergeConfig(d, []byte(existing), macExe, "darwin", true)
			if err != nil {
				t.Fatal(err)
			}
			if !out.write || out.status == StatusUnchanged {
				t.Fatalf("status = %s, write = %v, want the file rewritten", out.status, out.write)
			}
			if string(out.data) != string(fresh.data) {
				t.Fatalf("data =\n%s\nwant the fresh document\n%s", out.data, fresh.data)
			}
		})
	}
}

// TestKiroReplacesStaleAndDuplicateEntries: an old binary path and a duplicate
// both collapse to the one current entry.
func TestKiroReplacesStaleAndDuplicateEntries(t *testing.T) {
	stale := `{"name": "Obot audit", "trigger": "PostToolUse", "matcher": ".*", "action": {"type": "command", "command": "/opt/old/obot-sentry audit submit --agent kiro --phase post-tool --managed-by obot-sentry"}, "timeout": 30}`
	existing := `{"version": "v0", "hooks": [` + stale + `, ` + stale + `]}`
	out, err := mergeConfig(destFor(t, localagent.Kiro, FormatJSON), []byte(existing), macExe, "darwin", false)
	if err != nil {
		t.Fatal(err)
	}
	if out.status != StatusUpdated || out.dupes != 1 {
		t.Fatalf("outcome = %+v", out)
	}
	doc := decodeKiro(t, out.data)
	if doc.Version != "v1" {
		t.Errorf("version = %q, want forced to v1", doc.Version)
	}
	if len(doc.Hooks) != 1 || !strings.HasPrefix(doc.Hooks[0].Action.Command, macExe+" ") {
		t.Fatalf("hooks = %+v", doc.Hooks)
	}
}

// TestKiroReenablesDisabledHook: turning a hook off in Kiro's Agent Hooks
// panel writes "enabled": false into our entry. The next convergence replaces
// the entry, which turns the hook back on.
func TestKiroReenablesDisabledHook(t *testing.T) {
	d := destFor(t, localagent.Kiro, FormatJSON)
	fresh, err := mergeConfig(d, nil, macExe, "darwin", false)
	if err != nil {
		t.Fatal(err)
	}
	disabled := strings.Replace(string(fresh.data), `"name": "Obot audit",`, `"name": "Obot audit", "enabled": false,`, 1)
	if disabled == string(fresh.data) {
		t.Fatal("test setup: could not disable the hook")
	}
	out, err := mergeConfig(d, []byte(disabled), macExe, "darwin", false)
	if err != nil {
		t.Fatal(err)
	}
	if out.status != StatusUpdated || !out.write || strings.Contains(string(out.data), `"enabled"`) {
		t.Fatalf("outcome = %s, write = %v, data:\n%s", out.status, out.write, out.data)
	}
}

func kiroManagedDest(t *testing.T, goos string) Destination {
	t.Helper()
	for _, d := range Destinations(goos) {
		if d.Agent == localagent.Kiro && d.SettingsOnly {
			return d
		}
	}
	t.Fatalf("no %s Kiro managed settings destination", goos)
	return Destination{}
}

// TestKiroManagedSettingsFresh: with enforcement on and no file, the file is
// written with the v2 engine off and the empty rules array Kiro requires next
// to settings. With enforcement off nothing is written.
func TestKiroManagedSettingsFresh(t *testing.T) {
	for _, goos := range []string{"darwin", "windows"} {
		d := kiroManagedDest(t, goos)
		off, err := mergeConfig(d, nil, macExe, goos, false)
		if err != nil {
			t.Fatal(err)
		}
		if off.status != StatusUnchanged || off.write {
			t.Fatalf("%s enforcement off: status = %s, write = %v", goos, off.status, off.write)
		}

		out, err := mergeConfig(d, nil, macExe, goos, true)
		if err != nil {
			t.Fatal(err)
		}
		if out.status != StatusInstalled || !out.write {
			t.Fatalf("%s: status = %s, write = %v", goos, out.status, out.write)
		}
		var doc any
		if err := json.Unmarshal(out.data, &doc); err != nil {
			t.Fatal(err)
		}
		want := map[string]any{"settings": map[string]any{"cli_v2.enabled": false}, "rules": []any{}}
		if got, _ := json.Marshal(doc); string(got) != string(mustMarshal(t, want)) {
			t.Fatalf("%s document = %s", goos, got)
		}

		again, err := mergeConfig(d, out.data, macExe, goos, true)
		if err != nil {
			t.Fatal(err)
		}
		if again.status != StatusUnchanged || again.write {
			t.Fatalf("%s second run: status = %s, write = %v", goos, again.status, again.write)
		}
	}
}

// TestKiroManagedSettingsKeepsAdministratorContent: only the one setting is
// changed in an administrator's file. A missing rules array is added only when
// the file had no settings either.
func TestKiroManagedSettingsKeepsAdministratorContent(t *testing.T) {
	d := kiroManagedDest(t, "darwin")
	rule := `{"capability": "mcp", "effect": "deny", "match": ["*"], "exclude": ["linear/*"]}`
	for name, tc := range map[string]struct {
		existing string
		status   Status
		keep     []string
		noRules  bool // the file stays without a rules array
	}{
		"rules only":       {`{"rules": [` + rule + `]}`, StatusInstalled, []string{rule}, false},
		"sign-in settings": {`{"settings": {"idc_region": "us-east-1"}, "rules": [` + rule + `]}`, StatusInstalled, []string{rule, `"idc_region": "us-east-1"`}, false},
		// Kiro denies every call for this file. Adding rules would lift that.
		"settings no rules": {`{"settings": {"idc_region": "us-east-1"}}`, StatusInstalled, []string{`"idc_region": "us-east-1"`}, true},
		"empty settings":    {`{"settings": {}}`, StatusInstalled, nil, true},
		"v2 on, no rules":   {`{"settings": {"cli_v2.enabled": true}}`, StatusUpdated, nil, true},
		"v2 turned on":      {`{"settings": {"cli_v2.enabled": true}, "rules": []}`, StatusUpdated, nil, false},
		"v2 not a boolean":  {`{"settings": {"cli_v2.enabled": "no"}, "rules": []}`, StatusUpdated, nil, false},
		"empty object":      {`{}`, StatusInstalled, nil, false},
	} {
		t.Run(name, func(t *testing.T) {
			out, err := mergeConfig(d, []byte(tc.existing), macExe, "darwin", true)
			if err != nil {
				t.Fatal(err)
			}
			if out.status != tc.status || !out.write {
				t.Fatalf("status = %s, write = %v", out.status, out.write)
			}
			for _, keep := range tc.keep {
				if !strings.Contains(string(out.data), keep) {
					t.Fatalf("lost %s:\n%s", keep, out.data)
				}
			}
			state, err := decodeKiroManagedSettings(out.data)
			if err != nil || !state.v2Off || state.hasRules == tc.noRules {
				t.Fatalf("state = %+v, err = %v:\n%s", state, err, out.data)
			}
			var doc map[string]any
			if err := json.Unmarshal(out.data, &doc); err != nil {
				t.Fatal(err)
			}
			for key := range doc {
				if key != "settings" && key != "rules" {
					t.Fatalf("added top-level member %q, which Kiro rejects", key)
				}
			}
		})
	}

	// Already as wanted: untouched, byte for byte.
	current := `{"rules": [` + rule + `], "settings": {"cli_v2.enabled": false, "idc_region": "us-east-1"}}`
	out, err := mergeConfig(d, []byte(current), macExe, "darwin", true)
	if err != nil {
		t.Fatal(err)
	}
	if out.status != StatusUnchanged || out.write || string(out.data) != current {
		t.Fatalf("status = %s, write = %v", out.status, out.write)
	}

	// Settings without rules, v2 already off: nothing is owed, so no rules are
	// added on a later run either.
	denyAll := `{"settings": {"cli_v2.enabled": false}}`
	out, err = mergeConfig(d, []byte(denyAll), macExe, "darwin", true)
	if err != nil {
		t.Fatal(err)
	}
	if out.status != StatusUnchanged || out.write || string(out.data) != denyAll {
		t.Fatalf("status = %s, write = %v", out.status, out.write)
	}

	// Enforcement off, and uninstall, leave the setting: it carries no marker.
	for _, run := range []func() (mergeOutcome, error){
		func() (mergeOutcome, error) { return mergeConfig(d, []byte(current), macExe, "darwin", false) },
		func() (mergeOutcome, error) { return removeConfig(d, []byte(current)) },
	} {
		out, err := run()
		if err != nil {
			t.Fatal(err)
		}
		if out.status != StatusUnchanged || out.write {
			t.Fatalf("status = %s, write = %v", out.status, out.write)
		}
	}
}

// TestKiroManagedSettingsRefusesUnusableFile: a file Kiro itself refuses, or
// whose members have another type than obot-sentry can edit, is an error and
// is never overwritten.
func TestKiroManagedSettingsRefusesUnusableFile(t *testing.T) {
	d := kiroManagedDest(t, "darwin")
	for name, existing := range map[string]string{
		"not JSON":            `{"rules": [`,
		"comment":             "// ours\n" + `{"rules": []}`,
		"byte-order mark":     "\ufeff" + `{"rules": []}`,
		"array document":      `[]`,
		"null document":       `null`,
		"settings not object": `{"settings": [], "rules": []}`,
		"settings null":       `{"settings": null, "rules": []}`,
		"rules not array":     `{"rules": {}}`,
		"rules null":          `{"settings": {}, "rules": null}`,
	} {
		t.Run(name, func(t *testing.T) {
			out, err := mergeConfig(d, []byte(existing), macExe, "darwin", true)
			if err == nil {
				t.Fatalf("expected an error, got status %s write %v:\n%s", out.status, out.write, out.data)
			}
		})
	}
}

// TestRunKiroManagedSettings runs the installer end to end with Kiro's managed
// settings among the destinations. With enforcement on it writes the file. An
// administrator's file it cannot edit fails on its own row, is left as it was,
// and does not stop the other agents' hooks from being installed.
func TestRunKiroManagedSettings(t *testing.T) {
	run := func(t *testing.T, enforce bool, existing string) (string, string, string, error) {
		t.Helper()
		home := t.TempDir()
		machineRoot := realTempDir(t)
		managed := filepath.Join(machineRoot, "Kiro", "managed-settings.json")
		switch existing {
		case "":
		case "<directory>":
			// Something the reader refuses outright.
			if err := os.MkdirAll(managed, 0o755); err != nil {
				t.Fatal(err)
			}
		default:
			if err := os.MkdirAll(filepath.Dir(managed), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(managed, []byte(existing), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		user := &TargetUser{Username: "alice", HomeDir: home, UID: os.Getuid(), GID: os.Getgid()}
		var out bytes.Buffer
		err := (&Installer{
			GOOS:              "darwin",
			Enforce:           enforce,
			Privilege:         func() error { return nil },
			ResolveExe:        func() (string, error) { return macExe, nil },
			ResolveUsers:      func() (UserSet, error) { return UserSet{Users: []*TargetUser{user}}, nil },
			ProvisionIdentity: func() (string, error) { return "/Library/Application Support/obot/obot-sentry", nil },
			ResolveDestinations: func(goos string) []Destination {
				return append(tempDestinations(machineRoot)(goos),
					Destination{Agent: localagent.Kiro, Label: "Kiro", Scope: ScopeUser, Format: FormatJSON, Rel: kiroHookRel},
					Destination{Agent: localagent.Kiro, Label: kiroManagedSettingsLabel, Scope: ScopeMachine, Format: FormatJSON, Abs: managed, SettingsOnly: true},
				)
			},
			Out: &out,
		}).Run(context.Background())
		data, _ := os.ReadFile(managed)
		cursor, _ := os.ReadFile(filepath.Join(machineRoot, "Cursor/hooks.json"))
		return out.String(), string(data), string(cursor), err
	}

	t.Run("written", func(t *testing.T) {
		summary, data, _, err := run(t, true, "")
		if err != nil {
			t.Fatalf("run: %v\n%s", err, summary)
		}
		state, err := decodeKiroManagedSettings([]byte(data))
		if err != nil || !state.v2Off || !state.hasRules {
			t.Fatalf("state = %+v, err = %v:\n%s", state, err, data)
		}
	})

	t.Run("unusable file", func(t *testing.T) {
		const existing = `{"rules": {}}`
		summary, data, cursor, err := run(t, true, existing)
		if err == nil {
			t.Fatalf("expected the run to report a failure:\n%s", summary)
		}
		if data != existing {
			t.Fatalf("the administrator's file was changed:\n%s", data)
		}
		if !strings.Contains(cursor, managedMarker) {
			t.Fatalf("Cursor's hooks were not installed:\n%s\n%s", cursor, summary)
		}
		if !strings.Contains(summary, kiroManagedSettingsLabel) || !strings.Contains(summary, string(StatusFailed)) {
			t.Fatalf("summary does not show the failed row:\n%s", summary)
		}
	})

	// With enforcement off nothing would be written, so the file is not read:
	// one the reader refuses does not fail a run that has no use for it.
	t.Run("enforcement off does not read the file", func(t *testing.T) {
		for _, existing := range []string{"", "<directory>", `{"rules": {}}`} {
			summary, data, _, err := run(t, false, existing)
			if err != nil || strings.Contains(summary, string(StatusFailed)) {
				t.Fatalf("existing %q: err = %v\n%s", existing, err, summary)
			}
			if existing == `{"rules": {}}` && data != existing {
				t.Fatalf("the file was changed:\n%s", data)
			}
		}
	})
	t.Run("enforcement on reports a file it cannot read", func(t *testing.T) {
		summary, _, cursor, err := run(t, true, "<directory>")
		if err == nil {
			t.Fatalf("expected a failure:\n%s", summary)
		}
		// The failed row is this file's, and the other hooks went in.
		var failed []string
		for _, line := range strings.Split(summary, "\n") {
			if strings.Contains(line, string(StatusFailed)) && strings.Contains(line, "managed-settings.json") {
				failed = append(failed, line)
			}
		}
		if len(failed) == 0 || !strings.Contains(failed[0], kiroManagedSettingsLabel) || !strings.Contains(cursor, managedMarker) {
			t.Fatalf("want only the Kiro managed settings row failed:\n%s", summary)
		}
	})
}

// TestKiroUninstallLeavesUnloadableFile: uninstall has nothing to remove from a
// hook file with no hooks array, which Kiro does not load and install would
// replace, so it reports the file unchanged instead of failing.
func TestKiroUninstallLeavesUnloadableFile(t *testing.T) {
	d := destFor(t, localagent.Kiro, FormatJSON)
	for _, existing := range []string{`{"version":`, `[]`, `{"hooks": {}}`, `{"version": "v1"}`, ``} {
		out, err := removeConfig(d, []byte(existing))
		if err != nil {
			t.Fatalf("%q: %v", existing, err)
		}
		if out.status != StatusUnchanged || out.write {
			t.Fatalf("%q: status = %s, write = %v", existing, out.status, out.write)
		}
	}
	// What install writes is still removed, the fail-closed command included.
	fresh, err := mergeConfig(d, nil, macExe, "darwin", true)
	if err != nil {
		t.Fatal(err)
	}
	out, err := removeConfig(d, fresh.data)
	if err != nil {
		t.Fatal(err)
	}
	if out.status != StatusRemoved || out.removed != 2 || strings.Contains(string(out.data), managedMarker) {
		t.Fatalf("uninstall = %+v\n%s", out, out.data)
	}
}

// TestKiroManagedSettingsNamesTheEncoding: files saved by Windows PowerShell
// are refused with a message that says what is wrong with them.
func TestKiroManagedSettingsNamesTheEncoding(t *testing.T) {
	d := kiroManagedDest(t, "windows")
	for want, existing := range map[string]string{
		"UTF-8 byte-order mark": "\ufeff" + `{"rules": []}`,
		"UTF-16 or UTF-32":      "\xff\xfe{\x00}\x00",
	} {
		_, err := mergeConfig(d, []byte(existing), winExe, "windows", true)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("err = %v, want it to mention %s", err, want)
		}
	}
}
