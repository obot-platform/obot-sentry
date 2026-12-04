package hookinstall

import (
	"fmt"
	"path/filepath"
	"strings"

	"github.com/obot-platform/obot-sentry/pkg/localagent"
)

type Destination struct {
	Agent  Agent
	Label  string
	Scope  Scope
	Format Format
	Abs    string // set for ScopeMachine
	Rel    string // set for ScopeUser (slash-separated, relative to home)
	// Retired marks a file obot-sentry used to install hooks into and no longer
	// does. Install removes the owned hooks from it, exactly as uninstall does,
	// and never writes new ones, so an upgraded machine does not keep running a
	// hook from both the old location and the new one.
	Retired bool
	// SettingsOnly marks a file obot-sentry puts a setting in and no hooks. It
	// is someone else's file, usually an administrator's, which sets it apart
	// from the files obot-sentry's hooks live in (Claude Code's managed
	// settings among them, which is not marked). The mark has three effects:
	//
	//   - mergeConfig uses the agent's settings writer, not its hook writer;
	//   - the file is read only when a run would change it, and a failure to
	//     plan it gets a failed row of its own, so that a file obot-sentry
	//     cannot edit does not stop the other agents' hooks;
	//   - uninstall leaves it alone, because the setting carries no marker.
	SettingsOnly bool
}

// ResolvePath turns a destination model into the concrete path to converge on this
// machine. A machine-scoped destination is already absolute; a user-scoped one is
// resolved against a user's home, which is why there is no resolution without
// one.
func (d Destination) ResolvePath(u *TargetUser) (string, error) {
	switch d.Scope {
	case ScopeMachine:
		return d.Abs, nil
	case ScopeUser:
		if u == nil || u.HomeDir == "" {
			return "", fmt.Errorf("cannot resolve user-scoped destination %q without a user", d.Label)
		}
		return filepath.Join(u.HomeDir, filepath.FromSlash(d.Rel)), nil
	default:
		return "", fmt.Errorf("destination %q has unknown scope %q", d.Label, d.Scope)
	}
}

// winJoin joins Windows path components with backslashes, trimming any trailing
// separator on base. It is used to model Windows destinations deterministically
// regardless of the host OS the model is built on (filepath.Join would emit
// forward slashes when run on non-Windows).
func winJoin(base string, parts ...string) string {
	out := strings.TrimRight(base, `\`)
	for _, p := range parts {
		out += `\` + p
	}
	return out
}

// kiroHookRel is the dedicated Kiro hook file. Kiro loads every *.json under
// ~/.kiro/hooks for every workspace, on both platforms, so one owned file there
// covers the user without touching hooks they wrote themselves.
const kiroHookRel = ".kiro/hooks/obot-sentry.json"

// Kiro's managed settings file is read by the Kiro IDE and CLI from a fixed
// machine path, whatever KIRO_HOME holds (checked with Kiro CLI 3.8.1 on
// macOS). obot-sentry writes one setting there, see mergeKiroManagedSettings.
//
// The Windows path is the one in the Kiro 1.6.32 IDE's code, fixed on drive C:
// rather than following %ProgramData%. It has not been tried on Windows, and
// neither has whether the Kiro CLI there reads the setting from this file.
const (
	kiroManagedSettingsDarwin  = "/Library/Application Support/Kiro/managed-settings.json"
	kiroManagedSettingsWindows = `C:\ProgramData\Kiro\managed-settings.json`
	kiroManagedSettingsLabel   = "Kiro managed settings"
)

// Claude Code's hooks live in its managed settings file rather than the user's
// ~/.claude/settings.json. Claude Code reads user settings from
// $CLAUDE_CONFIG_DIR when that is set, so a hook in the user file is skipped by
// any session started with a different configuration directory. Managed settings
// are read from a fixed machine path whatever that variable holds, are not
// writable by the user, and keep running when an administrator sets
// allowManagedHooksOnly.
const (
	claudeManagedSettingsDarwin = "/Library/Application Support/ClaudeCode/managed-settings.json"
	// claudeManagedSettingsWindows is fixed on drive C:, unlike the ProgramData
	// destinations. Claude Code does not consult %ProgramFiles% or the Program
	// Files known folder for its managed directory, so on a machine whose
	// Program Files lives elsewhere either would install hooks it never reads.
	claudeManagedSettingsWindows = `C:\Program Files\ClaudeCode\managed-settings.json`
	// claudeUserSettingsRel is where the hooks were installed before they moved
	// to managed settings. It stays as a retired destination so the old hooks are
	// removed.
	claudeUserSettingsRel   = ".claude/settings.json"
	claudeUserSettingsLabel = "Claude Code (user settings)"
)

// Destinations returns the full, ordered set of managed destinations for goos:
// the five agent hook files, the VS Code user-settings file, the retired
// Claude Code user-settings file, and Kiro's managed settings file. Only the
// darwin and windows layouts are defined; other platforms return nil and are
// rejected earlier by the platform check.
func Destinations(goos string) []Destination {
	switch goos {
	case "darwin":
		return []Destination{
			{Agent: localagent.ClaudeCode, Label: localagent.ClaudeCode.DisplayName(), Scope: ScopeMachine, Format: FormatJSON, Abs: claudeManagedSettingsDarwin},
			{Agent: localagent.ClaudeCode, Label: claudeUserSettingsLabel, Scope: ScopeUser, Format: FormatJSON, Rel: claudeUserSettingsRel, Retired: true},
			{Agent: localagent.Codex, Label: localagent.Codex.DisplayName(), Scope: ScopeMachine, Format: FormatTOML, Abs: "/etc/codex/requirements.toml"},
			{Agent: localagent.VSCode, Label: localagent.VSCode.DisplayName(), Scope: ScopeUser, Format: FormatJSON, Rel: ".copilot/hooks/obot-sentry.json"},
			{Agent: localagent.Cursor, Label: localagent.Cursor.DisplayName(), Scope: ScopeMachine, Format: FormatJSON, Abs: "/Library/Application Support/Cursor/hooks.json"},
			{Agent: localagent.VSCode, Label: "VS Code settings", Scope: ScopeUser, Format: FormatJSONC, Rel: "Library/Application Support/Code/User/settings.json"},
			{Agent: localagent.Kiro, Label: localagent.Kiro.DisplayName(), Scope: ScopeUser, Format: FormatJSON, Rel: kiroHookRel},
			{Agent: localagent.Kiro, Label: kiroManagedSettingsLabel, Scope: ScopeMachine, Format: FormatJSON, Abs: kiroManagedSettingsDarwin, SettingsOnly: true},
		}
	case "windows":
		pd := windowsProgramData()
		return []Destination{
			{Agent: localagent.ClaudeCode, Label: localagent.ClaudeCode.DisplayName(), Scope: ScopeMachine, Format: FormatJSON, Abs: claudeManagedSettingsWindows},
			{Agent: localagent.ClaudeCode, Label: claudeUserSettingsLabel, Scope: ScopeUser, Format: FormatJSON, Rel: claudeUserSettingsRel, Retired: true},
			{Agent: localagent.Codex, Label: localagent.Codex.DisplayName(), Scope: ScopeMachine, Format: FormatTOML, Abs: winJoin(pd, "OpenAI", "Codex", "requirements.toml")},
			{Agent: localagent.VSCode, Label: localagent.VSCode.DisplayName(), Scope: ScopeUser, Format: FormatJSON, Rel: ".copilot/hooks/obot-sentry.json"},
			{Agent: localagent.Cursor, Label: localagent.Cursor.DisplayName(), Scope: ScopeMachine, Format: FormatJSON, Abs: winJoin(pd, "Cursor", "hooks.json")},
			{Agent: localagent.VSCode, Label: "VS Code settings", Scope: ScopeUser, Format: FormatJSONC, Rel: "AppData/Roaming/Code/User/settings.json"},
			{Agent: localagent.Kiro, Label: localagent.Kiro.DisplayName(), Scope: ScopeUser, Format: FormatJSON, Rel: kiroHookRel},
			{Agent: localagent.Kiro, Label: kiroManagedSettingsLabel, Scope: ScopeMachine, Format: FormatJSON, Abs: kiroManagedSettingsWindows, SettingsOnly: true},
		}
	default:
		return nil
	}
}
