# Obot Sentry

`obot-sentry` is a command-line tool that an MDM installs on each device. It enrolls the device with an [Obot](https://github.com/obot-platform/obot) server, reports each user's AI client configuration, and installs hooks that audit and enforce local agents' tool calls.

## How it works

The installer registers two scheduled jobs.

**Scan.** A scan job runs as each signed-in user at logon and then every 10 minutes on Windows or every 15 minutes on macOS. Each run inventories that user's MCP servers, skills, and plugins and submits the result to Obot. Submissions are throttled to `ScanIntervalMinutes`, which defaults to 60. Users who are not signed in are not scanned.

**Hooks.** A hook job runs as SYSTEM on Windows and as root on macOS. It runs `obot-sentry hook-install --if-due` at startup, at logon on Windows, and every 5 minutes. A run is due once `HookIntervalMinutes` has passed since the last one, which defaults to 15. A run is also due on the next poll after a restart, a new or removed user profile, a change to the enforcement setting, an upgrade, or a failed run. Each run restores missing or modified Obot Sentry hooks in the machine-wide agent files and in every local user's files, signed in or not, and leaves other hooks in place. Kiro's `obot-sentry.json` is the exception: each run replaces that file whole.

Each hook run appends the hooks it changed and any failures to `hook-install.log`, and records its inputs in `schedule.json`. Both files live in a folder that only administrators can write:

- macOS: `/Library/Application Support/obot/obot-sentry-hook-install`
- Windows: `C:\Program Files\Obot\obot-sentry\hook-install`

**Enrollment.** On the device's first scan, obot-sentry creates an Ed25519 key in the machine data folder and enrolls its public key with Obot. All users on the device share this key, so Obot sees one device with several users. The machine data folder is `%PROGRAMDATA%\obot\obot-sentry` on Windows and `/Library/Application Support/obot/obot-sentry` on macOS. Every scan and audit submission carries a short-lived JWT signed with the key.

**Audit hooks.** After a tool call finishes, the audit hook submits a record of it to Obot. The audit hook never blocks the agent. A failed submission is saved in an encrypted per-user spool and sent again after a later submission succeeds.

**Enforcement hooks.** When enforcement is enabled, a hook runs before each tool call and blocks it unless Obot allows it. See [Tool-call enforcement](#tool-call-enforcement).

Each scan updates `scan.json` and writes a record to `scan-logs/` in the per-user cache folder. That folder is `%LOCALAPPDATA%\obot\obot-sentry` on Windows and `~/Library/Caches/obot/obot-sentry` on macOS.

## Commands

```
obot-sentry scan              # print the manifest; --submit enrolls and uploads it
                              #   --submit --force ignores the scan interval
obot-sentry enroll            # enroll explicitly, to check a configuration
obot-sentry hook-install      # install the hooks (root or Administrator)
                              #   --enforce also installs the enforcement hooks
obot-sentry hook-uninstall    # remove every Obot Sentry hook (root or Administrator)
obot-sentry version
```

The agent hooks call the hidden commands `obot-sentry audit submit` and `obot-sentry enforce`. Only `obot-sentry enforce resolve` is meant to be run by hand. [docs/enforcement.md](docs/enforcement.md#diagnosing-a-block) describes it.

## Configuration

A flag overrides an environment variable, and an environment variable overrides the MDM setting.

| Setting | Flag | Environment variable | MDM key |
|---|---|---|---|
| Server URL | `--server-url` | `OBOT_SENTRY_SERVER_URL` | `ServerURL` |
| Enrollment key | `--enrollment-key` | `OBOT_SENTRY_ENROLLMENT_KEY` | `EnrollmentKey` |
| Scan interval in minutes, 15 to 1440 | `--scan-interval-minutes` | `OBOT_SENTRY_SCAN_INTERVAL_MINUTES` | `ScanIntervalMinutes` |
| Hook check interval in minutes, 5 to 1440 | `hook-install --hook-interval-minutes` | `OBOT_SENTRY_HOOK_INTERVAL_MINUTES` | `HookIntervalMinutes` |
| Enforcement | `hook-install --enforce` | `OBOT_SENTRY_ENFORCEMENT_ENABLED` | `EnforcementEnabled` |

The MDM settings are read from `HKLM\SOFTWARE\Obot\obot-sentry` on Windows. On macOS they are read from `/Library/Managed Preferences/ai.obot.obot-sentry.plist`, or from `/Library/Preferences/ai.obot.obot-sentry.plist` when the managed file is absent.

`EnforcementEnabled` accepts a plist boolean, `1` or `0`, `true` or `false`, `yes` or `no`, and `on` or `off`. obot-sentry ignores any other value and falls through to the next layer, so a typo does not turn enforcement off. Enforcement is off when no layer sets it. On an installed Windows device, the registry value is the only way to turn enforcement on, because the scheduled task's arguments are fixed.

## Tool-call enforcement

`hook-install --enforce` adds a hook that runs before each tool call in these agents:

| Agent | macOS file | Windows file | Events |
|---|---|---|---|
| Claude Code | `/Library/Application Support/ClaudeCode/managed-settings.json` | `C:\Program Files\ClaudeCode\managed-settings.json` | `PreToolUse` |
| Codex | `/etc/codex/requirements.toml` | `%ProgramData%\OpenAI\Codex\requirements.toml` | `PreToolUse` |
| Cursor | `/Library/Application Support/Cursor/hooks.json` | `%ProgramData%\Cursor\hooks.json` | `beforeMCPExecution`, `preToolUse` |
| Kiro | `~/.kiro/hooks/obot-sentry.json` | `%USERPROFILE%\.kiro\hooks\obot-sentry.json` | `PreToolUse` |

VS Code is not supported for enforcement.

The hook works out which MCP server or tool the call targets, asks Obot for a verdict, and blocks the call unless Obot explicitly allows it. The hook also blocks the call when Obot is unreachable, takes longer than 5 seconds, or returns an answer the hook cannot read. If the hook itself has not finished after 7 seconds, it blocks the call by exit status rather than wait for the agent's own hook timeout. It also blocks calls on a device that is not enrolled, so a device whose enrollment fails blocks every tool call in every enforced agent. When enforcement is turned off in Obot, the server allows every call.

An allowed call still goes through the agent's own approval prompts. The hook only withholds a denial and never approves a call.

An MCP server can be allowlisted by URL, by `npx` or `uvx` package, or by display name for a claude.ai connector. A server started from a local executable path has none of these, so its calls are always blocked. [docs/enforcement.md](docs/enforcement.md) covers how each agent names servers, which `npx` and `uvx` commands resolve to a package, and how to diagnose a block.

### Limits

Kiro's hook file is in the user's home folder, so the user can delete or change it. The hook job restores it within `HookIntervalMinutes`. `hook-install` replaces the whole file and keeps nothing else in it, because Kiro skips a hook file when any entry in it is invalid. Put your own Kiro hooks in another file in `~/.kiro/hooks`.

Kiro blocks a tool call only when a hook exits with status 2. The enforcement hook's command ends in `|| exit 2`, so a missing or crashed `obot-sentry` binary blocks the call. If you remove the binary without running `hook-uninstall` on a device with enforcement on, Kiro blocks every tool call until the hook file is removed. `hook-install` gives the hook a 30-second timeout. If the hook runs past it, Kiro stops the hook and runs the call. The `|| exit 2` form has been tested on macOS and not on Windows, where Kiro is expected to run it through `cmd.exe`.

When Kiro is started with `KIRO_POWERS_HOME` set, it loads Powers from that folder. The hook reads Powers from `~/.kiro/powers`, so it cannot tell which server a Power's name stands for. While the variable is set, the hook blocks every call to a server whose name could be a Power's. Kiro reduces a server's name before it builds tool names: it lowercases letters, turns hyphens and white space into underscores, and drops every other character except ASCII letters, digits, and underscores. The hook blocks a server whose reduced name is `power` or starts with `power_`. Kiro names a Power's servers `power-<power>-<server>`, so this covers every Power. It also covers an ordinary server with such a name, for example `power-bi`.

A hook that runs after the enforcement hook can replace a tool call's input, and Kiro does not run the enforcement hook again. Kiro runs workspace hooks first, then the files in `~/.kiro/hooks` in name order. So a file there whose name sorts after `obot-sentry.json` can turn a Power call that runs no MCP tool into one that does.

When Kiro is started with `KIRO_HOME` set, it reads its hooks from that folder and not from `~/.kiro/hooks`, so the session runs no Obot Sentry hooks.

Kiro runs no hooks in a workspace the user has not trusted or in a window with no folder open. A folder trusted after Kiro starts runs no hooks until Kiro restarts ([kirodotdev/Kiro#11884](https://github.com/kirodotdev/Kiro/issues/11884)). The Kiro CLI runs hooks only on its v3 agent engine. Recent CLI versions use v3 for interactive sessions by default. They use v2 for `--no-interactive` or piped sessions, when resuming a v2 session, or when the user chooses it with `--v2` or the `chat.agentEngine` setting.

With enforcement on, `hook-install` turns the v2 engine off. It sets `"cli_v2.enabled": false` under `settings` in Kiro's managed settings file, which users cannot change. The Kiro CLI then exits with status 5 when asked to start a v2 session, so runs that use v2 by default fail until the user adds `--v3`. With enforcement off, `hook-install` does not write the file, and v2 sessions are not audited.

`hook-install` and `hook-uninstall` never remove the setting, because the file does not record who set it. The Kiro CLI keeps refusing v2 after you turn enforcement off or uninstall Obot Sentry. To allow v2 again, turn enforcement off or uninstall, then remove `cli_v2.enabled` from the file.

`hook-install` changes nothing else in that file. Kiro denies every tool call when the file has `settings` without `rules`. So when `hook-install` is the one to add `settings`, it also adds an empty `rules` array if the file has none. A file that already has `settings` without `rules` stays that way, and Kiro keeps denying every call until an administrator adds `rules`. It does not edit a file that is not strict JSON, one that starts with a byte-order mark, one whose `settings` is not an object or whose `rules` is not an array, or one that repeats `settings` in a way that keeps the edit from taking effect. It reports that file as failed on every run and still installs the other hooks. Fix or remove the file. With enforcement off, `hook-install` does not read the file.

An administrator can add permission rules to the same file. A rule such as `{"capability": "mcp", "effect": "deny", "match": ["*"], "exclude": ["linear/*"]}` in `rules` blocks MCP calls to every server not named in `exclude`. Kiro applies it where no hook runs: in an untrusted folder, in a window with no folder open, and when `KIRO_HOME` is set. It matches the server's name in the user's configuration, not its URL or package, so a user can give another server an allowed name.

The setting and the rule were tested with Kiro 1.6.32 and Kiro CLI 3.8.1 on macOS. The Windows path, `C:\ProgramData\Kiro\managed-settings.json`, comes from Kiro's code and has not been tested. On Windows, standard users can create folders in `C:\ProgramData` by default. A user who creates `C:\ProgramData\Kiro` before Obot Sentry does may keep control of the file. That user could change the setting later, or leave a file there that `hook-install` will not edit, so the setting is never applied.

Claude Code ranks its managed settings sources in this order:

1. A policy helper, which is a program an administrator configures to supply settings
2. Server-managed settings
3. The MDM policy: the `com.anthropic.claudecode` preference domain on macOS, or `HKLM\SOFTWARE\Policies\ClaudeCode` on Windows
4. The managed settings file that `hook-install` writes, and its `managed-settings.d` folder

On Windows, Claude Code also reads `HKCU\SOFTWARE\Policies\ClaudeCode`, which users can write without admin rights. It ranks below the managed settings file and cannot override the file's settings.

By default, Claude Code uses only the highest source that contains a setting other than `managedSourcesBehavior`. If that source is not the managed settings file, Claude Code ignores the file. The hooks and every other setting `hook-install` writes then have no effect. `hook-install` does not detect this and still reports success.

To see which sources a device has, start Claude Code with `--debug-file <path>`. The log lists the keys it found in the MDM policy (`MDM settings found`) and says whether it loaded server-managed settings (`Remote settings`). Claude Code caches a user's server-managed settings in `remote-settings.json` in the user's Claude configuration folder.

If you deploy any higher source, set `"managedSourcesBehavior": "merge"` in the highest source that contains other settings. Claude Code then merges every source. A higher source cannot set `disableSideloadFlags` back to false or remove the `skills-dir` entry that `hook-install` adds to `blockedMarketplaces`. It can still turn the hooks off with `"disableAllHooks": true`, so do not set that in any managed source. The hook still reads only the file, so it blocks calls to servers that only a higher source delivers.

With `merge`, a higher source and the file can define a server with the same name. Claude Code then runs the higher source's definition, but the hook checks the file's. The hook can then allow or block the call based on a server that is not the one running. Do not define a server in a higher source under a name the file also uses.

Server-managed settings follow the claude.ai organization a user signs in to. A user could sign in to an organization whose settings replace the file. `forceLoginOrgUUID` limits which organizations users can sign in to. Set it in the highest source on the device that you deploy: the policy helper, the MDM policy, or the file. Setting it in server-managed settings does not help, because a user who signs in to another organization never receives them. Claude Code reads it from the file only when no higher source contains other settings, or when the highest source that contains other settings sets `merge`. We have not tested whether it stops another organization's server-managed settings from replacing the file.

With enforcement on, `hook-install` sets `"disableSideloadFlags": true` in Claude Code's managed settings file. Claude Code then refuses `--plugin-dir`, `--plugin-url`, `--agents`, `--mcp-config`, and the other ways to load a plugin for one session. Without this setting, a session plugin could pose as an installed plugin with the same name. `hook-install` and `hook-uninstall` never remove the setting, because the file does not record who set it. To allow those flags again, turn enforcement off, then delete `disableSideloadFlags` from the managed settings file. While enforcement is on, the next hook run puts it back.

For the same reason, `hook-install` also adds `{"source": "skills-dir"}` to `blockedMarketplaces` in that file, keeping any entries already there. This stops Claude Code from loading plugins from `.claude/skills/` folders, in the project and in the user's Claude configuration folder. `disableSideloadFlags` does not cover those plugins. Skills in those folders still load, and no marketplace is blocked. `hook-install` and `hook-uninstall` never remove the entry either. To allow those plugins again, turn enforcement off, then delete the entry from the managed settings file.

### Turning enforcement off

Set `EnforcementEnabled` to false, or run `hook-install --enforce=false`. The next hook run removes the enforcement hooks and keeps the audit hooks. It leaves the Claude Code plugin settings and Kiro's `cli_v2.enabled` setting described under [Limits](#limits). A plain `hook-install` reads the configured value, so set it to false explicitly.

## Removing the hooks

Before you remove the binary, run this as root, or from an elevated PowerShell on Windows:

```sh
sudo obot-sentry hook-uninstall
```

`hook-uninstall` removes every hook whose command contains `--managed-by obot-sentry` from the machine-wide files and from every local user's files. It leaves other hooks in place. It does not change a Kiro `obot-sentry.json` that it cannot parse or that has no `hooks` array. Stop the scheduled hook job or uninstall the package afterward, or the next hook run installs the hooks again. Restart the agents to unload the hooks. Each configuration's `INSTRUCTIONS.md` under `build/` has the per-OS steps.

Obot Sentry writes to these files:

| Agent | macOS | Windows |
|---|---|---|
| Claude Code | `/Library/Application Support/ClaudeCode/managed-settings.json` | `C:\Program Files\ClaudeCode\managed-settings.json` |
| Codex | `/etc/codex/requirements.toml` | `%ProgramData%\OpenAI\Codex\requirements.toml` |
| VS Code Copilot hook | `~/.copilot/hooks/obot-sentry.json` | `%USERPROFILE%\.copilot\hooks\obot-sentry.json` |
| VS Code settings | `~/Library/Application Support/Code/User/settings.json` | `%APPDATA%\Code\User\settings.json` |
| Cursor | `/Library/Application Support/Cursor/hooks.json` | `%ProgramData%\Cursor\hooks.json` |
| Kiro | `~/.kiro/hooks/obot-sentry.json` | `%USERPROFILE%\.kiro\hooks\obot-sentry.json` |
| Kiro managed settings, with enforcement on | `/Library/Application Support/Kiro/managed-settings.json` | `C:\ProgramData\Kiro\managed-settings.json` |

`hook-uninstall` does not delete files. It also leaves five settings that carry no marker, because their earlier values cannot be recovered: Codex's `[features]` pins, VS Code's `chat.hookFilesLocations` values, Claude Code's `disableSideloadFlags`, the `skills-dir` entry in Claude Code's `blockedMarketplaces`, and `cli_v2.enabled` in Kiro's managed settings. Remove them by hand if you no longer want them.

## MDM packaging

`build/` holds the installers and the per-channel instructions:

- `build/windows/`: the MSI, built with WiX v4, and the Intune and manual channels.
- `build/macos/`: the pkg, the LaunchAgent and LaunchDaemon, the configuration and Full Disk Access profiles, and the Intune, Jamf Pro, and manual channels.
- `build/manifest.json`: the fields Obot's setup form asks for and the configurations it offers for download.

The installers carry no tenant settings. The admin supplies the server URL and enrollment key at deploy time, as MSI properties on Windows or a configuration profile on macOS.

CI builds the full asset tree on every push and publishes it as the `mdm-assets` workflow artifact. Obot reads the tree from `OBOT_SERVER_MDM_ASSET_SOURCE`, which accepts a local folder, a tar archive, or an HTTP(S) tarball URL.

## Development

```
make build          # bin/obot-sentry
make test
make validate-go-code
```

To scan against a local Obot server:

```
OBOT_SENTRY_SERVER_URL=http://localhost:8080 OBOT_SENTRY_ENROLLMENT_KEY=ode1-... bin/obot-sentry scan --submit --force
```

[docs/releasing.md](docs/releasing.md) covers building signed MDM assets, cutting a release, and rolling it out in Obot.
