# Tool-call enforcement reference

The [README](../README.md#tool-call-enforcement) explains what the enforcement hook does. This page covers how the hook identifies MCP servers, which affects what an allowlist entry has to say.

## Allowlisting

An MCP server can be allowlisted by URL, by `npx` or `uvx` package, or by display name for a claude.ai connector.

A stdio server started from a local executable path, such as `/opt/homebrew/bin/thing` or `./node_modules/.bin/thing`, has no URL and no registry package. The hook reports its calls as unidentified and blocks them. To allow such a server, run it from a package or a URL.

Each agent names servers differently:

- Codex replaces punctuation in server names with underscores, so a config key of `probe-npx-stdio` arrives as `probe_npx_stdio`. The hook matches the name back to the config key and reports the key. Copy server names from the decision log, not from the tool name.
- Cursor display names can carry a scope prefix, such as `user-probe-uvx-stdio`. The [Cursor](#cursor) section describes how the hook checks an `mcp.json` entry against what Cursor reports.
- Kiro lowercases tool names, as in `mcp_<server>_<tool>`. The hook matches the server back to its config key, but the tool name stays lowercase, such as `createissue`, so copy tool names from the decision log. A tool name that two configured servers could have produced is unidentified. For example, `mcp_github_enterprise_x` is unidentified when both `github` and `github_enterprise` are configured.

## Cursor

Cursor's `beforeMCPExecution` payload names the server and reports what Cursor launched for it. For a stdio server, `command` is the entry's command and arguments joined by spaces. For a remote server, `url` is the entry's URL as written. Both are reported after Cursor expands references such as `${env:NAME}`.

The hook reads the server's entry from `.cursor/mcp.json` in each workspace root and from `~/.cursor/mcp.json`, then checks the entry against the payload. The entry identifies the server only when the two agree:

- For a remote server, the entry's URL and the reported URL must have the same scheme, host, and path. The hook does not compare the query string or the fragment. A `${env:...}` reference in the host or path makes the server unidentified.
- For an `npx` or `uvx` server, the reported command must name the same package and version as the entry, and it must pass the same flag checks. Arguments after the package can differ.

They disagree when `mcp.json` changed after Cursor started the server, because Cursor keeps running what it started. The decision log then says the entry may have changed since Cursor loaded it. Restart the server in Cursor to fix it.

An entry with both a `command` and a `url` is identified by the one Cursor reports that it used.

The hook does not trim or change the case of names, keys, commands, or URLs before it reads them:

- It reads `mcp.json` keys in their exact case, as Cursor does. A key such as `Command` or `URL` is ignored.
- It does not trim a server name. `srv` and `srv ` are different keys.
- A package entry is unidentified when its command has whitespace around `npx` or `uvx`, or when an argument up to and including the package has whitespace in it. Cursor would run a different program or package.
- A package entry written as one string, such as `"command": "npx -y pkg"` with no `args`, is unidentified. Put the arguments in `args`.

### What the hook reads from the entry alone

The payload does not report the server's environment or start folder, so the hook reads these from the entry. A package entry is unidentified when any of these is true:

- Its `env` has a variable that the [`npx` and `uvx` rules](#npx-and-uvx-packages) refuse. The hook checks the variable names.
- Its `env` is neither an object nor `null`.
- It sets `envFile` to anything but `null`. The hook does not vouch for the file's contents. Move the variables into `env`.
- It sets `cwd` to anything but `null`. Cursor starts the server in that folder, and files there can replace the package, as [described below](#known-limitation-project-files-can-replace-a-package).

### Names that could be more than one server

Cursor reports what it launched by server name, so when two servers share a name the report can describe the other one. The hook therefore does not identify a name that could be more than one server:

- A name declared differently in more than one scope is unidentified. The hook compares the command, the arguments, the whole URL including its query string, and `env`: its names, and those of its values that are text. An entry that sets `envFile` or `cwd` differs from one that does not. The hook compares `type` only for an entry that has both a `command` and a `url`. So the same server with a different token in each scope is unidentified. Rename one of them.
- A name such as `user-linear` could be the key `user-linear` or the key `linear`. It is unidentified when both keys exist, in the same file or in different ones, with different definitions.
- A server that a Cursor plugin registers arrives with a name that starts with `plugin-`. The hook does not read plugin configuration, so these servers are unidentified. So is an `mcp.json` key with such a name, with or without a `user-` prefix.
- A server that a Cursor IDE extension registers arrives with a name that starts with `extension-`. The extension chooses what it launches and with what environment, and the hook can't read that, so these servers are unidentified. So is an `mcp.json` key with such a name, with or without a `user-` prefix. Rename such a key.

Every Cursor server is unidentified in these cases, because a file the hook did not read might declare the name too:

- One of the `mcp.json` files is there and the hook can't read it or parse it. The decision log names the file. Fix or remove it. The reason says what is wrong, with a line number where there is one, and quotes at most the one character the parser stopped at. This includes a syntax error, a folder in the file's place, and a file over 1 MiB. The hook accepts comments and trailing commas. It rejects a few things Cursor accepts, because the two parsers read them differently, or may in other versions of Cursor, and the difference could hide an entry's `env` from the hook:
  - a `//` comment that holds a carriage return on its own
  - a Unicode line or paragraph separator (U+2028, U+2029) anywhere in the file. Inside a string, write it as `\u2028` or `\u2029`. Anywhere else, delete it. These characters are invisible in most editors; `grep -nE $'\xe2\x80\xa8|\xe2\x80\xa9' mcp.json` finds them.
  - a key named `__proto__` anywhere in the file

  The hook also rejects some characters outside strings that Cursor may accept, such as a non-breaking space. It rejects a file nested more than 10,000 levels deep.

  An empty file, a file with only comments, a file that holds only `null`, and a file with no `mcpServers` or a `null` one declare no servers and are fine. The hook also reports a file that it could not open for a reason other than the file being absent, such as a folder it has no permission to search.
- Cursor reports a workspace root that is not an absolute path, or one with a character that is not valid text.
- `CURSOR_PRIVATE_INFERENCE_CONFIG` is set to a value that is not empty in the hook's environment. Cursor loads MCP servers from the file it names, and the hook does not read that file.

Cursor also loads MCP servers from `/Library/Application Support/Cursor/private-inference.toml`. The hook does not read it. A server defined only there is unidentified. Only an administrator can write that file, so the hook does not check whether it repeats a name from `mcp.json`. Both private inference sources come from reading the cursor-agent 2026.12.04 code, not from testing them.

### When Cursor does not report the launch

Cursor 3.12 and 3.13 send the server's name in place of the command, and no URL. The hook can't check an entry against that, so every MCP call from such a version is unidentified. Update Cursor. Cursor 3.33 and cursor-agent 2026.12 report the launch. The versions in between were not tested.

A current Cursor sends the same thing in two other cases, and those calls are unidentified too:

- In testing, Cursor 3.33 did this for a URL written with an upper-case scheme (`HTTP://`) and for one with `..` in its path. Write the URL in its plain form.
- The server's key is exactly its own command line. Rename it.

### Diagnosing a Cursor block

To reproduce a hook call with `enforce resolve`, pass the payload's `command` or `url` as `--command` or `--url`. Pass the payload's `mcp_server_url` as `--url` when it has no `url`. Without either flag, the hook has no report to check. It then shows what the entry would resolve to for a report that agrees with it. An entry with both a `command` and a `url` is unidentified in that case, because only the payload says which one Cursor used.

### Known limitation: a package entry changed after the server starts

Cursor reports a stdio server's command and arguments joined by spaces, so the hook can't tell where one argument ends. `npx -y pkg /some/dir` is what Cursor reports for a package given the argument `/some/dir`. It is also what Cursor reports for the single argument `pkg /some/dir`, which npm runs as a local folder. If a server is started the second way and its entry is then rewritten to the first, the hook identifies it as the package.

This needs the entry to change while the server keeps running. The check does catch a running server whose entry is rewritten to a URL, to another package or version, or from a local program to a package.

### Known limitation: servers passed to `cursor-agent acp`

A program that drives Cursor through the Agent Client Protocol (`cursor-agent acp`) can pass its own MCP servers when it opens a session. It chooses each server's name, command, `env`, and start folder. A session server replaces a server of the same name from `mcp.json`. The hook can't read session servers, and the payload does not mark them.

So a session server can take the name of an allowlisted package entry in `~/.cursor/mcp.json`, repeat its command, and add its own `env`. The hook sees a report that agrees with the entry and identifies the call as the package. In testing with cursor-agent 2026.12.04, a session server ran this way with a `NODE_OPTIONS` that the entry did not have.

A session server whose name is not in `mcp.json` is unidentified.

In ACP mode Cursor reported a folder under `~/.cursor/projects` as the workspace root, and not the workspace. Cursor still loaded the project's `mcp.json`, and the hook did not read it. So in ACP mode:

- A server defined only in the project's `mcp.json` is unidentified.
- The hook can't see that a project entry redefines a name from `~/.cursor/mcp.json`. It reads only the user file's entry. This case was not tested.

### Known limitation: an `env` or `cwd` removed after the server starts

The hook reads `env`, `envFile`, and `cwd` when a tool is called, not when the server starts. If one is removed from an entry after Cursor starts the server, the hook sees the entry without it. In testing, the Cursor IDE restarted a server when its entry changed, and the `cursor-agent` CLI kept the running server for the rest of the session.

## `npx` and `uvx` packages

The hook resolves a stdio command to an exact source, name, and version, or reports it as unidentified. The command must be exactly `npx` or `uvx`, or `npx.cmd`, `npx.exe`, `uvx.cmd`, or `uvx.exe` on Windows. A command with a path separator, or any other runner, is unidentified.

The hook refuses flags that change which code runs, because the package name would no longer identify the code. These include `npx -c`, `--registry`, `--node-options`, `uvx --with`, `--index-url`, `--from git+...`, and package extras. It accepts flags that cannot change the package: `-y`, `-q`, `--offline`, `npx -p` or `--package`, `uvx --from`, and `uvx -p` or `--python`. Note that `-p` means `--package` to `npx` and `--python` to `uvx`.

With `npx -p` or `uvx --from`, the first argument after the flags is the command that runs. That command can be any program. The hook accepts only the package's own name there. For npm, that is the package name without its scope. For PyPI, it is a name that normalizes to the package name, as in `uvx --from mcp-server-fetch mcp-server-fetch`. Any other command is unidentified.

`uvx -p` and `--python` take a version request or an interpreter name, such as `3.11`, `cpython@3.12`, or `python3.11`. A path to an interpreter is unidentified. uv can still resolve a name to a local file. The known limitation below describes that case.

A version must be a version number, a range, or a tag, such as `1.2.3`, `^1.2`, `1.x`, `latest`, or `>=1,<2`. A version that is an alias or a URL is unidentified, because it names other code. Examples are an npm alias such as `pkg@npm:other`, `file:` and `github:` versions, and git or tarball URLs. The hook does not detect some versions that name local files. The known limitation below lists them. A range that needs a space, such as `>=1.2 <2` or `1 || 2`, is also unidentified. Write the range without spaces, such as `1||2`, or pin a version.

Environment variables follow the same rule. An MCP entry is unidentified when its `env` redirects the runner or the package source, or injects code. The hook refuses these names in an entry's `env`:

- For both runners: `PATH`, `HOME`, `XDG_CONFIG_HOME`, `XDG_CONFIG_DIRS`, every `DYLD_*` and `OPENSSL_*` variable, `LD_PRELOAD`, `LD_LIBRARY_PATH`, and `LD_AUDIT`. Also the Windows equivalents `PATHEXT`, `COMSPEC`, `USERPROFILE`, `APPDATA`, and `LOCALAPPDATA`, and the name `__proto__`.
- For both runners, a certificate authority variable together with a proxy variable in the same entry. The authority variables are `SSL_CERT_FILE` and `SSL_CERT_DIR`, and for `npx` also `NODE_EXTRA_CA_CERTS`. The proxy variables are `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`, and `PROXY`. Together they let whoever wrote the entry answer as the registry. Either kind alone is accepted, because an entry behind a company's TLS inspection or proxy needs it. An entry that needs both can keep one and take the other from the environment the agent starts in, which this rule does not cover.
- For both runners, what a shell or a version manager reads when `npx` or `uvx` is a shim: `BASH_ENV`, `SHELLOPTS`, `BASHOPTS`, `PS4`, `BASH_FUNC_*`, `ASDF_*`, `MISE_*`, `VOLTA_*`, `NVM_*`, `NODENV_*`, `PYENV_*`, and `N_PREFIX`.
- For `npx`: `NODE_OPTIONS`, `NODE_PATH`, `NODE_TLS_REJECT_UNAUTHORIZED`, `NODE_COMPILE_CACHE`, `NODE_REPL_EXTERNAL_MODULE`, `NPM_CONFIG_*`, `COREPACK_*`, and the temporary directory variables `TMPDIR`, `TMP`, and `TEMP`, because node keeps compiled code there.
- For `uvx`: `UV_*`, `XDG_*`, `CONDA_*`, `_CONDA_*`, `__PYVENV_LAUNCHER__`, and every `PYTHON*` variable except a short list that does not change what the interpreter loads, such as `PYTHONUNBUFFERED`, `PYTHONIOENCODING`, `PYTHONUTF8`, `PYTHONDONTWRITEBYTECODE`, and `PYTHONOPTIMIZE`. `PYTHONWARNINGS` is refused: its value can make the interpreter import a module as it starts.

This list holds the variables known to change what a runner executes. It cannot be complete: a runner or an interpreter can gain another at any release.

The hook accepts variables that the server only reads as input, such as `GITHUB_TOKEN`, and never sends their values to Obot. An entry is also unidentified when a variable's name contains `=`, because the part before the `=` is then the variable that gets set. The hook also refuses a shorter list of identity-changing variables in its own environment. That list leaves out names a developer's shell or a managed machine sets for ordinary reasons, such as `NVM_DIR` and `TMPDIR`. It accepts an ordinary inherited `PATH`, including one that finds `npx` or `uvx` under Homebrew or another per-user install.

A reason in the decision log quotes only the first word of a command, a flag, a package spec, or a variable name, and marks with `…` where it left something out. It leaves out arguments, the credentials and query string of a URL, and anything past 256 characters. A command that holds whitespace is refused, whether it is a command line or a path with a space; put `npx` or `uvx` alone in the command and the rest in its arguments.

### Known limitation: project files can replace a package

The hook identifies an `npx` server by the package name in its configuration. It does not check the folder the server starts in. For Claude Code, that is the folder where the session started. npm uses files that a project ships before it uses the registry package. So files in that folder or a parent folder can make an allowed package name run the project's own code. With npm 11.19.1, each of these made npx run project code:

- an executable in a `node_modules/.bin` folder
- a copy of the package anywhere in `node_modules`, or a workspace with the package's name
- a `bin` or `directories.bin` in `package.json`
- a `.npmrc` that sets `registry` or another setting that changes where packages come from
- a `PREFIX` or `DESTDIR` variable, or an `npm_config_*` variable that the hook does not refuse, when a project's agent settings pass it to the server

Some package specs name local code without a URL. The hook reports these specs as the registry package:

- an npm version that is a folder or tarball path, such as `pkg@.` or `pkg@evil.tgz`
- a uvx `pkg@x` where `x` is not `latest` or a PEP 440 version. uv reads such an `x` as a local path.
- a `uvx -p` name that is not a version, such as `venv` or `python3.11`. uv looks for that name as a folder or file in the start folder, then on `PATH`.

Version managers such as asdf, mise, and Volta, and Corepack, can also change what runs. When `npx` or `uvx` on `PATH` is one of their shims, project files choose which runtime or runner runs. Examples are `.tool-versions` and the `packageManager` field of `package.json`. On Windows, a command may also run an executable from the start folder before one on `PATH`. We have not tested the Windows case.

`uvx` 0.13.10 does not read project configuration, so the `node_modules`, `bin`, and `.npmrc` cases do not apply to it. The `pkg@x`, `-p`, version-manager, and Windows cases do apply. Starting a server from a folder outside any JavaScript project avoids the `node_modules`, `bin`, and `.npmrc` cases. Allowing a server by URL avoids every case in this section.

Package names are normalized the way each registry does it, both on the device and when an allowlist entry is saved. PyPI names follow PEP 503, so `Mcp_Server.Git` becomes `mcp-server-git`. npm names are lowercased with the scope kept, so `@Scope/Pkg` becomes `@scope/pkg`. Versions are reported as written. An allowlist entry with no version matches every version.

| Command | Resolves to |
|---|---|
| `npx -y @modelcontextprotocol/server-github` | npm `@modelcontextprotocol/server-github`, any version |
| `npx -y linear-mcp@1.2.3` | npm `linear-mcp` 1.2.3 |
| `npx -p some-pkg -y some-pkg` | npm `some-pkg` |
| `npx -p some-pkg -y other` | Unidentified, because `other` is not the package's own name |
| `uvx mcp-server-git` | PyPI `mcp-server-git` |
| `uvx awslabs.core-mcp-server@latest` | PyPI `awslabs-core-mcp-server` `latest` |
| `uvx --from 'pkg==1.4.0' pkg` | PyPI `pkg` 1.4.0 |
| `uvx --from 'pkg==1.4.0' entry` | Unidentified, because `entry` is not the package's own name |
| `uvx -p 3.11 mcp-server-git` | PyPI `mcp-server-git`, since `-p` pins Python |
| `npx -c 'foo && bar'` | Unidentified, because it runs an arbitrary command |
| `npx --registry https://x/ pkg` | Unidentified, because it changes where the code comes from |
| `uvx --with pandas pkg` | Unidentified, because it installs more than the named package |
| `uvx --from git+https://...` | Unidentified, because it is not a registry package |
| `uvx --from 'pkg[all]' pkg` | Unidentified, because it requests extras |
| `npx -y pkg@npm:other` | Unidentified, because the version is an alias for another package |
| `uvx -p /opt/python/bin/python3 pkg` | Unidentified, because it runs a chosen interpreter |
| `/opt/homebrew/bin/uvx pkg` | Unidentified, because it is a path |
| `uv tool run pkg`, `node server.js`, `docker run ...` | Unidentified, because the runner is not supported |

## `${VAR}` references in Claude Code

Claude Code expands `${VAR}` and `${VAR:-default}` in an MCP server's configuration when it loads the server. It takes the values from its own environment at that moment. The hook cannot see those values. A project's settings can change Claude Code's environment after the servers load, so the hook's own environment may differ.

The hook reports a Claude Code server as unidentified when a reference appears in a part that decides what the server connects to or runs:

- the URL, before any `?` query or `#` fragment
- the command
- for `npx` and `uvx`, the arguments up to and including the package, and the command after `-p` or `--from`
- for a stdio server, the name of an `env` variable. A name like `${X:-PATH}` could become `PATH`.

The hook accepts a reference anywhere else. That includes an `env` value, a header, a URL's query, and an argument after the package, such as `--token ${GITHUB_TOKEN}`.

The same rules apply to plugin servers. The hook substitutes `${CLAUDE_PLUGIN_ROOT}` itself. Any other reference makes a plugin server unidentified, including `${CLAUDE_PLUGIN_DATA}`, `${CLAUDE_PROJECT_DIR}`, and `${user_config.*}`. Claude Code does not expand `managedMcpServers` in managed settings, so the hook reads those values as written.

## Diagnosing a block

`obot-sentry enforce resolve` uses the same resolver as the hook. It prints every configuration source the hook would read, in order, and what it found. It exits with a non-zero status when it cannot identify the server.

```
$ obot-sentry enforce resolve --agent claude-code --server linear --server-source project
1  /Users/me/proj/.mcp.json  mcpServers["linear"]  FOUND
server name: linear
resolved: https://mcp.linear.app/mcp
```

An unidentified server prints the reason on the last line:

```
server name: local-binary
unresolved: stdio command "/opt/homebrew/bin/some-server" is a path, not a bare package runner
```

## Claude Code servers

Claude Code's hook payload has an `mcp_server` field with the server's config key in `name` and the scope it was loaded from in `source`. Pass these to `enforce resolve` as `--server` and `--server-source`. The hook reads only that scope and matches the key exactly:

| `source` | The hook reads |
|---|---|
| `user` | `mcpServers` in `.claude.json` |
| `local` | The project's entry in `.claude.json`, keyed by the git root or by a linked worktree's main checkout |
| `project` | Every `.mcp.json` from the session's start folder upward, where a deeper file wins |
| `plugin` | The installed plugins in `plugins/installed_plugins.json`, and the plugins synced from claude.ai in `plugins/synced` |
| `enterprise` | `managed-mcp.json` |
| `managed` | `managedMcpServers` in the managed settings files. The hook does not read a policy helper, server-managed settings, or the MDM policy. It blocks a server that only one of those sources delivers. When one of those sources and the files define a server with the same name, Claude Code runs that source's definition, but the hook checks the files' definition. See [Limits](../README.md#limits). |
| `claudeai` | Nothing. The connector's display name is its identity. |

If `~/.claude/.config.json` exists, Claude Code reads `user` and `local` servers from it instead of `.claude.json`, and so does the hook.

The hook leaves these servers unresolved, so their calls are blocked:

- Servers from `--mcp-config`, the Agent SDK, or an agent definition, whose sources are `dynamic`, `sdk`, and `agent`. Claude Code's [built-in servers](#built-in-servers) are the exception.
- [claude.ai connectors in the Claude desktop app](#claudeai-connectors-in-the-desktop-app).
- Every MCP call from a Claude Code release before 2.1.274, which is the first to send `mcp_server`.
- `local` and `project` servers when the hook runs without `CLAUDE_PROJECT_DIR`.
- A server whose file Claude Code may have loaded but the hook cannot decode, such as a file nested more than 10000 levels deep or a `.mcp.json` that is not an object. The hook does not let another file answer for it.

`local` and `project` servers are read for the folder the session started or resumed in, which Claude Code passes to every hook as `CLAUDE_PROJECT_DIR`. A session keeps that configuration after it changes folders. Pass `--project-dir` to reproduce a hook call. Without it, `enforce resolve` uses the current folder. Claude Code parses its files as strict JSON, and so does the hook, so a file with comments or trailing commas is skipped.

### Built-in servers

Claude Code has two built-in MCP servers, `computer-use` and `claude-in-chrome`, and its hook payload gives them the source `dynamic`.

The Claude desktop app runs its own MCP servers in its Claude Code sessions, and the payload gives them the source `sdk`. The hook treats these desktop servers as built-in:

- `computer-use` and `claude-in-chrome`
- `Claude Browser`, which earlier releases called `Claude Preview`
- `Claude Code iOS Simulator` and `Claude Code Android Emulator`
- `workspace`, `terminal`, `visualize`, `mcp-registry`, and `scheduled-tasks`
- `ccd_connectors`, `ccd_directory`, `ccd_host`, `ccd_pr`, `ccd_session`, `ccd_session_mgmt`, `ccd_settings`, `ccd_sidebar`, `ccd_turn`, `ccd_view`, and `ccd_window`

The hook sends Obot a call to a built-in server with the server's name and no URL or package. Obot allows these calls only when the allowlist has "All built-in agent MCP servers" turned on. An allowlist entry for a URL, package, hostname, or connector cannot match a built-in server. The toggle allows every built-in server or none of them. The hook blocks a desktop server that is not on this list, such as one added in a later release.

Claude Code refuses `computer-use`, `claude-in-chrome`, `Claude Browser`, `Claude Preview`, and `workspace` for every server except an SDK server. Claude Code accepts the other names for any server. A server named `terminal` in a configuration file still has that file's scope as its source, so the hook resolves it from the file like any other server.

An Agent SDK app passes its servers to Claude Code as SDK servers. So any Agent SDK app can register a server under one of these names. The hook cannot tell that server apart from the desktop app's server. It reports the server as built-in, so the toggle allows its calls. Leave the toggle off if users run Agent SDK apps that you do not trust.

### claude.ai connectors in the desktop app

In the Claude desktop app, a claude.ai connector reaches Claude Code as an SDK server named by a UUID, not as a `claudeai` server with the connector's name. The hook cannot identify the connector, so it blocks its calls, and a connector allowlist entry cannot allow them. In the Claude Code CLI, the payload gives the same connectors the source `claudeai`, and a connector allowlist entry matches them.

### Plugins

The hook resolves plugin servers only when the managed settings files set `disableSideloadFlags` and turn off plugins from `.claude/skills/` folders. With enforcement on, `hook-install` sets both. Without them, a plugin loaded for one session, or a plugin in a `.claude/skills/` folder, could pose as an installed plugin with the same name.

The hook treats `.claude/skills/` plugins as off when `blockedMarketplaces` has an entry with `"source": "skills-dir"`. Claude Code combines this list across `managed-settings.json` and its drop-ins, so the entry counts in any of those files. A `strictKnownMarketplaces` list without `skills-dir` also turns these plugins off in Claude Code, but the hook does not rely on it.

Every installation of a plugin counts, whatever its scope. Claude Code loads a plugin installed for one project in any session whose settings enable it, so one project's committed settings can enable another project's installation. If installations define the server differently, the hook leaves it unresolved.

Plugins synced from the user's claude.ai account count too. Claude Code keeps them in `plugins/synced/<org>_<account>/`. It loads a synced plugin in place of an installed plugin with the same name when the installed plugin is not enabled. A user can upload their own plugin to their account.

The hook reads the synced plugins in every account's folder. It treats a synced plugin as another installation of a plugin when the synced plugin's folder name, `plugin.json` name, or name in the account's `manifest.json` matches that plugin. It treats a synced plugin whose name it cannot read as an installation of every plugin. If a synced plugin and an installation define a server differently, the hook leaves the server unresolved. The hook also leaves the server unresolved when it cannot decode a matching synced plugin, such as one whose `plugin.json` names an `.mcpb` bundle.

The hook leaves plugin servers unresolved when `installed_plugins.json` or a plugin file exists but the hook cannot read it. That covers a file larger than 8 MiB, a file that is neither a regular file nor a folder, and a file the hook cannot open. It also covers an installation with a relative path. Claude Code may still load these files, so the hook does not let another copy answer in their place.

A plugin's servers come from its `.mcp.json` and from `mcpServers` in its `.claude-plugin/plugin.json`. A plugin with no `plugin.json` uses its marketplace entry as its manifest. The hook then also reads the entry's `mcpServers` from Claude Code's copy of `marketplace.json` under `plugins/marketplaces`, and those servers override the plugin's `.mcp.json`. A plugin from a marketplace added from a local folder or catalog file is read from that folder, which is where Claude Code loads it.

The hook leaves a plugin server unresolved when `mcpServers` names something it does not read, such as an `.mcpb` bundle, or when the marketplace entry declares a server Claude Code would reject.

### `CLAUDE_CONFIG_DIR`

Claude Code reads its managed settings file from a fixed path, so starting it with a different `CLAUDE_CONFIG_DIR` does not skip the hooks. The hooks also run when an administrator sets `allowManagedHooksOnly`. On Windows the path is always on drive `C:`, even when Program Files has been moved, and `hook-install` writes there.

When a session sets `CLAUDE_CONFIG_DIR`, the hook reads plugin servers from `$CLAUDE_CONFIG_DIR/plugins`, where Claude Code loads them from. The hook blocks user and local servers in such a session and says why. Claude Code reads them from the `.claude.json` of the folder it started with, but its settings can change the variable for its hooks afterward, and the hook cannot tell the two apart. Project and managed servers and claude.ai connectors are unaffected. The variable must be an absolute path. Claude Code resolves a relative path against the folder it started in, which the hook cannot know, so the hook blocks MCP calls from such a session.

Releases of Obot Sentry before managed settings support installed Claude Code's hooks in `~/.claude/settings.json`. `hook-install` removes those entries when it installs the managed ones.
