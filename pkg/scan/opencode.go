package scan

import (
	"encoding/json"
	"io/fs"
	"log/slog"
	"path"
	"slices"
	"strings"

	"github.com/obot-platform/obot/apiclient/types"
)

// OpenCode uses a literal ~/.config directory on every platform,
// including Windows (%USERPROFILE%\.config\opencode):
// https://opencode.ai/docs/config/
const (
	opencodeGlobalConfigJSONRel  = ".config/opencode/opencode.json"
	opencodeGlobalConfigJSONCRel = ".config/opencode/opencode.jsonc"
	opencodeLocalPluginsRel      = ".config/opencode/plugins"
	opencodeNPMCacheRel          = ".cache/opencode/node_modules"
)

var opencodePluginExtensions = map[string]bool{
	".js":  true,
	".ts":  true,
	".mjs": true,
	".mts": true,
}

// opencodeConfig is opencode.json's shape: top-level `mcp` section, plus
// `plugin` array listing npm package plugin names.
type opencodeConfig struct {
	MCP    opencodeMCP `json:"mcp"`
	Plugin []string    `json:"plugin"`
}

// opencodeMCP is the `mcp` section flattened to named entries. OpenCode 1
// maps server names to entries directly. OpenCode 2 nests that map under
// `servers`, next to settings such as `timeout`, and still loads entries
// in the older position, so one file can hold both.
type opencodeMCP map[string]opencodeEntry

// UnmarshalJSON decodes each entry on its own, so a setting that isn't a
// server, or one malformed entry, doesn't hide the rest.
func (m *opencodeMCP) UnmarshalJSON(data []byte) error {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		// A section of the wrong type holds no servers. The rest of the
		// file is still worth reading.
		return nil
	}
	out := opencodeMCP{}
	for name, value := range raw {
		var entry opencodeEntry
		if json.Unmarshal(value, &entry) != nil || entry.Type == "" {
			continue
		}
		// `disabled` belongs to the nested form; here `enabled` decides.
		entry.Disabled = false
		out[name] = entry
	}

	// A `servers` value with its own type is a server of that name in the
	// older position, already read above.
	if _, isServer := out["servers"]; !isServer {
		var nested map[string]json.RawMessage
		if json.Unmarshal(raw["servers"], &nested) == nil {
			for name, value := range nested {
				var entry opencodeEntry
				if json.Unmarshal(value, &entry) != nil {
					continue
				}
				// OpenCode 2 ignores `enabled` here and starts the server.
				entry.Enabled = nil
				out[name] = entry
			}
		}
	}
	*m = out
	return nil
}

// opencodeEntry has OpenCode-specific transport tags ("local"/"remote")
// and a Command-as-array shape for stdio.
type opencodeEntry struct {
	Type        string         `json:"type"`
	Command     []string       `json:"command"`
	URL         string         `json:"url"`
	Environment map[string]any `json:"environment"`
	Headers     map[string]any `json:"headers"`
	Enabled     *bool          `json:"enabled"`
	Disabled    bool           `json:"disabled"`
}

func opencodeEmit(servers map[string]opencodeEntry, configPath, projectPath string) []types.DeviceScanMCPServer {
	out := make([]types.DeviceScanMCPServer, 0, len(servers))
	for _, name := range sortedKeys(servers) {
		e := servers[name]
		if e.Disabled || (e.Enabled != nil && !*e.Enabled) {
			continue
		}
		obs, ok := e.toServer(name, configPath, projectPath)
		if !ok {
			continue
		}
		out = append(out, obs)
	}
	return out
}

func (e opencodeEntry) toServer(name, configPath, projectPath string) (types.DeviceScanMCPServer, bool) {
	switch e.Type {
	case "local":
		if len(e.Command) == 0 {
			return types.DeviceScanMCPServer{}, false
		}
		cmd := e.Command[0]
		var args []string
		if len(e.Command) > 1 {
			args = e.Command[1:]
		}
		return types.DeviceScanMCPServer{
			Client:      "opencode",
			ProjectPath: projectPath,
			File:        configPath,
			Name:        name,
			Transport:   "stdio",
			Command:     cmd,
			Args:        args,
			EnvKeys:     sortedKeys(e.Environment),
			HeaderKeys:  []string{},
			ConfigHash:  mcpConfigHash(name, "stdio", cmd, args, ""),
		}, true
	case "remote":
		if e.URL == "" {
			return types.DeviceScanMCPServer{}, false
		}
		return types.DeviceScanMCPServer{
			Client:      "opencode",
			ProjectPath: projectPath,
			File:        configPath,
			Name:        name,
			Transport:   "http",
			URL:         e.URL,
			EnvKeys:     []string{},
			HeaderKeys:  sortedKeys(e.Headers),
			ConfigHash:  mcpConfigHash(name, "http", "", nil, e.URL),
		}, true
	}
	return types.DeviceScanMCPServer{}, false
}

// scanOpenCodeLocalPlugins emits plugin observations for
// subdirectories and standalone plugin files under
// ~/.config/opencode/plugins/.
func scanOpenCodeLocalPlugins(s *state) observations {
	entries, err := fs.ReadDir(s.fsys, opencodeLocalPluginsRel)
	if err != nil {
		return observations{}
	}
	var obs observations
	for _, e := range entries {
		itemRel := path.Join(opencodeLocalPluginsRel, e.Name())
		if e.IsDir() {
			obs.add(emitOpenCodePluginDir(s, itemRel, e.Name(), "opencode_plugin", ""))
			continue
		}
		if !opencodePluginExtensions[path.Ext(e.Name())] {
			continue
		}
		// Standalone plugin file.
		filePath, err := s.addFile(itemRel)
		if err != nil {
			slog.Debug("opencode: skipping plugin file", "path", itemRel, "err", err)
			continue
		}
		obs.plugins = append(obs.plugins, types.DeviceScanPlugin{
			Client:     "opencode",
			ConfigPath: filePath,
			Name:       strings.TrimSuffix(e.Name(), path.Ext(e.Name())),
			PluginType: "opencode_plugin",
			Enabled:    true,
			Files:      []string{filePath},
			HasHooks:   true,
		})
	}
	return obs
}

// scanOpenCodeNPMPlugins emits plugin observations for npm packages
// listed under opencode.json's `plugin` array (already parsed by
// ScanHome), found in ~/.cache/opencode/node_modules/<pkg>/.
func scanOpenCodeNPMPlugins(s *state, names []string) observations {
	if len(names) == 0 || !dirExists(s.fsys, opencodeNPMCacheRel) {
		return observations{}
	}
	var obs observations
	for _, pkg := range names {
		pkgRel := path.Join(opencodeNPMCacheRel, pkg)
		if !dirExists(s.fsys, pkgRel) {
			continue
		}
		obs.add(emitOpenCodePluginDir(s, pkgRel, pkg, "opencode_npm_plugin", "npm"))
	}
	return obs
}

// emitOpenCodePluginDir reads a plugin directory's package.json (if
// any) for metadata and produces plugin + nested MCP observations.
// Nested MCP config is looked up at {mcp.json, .mcp.json}.
func emitOpenCodePluginDir(s *state, installRel, fallbackName, pluginType, marketplace string) observations {
	s.claim(installRel)
	packageRel := path.Join(installRel, "package.json")
	pkg, _ := readJSON[map[string]any](s.fsys, packageRel)
	name, version, description, author := manifestMetadata(pkg)
	if name == "" {
		name = fallbackName
	}

	var pluginFilePath string
	if pkg != nil {
		pluginFilePath = s.addFileOrAbs(packageRel)
	}

	servers, foundMCP := emitNestedMCPServers(s, installRel, []string{"mcp.json", ".mcp.json"}, pkg, packageRel, "opencode", nil)

	return observations{
		plugins: []types.DeviceScanPlugin{{
			Client:        "opencode",
			ConfigPath:    pluginFilePath,
			Name:          name,
			PluginType:    pluginType,
			Version:       version,
			Description:   description,
			Author:        author,
			Enabled:       true,
			Marketplace:   marketplace,
			Files:         s.listArtifactPaths(installRel, pluginExtensions),
			HasMCPServers: foundMCP,
			HasHooks:      true,
		}},
		servers: servers,
	}
}

// opencodeServers reads an OpenCode config. The home configs (.json and
// .jsonc) and a project opencode.json share one shape.
func opencodeServers(s *state, rel, projectPath string) observations {
	cfg, ok := readJSON[opencodeConfig](s.fsys, rel)
	if !ok {
		return observations{}
	}
	return observations{servers: opencodeEmit(cfg.MCP, s.addFileOrAbs(rel), projectPath)}
}

// opencodeLocalPlugins inventories plugins dropped into the config dir.
func opencodeLocalPlugins(s *state, _, _ string) observations {
	return scanOpenCodeLocalPlugins(s)
}

// opencodeNPMPlugins inventories the npm-installed plugins named by the
// `plugin` array in either home config. The names are re-read here
// rather than threaded from opencodeServers so each source stays
// independent of the order the pipeline runs them in.
func opencodeNPMPlugins(s *state, _, _ string) observations {
	var names []string
	for _, rel := range []string{opencodeGlobalConfigJSONRel, opencodeGlobalConfigJSONCRel} {
		cfg, ok := readJSON[opencodeConfig](s.fsys, rel)
		if !ok {
			continue
		}
		for _, name := range cfg.Plugin {
			if !slices.Contains(names, name) {
				names = append(names, name)
			}
		}
	}
	return scanOpenCodeNPMPlugins(s, names)
}
