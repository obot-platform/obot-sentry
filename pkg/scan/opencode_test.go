package scan

import (
	"slices"
	"testing"
)

// TestScanOpenCode_MCPShapes covers both layouts of the `mcp` section.
// The expected names are the servers OpenCode 2.4.6 starts for the same
// file.
func TestScanOpenCode_MCPShapes(t *testing.T) {
	cases := []struct {
		name, config string
		want         []string
	}{
		{
			name: "nested under servers",
			config: `{"mcp":{"timeout":{"startup":5000},"servers":{
				"remote":{"type":"remote","url":"https://a.example.com/mcp"},
				"local":{"type":"local","command":["npx","-y","x"]}}}}`,
			want: []string{"local", "remote"},
		},
		{
			name: "nested uses disabled, not enabled",
			config: `{"mcp":{"servers":{
				"off":{"type":"remote","url":"https://a.example.com/mcp","disabled":true},
				"on":{"type":"remote","url":"https://b.example.com/mcp","enabled":false}}}}`,
			want: []string{"on"},
		},
		{
			name: "both layouts in one file",
			config: `{"mcp":{
				"old":{"type":"remote","url":"https://a.example.com/mcp"},
				"servers":{"new":{"type":"remote","url":"https://b.example.com/mcp"}}}}`,
			want: []string{"new", "old"},
		},
		{
			name: "older layout with a server named servers",
			config: `{"mcp":{
				"servers":{"type":"remote","url":"https://a.example.com/mcp"},
				"off":{"type":"remote","url":"https://b.example.com/mcp","enabled":false}}}`,
			want: []string{"servers"},
		},
		{
			name: "malformed entry does not hide the rest",
			config: `{"mcp":{"servers":{
				"bad":{"type":"local","command":"npx"},
				"untyped":{"url":"https://a.example.com/mcp"},
				"good":{"type":"remote","url":"https://b.example.com/mcp"}}}}`,
			want: []string{"good"},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			manifest := runScan(t, map[string]string{".config/opencode/opencode.json": c.config})
			var got []string
			for _, s := range manifest.MCPServers {
				if s.Client != "opencode" {
					t.Errorf("server %q attributed to %q", s.Name, s.Client)
				}
				got = append(got, s.Name)
			}
			slices.Sort(got)
			if !slices.Equal(got, c.want) {
				t.Errorf("servers = %v, want %v", got, c.want)
			}
		})
	}
}

// TestScanOpenCode_MCPWrongType: an unusable `mcp` section must not cost
// the file its plugin list.
func TestScanOpenCode_MCPWrongType(t *testing.T) {
	manifest := runScan(t, map[string]string{
		".config/opencode/opencode.json":                 `{"mcp":[],"plugin":["acme"]}`,
		".cache/opencode/node_modules/acme/package.json": `{"name":"acme"}`,
	})
	if len(manifest.Plugins) != 1 || manifest.Plugins[0].Name != "acme" {
		t.Errorf("plugins = %+v, want acme", manifest.Plugins)
	}
}
