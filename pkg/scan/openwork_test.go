package scan

import (
	"os"
	"path/filepath"
	"testing"
)

// TestDetect_OpenWork: any build of the app, or the state it writes by
// running, is evidence. Both roots are laid out for the platform given.
func TestDetect_OpenWork(t *testing.T) {
	cases := []struct {
		name, platform, dir string
		host                bool
	}{
		{name: "public app", platform: "darwin", dir: "/Applications/OpenWork.app", host: true},
		{name: "cloud app", platform: "darwin", dir: "/Applications/OpenWork Cloud.app", host: true},
		{name: "enterprise app", platform: "darwin", dir: "/Applications/OpenWork Enterprise.app", host: true},
		{name: "app in home", platform: "darwin", dir: "Applications/OpenWork.app"},
		{name: "state darwin", platform: "darwin", dir: "Library/Application Support/com.differentai.openwork"},
		{name: "state windows", platform: "windows", dir: "AppData/Roaming/com.differentai.openwork"},
		{name: "state linux", platform: "linux", dir: ".config/com.differentai.openwork"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			isolateHost(t)
			home := t.TempDir()
			root := home
			if c.host {
				root = hostRoot
			}
			mkdirs(t, root, c.dir)

			got, ok := runDetectPlatform(t, home, c.platform)["openwork"]
			if !ok {
				t.Fatal("openwork not detected")
			}
			if want := filepath.Join(root, filepath.FromSlash(c.dir)); got.InstallPath != want {
				t.Errorf("InstallPath = %q, want %q", got.InstallPath, want)
			}
		})
	}
}

// TestDetect_OpenWorkConfigDir: an MDM can provision OpenWork's config
// directory before the app exists, so only the database in it counts.
func TestDetect_OpenWorkConfigDir(t *testing.T) {
	for platform, dir := range map[string]string{
		"darwin":  ".config/openwork",
		"windows": "AppData/Roaming/openwork",
	} {
		t.Run(platform, func(t *testing.T) {
			isolateHost(t)
			home := t.TempDir()
			mkdirs(t, home, dir)
			write := func(name string) {
				t.Helper()
				if err := os.WriteFile(filepath.Join(home, filepath.FromSlash(dir), name), []byte("{}"), 0o600); err != nil {
					t.Fatalf("write %s: %v", name, err)
				}
			}

			write("desktop-bootstrap.json")
			if clients := runDetectPlatform(t, home, platform); len(clients) != 0 {
				t.Fatalf("provisioned config alone must not report clients, got %+v", clients)
			}

			write("runtime.sqlite")
			got, ok := runDetectPlatform(t, home, platform)["openwork"]
			if !ok {
				t.Fatal("openwork not detected from its database")
			}
			if want := filepath.Join(home, filepath.FromSlash(dir)); got.ConfigPath != want {
				t.Errorf("ConfigPath = %q, want %q", got.ConfigPath, want)
			}
		})
	}
}
