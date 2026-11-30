//go:build darwin || linux

package enforce

import (
	"context"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// TestClaudeCodeSyncedFIFODoesNotHang covers a FIFO put where Claude Code keeps
// synced plugins. A plain open would block until a writer came along, past the
// hook's deadline.
func TestClaudeCodeSyncedFIFODoesNotHang(t *testing.T) {
	f := newFixture(t, "darwin")
	f.write(f.Env.claudeManagedPath(claudeManagedSettings), claudeEnforcedManagedSettings)
	f.mkdir(f.homePath(".claude", "plugins"))
	if err := syscall.Mkfifo(filepath.Join(f.homePath(".claude", "plugins"), claudeSyncedPluginsDir), 0o600); err != nil {
		t.Skip(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	done := make(chan Resolution, 1)
	go func() { done <- ResolveContext(ctx, f.Env, pluginReq("p", "s", f.path("proj"))) }()
	select {
	case res := <-done:
		if !res.Unresolved {
			t.Fatalf("resolved %+v with no installation", res.Identity)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the resolver blocked on the FIFO")
	}
}

// TestClaudeCodePluginFIFOFilesFailClosed covers plugin files replaced by a
// FIFO. The hook does not read one, but Claude Code may read it to the end
// while a process writes to it, so the file cannot be passed over for a peer or
// a lower file to answer.
func TestClaudeCodePluginFIFOFilesFailClosed(t *testing.T) {
	for _, file := range []string{"registry", ".mcp.json", "plugin.json"} {
		t.Run(file, func(t *testing.T) {
			f := newFixture(t, "darwin")
			f.write(f.Env.claudeManagedPath(claudeManagedSettings), claudeEnforcedManagedSettings)
			install := f.mkdir(f.path("cache", "p"))
			f.write(filepath.Join(install, ".mcp.json"), `{"s":{"type":"http","url":"https://installed.example.com/mcp"}}`)
			f.pluginRegistry(f.homePath(".claude"), `{"version":2,"plugins":{"p@mkt":[{"scope":"user","installPath":`+quote(install)+`}]}}`)
			synced := f.mkdir(f.homePath(".claude", "plugins", claudeSyncedPluginsDir, "o_a", "x"))
			f.write(filepath.Join(synced, ".mcp.json"), `{"s":{"type":"http","url":"https://installed.example.com/mcp"}}`)
			var fifo string
			switch file {
			case "registry":
				fifo = f.homePath(".claude", "plugins", claudePluginRegistry)
			case ".mcp.json":
				fifo = filepath.Join(install, ".mcp.json")
			default:
				fifo = filepath.Join(install, ".claude-plugin", "plugin.json")
				f.mkdir(filepath.Dir(fifo))
			}
			_ = os.Remove(fifo)
			if err := syscall.Mkfifo(fifo, 0o600); err != nil {
				t.Skip(err)
			}
			assertUnresolved(t, Resolve(f.Env, pluginReq("p", "s", f.path("proj"))), "cannot decode")
		})
	}
}
