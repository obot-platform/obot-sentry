//go:build darwin || linux

package enforce

import (
	"context"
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
