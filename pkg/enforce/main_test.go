package enforce

import (
	"os"
	"runtime/debug"
	"testing"
)

// TestMain bounds the stack the tests may use. Several of them feed a parser
// text nested far past what it should ever be given, to show that a guard stops
// it first. If such a guard is lost the parser recurses until the stack limit,
// which by default is a gigabyte; with this the test binary fails after 32 MiB
// instead of taking the machine's memory with it.
func TestMain(m *testing.M) {
	debug.SetMaxStack(32 << 20)
	os.Exit(m.Run())
}
