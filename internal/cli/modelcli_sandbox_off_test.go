package cli

import (
	"os"
	"path/filepath"
	"testing"
)

// fakeClaudeInstall lays the test binary (a fake claude) out as Claude
// Code's npm package does and puts its claude link first on PATH: the
// only claude the sandbox-off rule runs.
func fakeClaudeInstall(t *testing.T) {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	prog := filepath.Join(root, "lib", "node_modules", "@anthropic-ai", "claude-code", "bin", "claude.exe")
	if err := os.MkdirAll(filepath.Dir(prog), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(self, prog); err != nil {
		raw, err := os.ReadFile(self) // #nosec G304 -- the test binary
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(prog, raw, 0o755); err != nil { // #nosec G306 -- an executable test fixture
			t.Fatal(err)
		}
	}
	bin := filepath.Join(root, "bin")
	_ = os.MkdirAll(bin, 0o755)
	if err := os.Symlink(prog, filepath.Join(bin, "claude")); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
}
