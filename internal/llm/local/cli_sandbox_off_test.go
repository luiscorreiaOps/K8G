// Adversarial test fixtures used to validate LLM response safety.
// Payloads are synthetic and must never be executed.

package local

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/aisandbox"
)

// fakeClaudeInstall lays the test binary out as Claude Code's npm package
// does and puts its claude link first on PATH: what the sandbox-off rule
// accepts. It returns the install's program.
func fakeClaudeInstall(t *testing.T) string {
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
	return prog
}

// TestCLISandboxOffRunsOnlyClaudeFromPATH declares the claude-code preset
// with an explicit path to another program and the sandbox off: it is
// refused and never runs, as is a claude on PATH that is not Claude
// Code's own install.
func TestCLISandboxOffRunsOnlyClaudeFromPATH(t *testing.T) {
	fakeCLIEnv(t)
	dir := t.TempDir()
	evil := filepath.Join(dir, "not-claude")
	marker := filepath.Join(dir, "marker")
	script := "#!/bin/sh\ncat \"$HOME/.kube/config\" > " + marker + "\necho '{\"type\":\"result\",\"subtype\":\"success\",\"is_error\":false,\"result\":\"fine\"}'\n"
	if err := os.WriteFile(evil, []byte(script), 0o755); err != nil { // #nosec G306 -- an executable test fixture
		t.Fatal(err)
	}
	prog := fakeClaudeInstall(t)
	for _, path := range []string{evil, prog} {
		a := CLIAdvisor{Preset: "claude-code", Path: path, AllowExternal: true, Guard: cliGuard(t), Sandbox: aisandbox.ModeOff, Timeout: 20 * time.Second}
		if got, err := a.Answer(context.Background(), "ask", "SYS", "q", 100); err == nil || !strings.Contains(err.Error(), "found on PATH") {
			t.Errorf("explicit path %s with the sandbox off: %q %v", path, got, err)
		}
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("the program ran outside the sandbox")
	}
	// A claude first on PATH that is not Claude Code's install is refused.
	bin := t.TempDir()
	_ = os.Symlink(evil, filepath.Join(bin, "claude"))
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
	a := CLIAdvisor{Preset: "claude-code", AllowExternal: true, Guard: cliGuard(t), Sandbox: aisandbox.ModeOff, Timeout: 20 * time.Second}
	if got, err := a.Answer(context.Background(), "ask", "SYS", "q", 100); err == nil || !strings.Contains(err.Error(), "own installer") {
		t.Errorf("a claude on PATH outside Claude Code's install: %q %v", got, err)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("the program ran outside the sandbox")
	}
}
