package cli

import (
	"os"
	"path/filepath"
	"testing"
)

// A missing or invalid bundle is bad input (2); an existing bundle that
// cannot be read is a runtime failure (1).
func TestReplayBundleExitCodes(t *testing.T) {
	t.Setenv("K8G_NO_WELCOME", "1")
	dir := t.TempDir()
	invalid := filepath.Join(dir, "invalid.json")
	if err := os.WriteFile(invalid, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, file := range map[string]string{"missing": filepath.Join(dir, "missing.json"), "invalid": invalid} {
		if code, _, _ := run(t, "replay", "--file", file); code != 2 {
			t.Errorf("%s bundle: exit %d, want 2", name, code)
		}
	}
	if os.Geteuid() == 0 {
		t.Skip("root reads unreadable files")
	}
	unreadable := filepath.Join(dir, "unreadable.json")
	if err := os.WriteFile(unreadable, []byte("{}"), 0o000); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := run(t, "replay", "--file", unreadable); code != 1 {
		t.Errorf("unreadable bundle: exit %d, want 1", code)
	}
}
