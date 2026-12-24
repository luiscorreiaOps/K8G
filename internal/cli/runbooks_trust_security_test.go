//go:build unix

package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Runbook text reaches model prompts and MCP/A2A clients, so every command
// that takes a runbook directory refuses one another account could change.
func TestRunbookDirectoryWritableByOthersIsRefusedEverywhere(t *testing.T) {
	dir, db := copyRunbooks(t), filepath.Join(t.TempDir(), "i.db")
	if code, _, errOut := run(t, "docs", "index", "--path", dir, "--db", db); code != 0 {
		t.Fatalf("index of a private directory: exit %d: %s", code, errOut)
	}
	if err := os.Chmod(dir, 0o775); err != nil {
		t.Fatal(err)
	}
	fix := "chmod go-w " + dir
	for _, args := range [][]string{
		{"docs", "index", "--path", dir, "--db", db},
		{"docs", "search", "--path", dir, "--db", db, "--query", "restart"},
		{"docs", "find-entity", "--path", dir, "--db", db, "--kind", "Deployment", "--name", "checkout"},
	} {
		code, _, errOut := run(t, args...)
		if code == 0 || !strings.Contains(errOut, fix) {
			t.Errorf("%v: exit %d, want a refusal naming %q: %s", args[:2], code, fix, errOut)
		}
	}
	var stderr bytes.Buffer
	if _, err := buildToolOptions(t, &stderr, "--incidents-db", db, "--runbooks-path", dir); err == nil || !strings.Contains(err.Error(), fix) {
		t.Errorf("mcp/a2a --runbooks-path: %v", err)
	}

	// A Markdown file writable by others is refused too.
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	md, _ := filepath.Glob(filepath.Join(dir, "*.md"))
	if err := os.Chmod(md[0], 0o666); err != nil {
		t.Fatal(err)
	}
	if code, _, errOut := run(t, "docs", "index", "--path", dir, "--db", db); code == 0 || !strings.Contains(errOut, "chmod go-w "+md[0]) {
		t.Errorf("group-writable runbook file: exit %d: %s", code, errOut)
	}
	if _, err := buildToolOptions(t, &stderr, "--incidents-db", db, "--runbooks-path", dir); err == nil || !strings.Contains(err.Error(), md[0]) {
		t.Errorf("mcp/a2a --runbooks-path with a writable file: %v", err)
	}
}
