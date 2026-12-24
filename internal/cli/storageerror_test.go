package cli

import (
	"path/filepath"
	"strings"
	"testing"
)

// A missing database or directory says how to get one instead of only
// naming the path.
func TestDatabaseErrorsSayHowToCreateIt(t *testing.T) {
	dir := t.TempDir()
	_, stderr, code := runCLIErr(t, "db", "size", "--db", filepath.Join(dir, "none.db"))
	if code != 2 || !strings.Contains(stderr, "'k8g incidents --db") || !strings.Contains(stderr, "'k8g watch --db") {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	_, stderr, code = runCLIErr(t, "incidents", "list", "--db", filepath.Join(dir, "missing", "k8g.db"))
	if code == 0 || !strings.Contains(stderr, "create the directory first") {
		t.Fatalf("exit %d: %s", code, stderr)
	}
}

func runCLIErr(t *testing.T, args ...string) (string, string, int) {
	t.Helper()
	var out, errOut strings.Builder
	code := Execute(t.Context(), args, &out, &errOut)
	return out.String(), errOut.String(), code
}
