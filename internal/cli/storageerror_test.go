package cli

import (
	"errors"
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
	if code != 2 || !strings.Contains(stderr, "does not exist") || !strings.Contains(stderr, "'k8g incidents --db") {
		t.Fatalf("exit %d: %s", code, stderr)
	}
}

func runCLIErr(t *testing.T, args ...string) (string, string, int) {
	t.Helper()
	var out, errOut strings.Builder
	code := Execute(t.Context(), args, &out, &errOut)
	return out.String(), errOut.String(), code
}

// A lock held past the busy timeout says so, rather than only the driver's
// error code.
func TestStorageErrorExplainsABusyTimeout(t *testing.T) {
	got := storageError(errors.New("database is locked (5) (SQLITE_BUSY)"))
	if !strings.Contains(got, "5s busy timeout") || !strings.Contains(got, "another process") {
		t.Fatalf("expected the busy timeout to be explained, got %q", got)
	}
}
