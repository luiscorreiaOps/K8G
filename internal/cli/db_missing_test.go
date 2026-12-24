package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A read-only command given a --db that does not exist (a typo) fails and
// creates nothing, instead of answering from a new empty database.
func TestReadCommandsRefuseAMissingDatabase(t *testing.T) {
	t.Setenv("K8G_NO_WELCOME", "1")
	dir := t.TempDir()
	db := filepath.Join(dir, "typo.db")
	for _, args := range [][]string{
		{"cases", "list"},
		{"cases", "show", "--id", "abc"},
		{"cases", "metrics"},
		{"cases", "verify"},
		{"cases", "ack", "--id", "abc"},
		{"incidents", "list"},
		{"incidents", "show", "--id", "abc"},
		{"incidents", "export", "--id", "abc", "--out", filepath.Join(dir, "x.json")},
		{"incidents", "report", "--id", "abc"},
		{"lab-remediate", "list"},
		{"lab-remediate", "show", "--plan-id", "abc"},
	} {
		code, _, errOut := runK8G(t, append(args, "--db", db)...)
		if code != 2 || !strings.Contains(errOut, "does not exist") {
			t.Errorf("%v: exit %d: %s", args, code, errOut)
		}
		if _, err := os.Stat(db); err == nil {
			t.Fatalf("%v created %s", args, db)
		}
	}
}
