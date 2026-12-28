package osuser

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestNameIsNeverEmpty(t *testing.T) {
	if Name() == "" {
		t.Fatal("empty operating-system user name")
	}
}

// TestOnlyThisPackageAsksForTheOSUser pins that every audit record names
// the operating-system user the same way: a second user.Current() call
// would bring back its own fallback ("unknown", an error) for a container
// without /etc/passwd.
func TestOnlyThisPackageAsksForTheOSUser(t *testing.T) {
	call := regexp.MustCompile(`\buser\.(Current|LookupId)\(`)
	root := filepath.Join("..", "..")
	var bad []string
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", ".cache", "node_modules", "vendor", "bin":
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") || strings.Contains(filepath.ToSlash(p), "internal/osuser/") {
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		if call.Match(b) {
			bad = append(bad, p)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(bad) > 0 {
		t.Fatalf("ask osuser.Name() instead of os/user in: %v", bad)
	}
}
