//go:build unix

package incidentstore

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A database, or its -wal, that this account cannot open is named with
// the reason, never SQLite's bare "unable to open database file".
func TestOpenNamesTheFileItCannotOpen(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root opens any file")
	}
	for _, suffix := range []string{"", "-wal"} {
		path := filepath.Join(t.TempDir(), "k8g.db")
		s, err := Open(path)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
		if suffix != "" {
			if err := os.WriteFile(path+suffix, nil, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.Chmod(path+suffix, 0); err != nil {
			t.Fatal(err)
		}
		_, err = Open(path)
		if err == nil || !strings.Contains(err.Error(), path+suffix+": permission denied") || strings.Contains(err.Error(), "unable to open database file") {
			t.Fatalf("%q: %v", suffix, err)
		}
		_ = os.Chmod(path+suffix, 0o600)
	}
}
