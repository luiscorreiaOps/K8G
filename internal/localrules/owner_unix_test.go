//go:build unix

package localrules

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// fileInfo reports a chosen owner.
type fileInfo struct {
	os.FileInfo
	uid uint32
}

func (f fileInfo) Sys() any { return &syscall.Stat_t{Uid: f.uid} }

func TestOwnedByUserOrRootRefusesAnotherAccount(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rules.json")
	if err := os.WriteFile(path, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	st, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := ownedByUserOrRoot(st); err != nil {
		t.Fatalf("own file refused: %v", err)
	}
	if err := ownedByUserOrRoot(fileInfo{st, 0}); err != nil {
		t.Fatalf("root-owned file refused: %v", err)
	}
	if err := ownedByUserOrRoot(fileInfo{st, uint32(os.Getuid()) + 1}); err == nil {
		t.Fatal("accepted a file owned by another account")
	}
	if _, err := ReadFile(path); err != nil {
		t.Fatalf("ReadFile refused the user's own file: %v", err)
	}
}
