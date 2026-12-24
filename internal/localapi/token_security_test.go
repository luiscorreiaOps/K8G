//go:build unix

package localapi

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// ownerInfo reports a chosen owner.
type ownerInfo struct {
	os.FileInfo
	uid uint32
}

func (f ownerInfo) Sys() any { return &syscall.Stat_t{Uid: f.uid} }

// A token file another account owns is known to that account, so it must
// not authenticate this process's API.
func TestTokenFileOwnedByAnotherAccountIsRefused(t *testing.T) {
	path := filepath.Join(t.TempDir(), "api.token")
	if err := GenerateToken(path); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadToken(path); err != nil {
		t.Fatalf("own token file refused: %v", err)
	}
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := ownedByUserOrRoot(ownerInfo{st, 0}); err != nil {
		t.Fatalf("root-owned token file (a Secret volume) refused: %v", err)
	}
	if err := ownedByUserOrRoot(ownerInfo{st, uint32(os.Getuid()) + 1}); err == nil {
		t.Fatal("token file owned by another account accepted")
	}
}

func TestTokenFileLinkOutsideItsDirectoryIsRefused(t *testing.T) {
	dir := t.TempDir()
	elsewhere := filepath.Join(dir, "elsewhere")
	tokens := filepath.Join(dir, "tokens")
	for _, d := range []string{elsewhere, tokens} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	target := filepath.Join(elsewhere, "api.token")
	if err := GenerateToken(target); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(tokens, "api.token")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadToken(link); err == nil {
		t.Fatal("token file reached through a link outside its directory accepted")
	}
}
