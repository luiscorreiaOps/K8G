//go:build unix

package config

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// ownerInfo reports a chosen owner.
type ownerInfo struct {
	os.FileInfo
	uid uint32
}

func (f ownerInfo) Sys() any { return &syscall.Stat_t{Uid: f.uid} }

func writeDefault(t *testing.T, path string) {
	t.Helper()
	if err := Save(path); err != nil {
		t.Fatal(err)
	}
}

func TestLoadRefusesConfigOthersCanWrite(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "k8g.json")
	writeDefault(t, path)
	if _, err := Load(path); err != nil {
		t.Fatalf("private config refused: %v", err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err != nil {
		t.Fatalf("world-readable, owner-writable config refused: %v", err)
	}
	for _, mode := range []os.FileMode{0o664, 0o646, 0o666} {
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
		_, err := Load(path)
		if err == nil || !strings.Contains(err.Error(), "writable by group or others") {
			t.Fatalf("mode %o: want a refusal, got %v", mode, err)
		}
	}
}

func TestLoadFollowsLinkOnlyToTrustedFile(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "real.json")
	writeDefault(t, target)
	link := filepath.Join(dir, "link.json")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(link); err != nil {
		t.Fatalf("link to a private config refused: %v", err)
	}
	if err := os.Chmod(target, 0o666); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(link); err == nil {
		t.Fatal("link to a world-writable config accepted")
	}
}

func TestLoadRefusesNonRegularConfig(t *testing.T) {
	dir := t.TempDir()
	fifo := filepath.Join(dir, "fifo.json")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Skipf("cannot create a FIFO: %v", err)
	}
	// Refused before it is opened, so the read cannot block.
	if _, err := Load(fifo); err == nil || !strings.Contains(err.Error(), "regular file") {
		t.Fatalf("FIFO config: want a refusal, got %v", err)
	}
	if _, err := Load(dir); err == nil {
		t.Fatal("directory accepted as config")
	}
}

func TestTrustedFileRefusesAnotherAccount(t *testing.T) {
	path := filepath.Join(t.TempDir(), "k8g.json")
	writeDefault(t, path)
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := trustedFile(ownerInfo{st, 0}); err != nil {
		t.Fatalf("root-owned config refused: %v", err)
	}
	if err := trustedFile(ownerInfo{st, uint32(os.Getuid()) + 1}); err == nil {
		t.Fatal("config owned by another account accepted")
	}
}
