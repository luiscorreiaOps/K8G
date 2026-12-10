package store

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
)

func testBundle(t *testing.T) domain.Bundle {
	t.Helper()
	b, err := evidence.Load("../../testdata/replay.json")
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestVaultKeyGeneratedOnceIsPrivateAndWellFormed(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vault.key")
	if err := NewVaultKey(path); err != nil {
		t.Fatal(err)
	}
	key, err := LoadVaultKey(path)
	if err != nil || len(key) != vaultKeySize {
		t.Fatalf("expected a real 32-byte key, got %d bytes, err=%v", len(key), err)
	}
	if NewVaultKey(path) == nil {
		t.Fatal("expected a second NewVaultKey at the same path to be rejected (never overwritten)")
	}
}

func TestLoadVaultKeyRejectsGroupOrWorldReadable(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "vault.key")
	if err := NewVaultKey(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0640); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadVaultKey(path); err == nil {
		t.Fatal("expected a group-readable key file to be rejected")
	}
}

func TestEncryptedStoreRoundTripsAndRejectsWrongKey(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "vault.key")
	if err := NewVaultKey(keyPath); err != nil {
		t.Fatal(err)
	}
	storeDir := filepath.Join(dir, "store")
	s, err := NewEncrypted(storeDir, 1<<20, keyPath)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	b := testBundle(t)
	path, err := s.Save(b)
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Ext(path) != ".enc" {
		t.Fatalf("expected an encrypted .enc file, got %q", path)
	}
	key, err := LoadVaultKey(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	got, err := OpenVault(path, key)
	if err != nil {
		t.Fatal(err)
	}
	if domain.Hash(got) != domain.Hash(b) {
		t.Fatal("round-tripped bundle differs from the original")
	}
	wrongKey := make([]byte, vaultKeySize)
	if _, err := OpenVault(path, wrongKey); err == nil {
		t.Fatal("expected the wrong key to fail to decrypt, not silently return garbage")
	}
}

func TestEncryptedStoreFileContentIsNotPlaintextJSON(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "vault.key")
	if err := NewVaultKey(keyPath); err != nil {
		t.Fatal(err)
	}
	s, err := NewEncrypted(filepath.Join(dir, "store"), 1<<20, keyPath)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	path, err := s.Save(testBundle(t))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, marker := range []string{"schemaVersion", "k8g.io", "\"cluster\""} {
		if strings.Contains(string(raw), marker) {
			t.Fatalf("expected ciphertext, found plaintext marker %q on disk", marker)
		}
	}
}

func TestPlainStoreStillWorksUnencrypted(t *testing.T) {
	dir := t.TempDir()
	s, err := New(filepath.Join(dir, "store"), 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	path, err := s.Save(testBundle(t))
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Ext(path) != ".json" {
		t.Fatalf("expected a plain .json file, got %q", path)
	}
}
