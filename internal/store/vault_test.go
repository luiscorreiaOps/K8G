package store

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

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
	got, err := OpenVault(path, key, "")
	if err != nil {
		t.Fatal(err)
	}
	if domain.Hash(got) != domain.Hash(b) {
		t.Fatal("round-tripped bundle differs from the original")
	}
	wrongKey := make([]byte, vaultKeySize)
	if _, err := OpenVault(path, wrongKey, ""); err == nil {
		t.Fatal("expected the wrong key to fail to decrypt, not silently return garbage")
	}
}

func TestOpenVaultEnforcesExpectClusterScope(t *testing.T) {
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
	key, err := LoadVaultKey(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := OpenVault(path, key, "fixture-cluster"); err != nil {
		t.Fatalf("expected the matching --expect-cluster to succeed, got %v", err)
	}
	if _, err := OpenVault(path, key, "some-other-cluster"); err == nil {
		t.Fatal("expected a mismatched --expect-cluster to be rejected")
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

func newEncryptedStoreWithNBundles(t *testing.T, storeDir, keyPath string, n int) []string {
	t.Helper()
	if err := NewVaultKey(keyPath); err != nil {
		t.Fatal(err)
	}
	s, err := NewEncrypted(storeDir, 1<<20, keyPath)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	b := testBundle(t)
	var paths []string
	for i := 0; i < n; i++ {
		b.Evidence[0].Observation.Ref.Name = "item-" + strings.Repeat("x", i+1)
		b.Evidence[0].ID = evidence.Digest(b.Evidence[0])
		p, err := s.Save(b)
		if err != nil {
			t.Fatal(err)
		}
		paths = append(paths, p)
	}
	return paths
}

func TestRotateVaultKeyReencryptsEveryBundleUnderTheNewKey(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "vault.key")
	storeDir := filepath.Join(dir, "store")
	paths := newEncryptedStoreWithNBundles(t, storeDir, keyPath, 3)
	oldKey, err := LoadVaultKey(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	newKeyPath := filepath.Join(dir, "vault-new.key")
	if err := NewVaultKey(newKeyPath); err != nil {
		t.Fatal(err)
	}
	newKey, err := LoadVaultKey(newKeyPath)
	if err != nil {
		t.Fatal(err)
	}
	n, err := RotateVaultKey(storeDir, oldKey, newKey)
	if err != nil {
		t.Fatal(err)
	}
	if n != 3 {
		t.Fatalf("expected 3 bundles rotated, got %d", n)
	}
	for _, p := range paths {
		if _, err := OpenVault(p, oldKey, ""); err == nil {
			t.Fatalf("expected %q to no longer decrypt under the OLD key after rotation", p)
		}
		got, err := OpenVault(p, newKey, "")
		if err != nil {
			t.Fatalf("expected %q to decrypt under the NEW key after rotation, got %v", p, err)
		}
		if got.Evidence[0].Observation.Ref.Name == "" {
			t.Fatal("expected real decrypted content after rotation")
		}
	}
}

func TestRotateVaultKeyRejectsIdenticalOldAndNewKey(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "vault.key")
	storeDir := filepath.Join(dir, "store")
	newEncryptedStoreWithNBundles(t, storeDir, keyPath, 1)
	key, err := LoadVaultKey(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := RotateVaultKey(storeDir, key, key); err == nil {
		t.Fatal("expected rotation to the identical key to be rejected")
	}
}

func TestRotateVaultKeyAbortsWithoutTouchingFilesOnWrongOldKey(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "vault.key")
	storeDir := filepath.Join(dir, "store")
	paths := newEncryptedStoreWithNBundles(t, storeDir, keyPath, 1)
	realKey, err := LoadVaultKey(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	wrongOldKey := make([]byte, vaultKeySize)
	newKeyPath := filepath.Join(dir, "vault-new.key")
	if err := NewVaultKey(newKeyPath); err != nil {
		t.Fatal(err)
	}
	newKey, err := LoadVaultKey(newKeyPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := RotateVaultKey(storeDir, wrongOldKey, newKey); err == nil {
		t.Fatal("expected rotation under the wrong old key to fail")
	}
	// The file must still open under the original key.
	if _, err := OpenVault(paths[0], realKey, ""); err != nil {
		t.Fatalf("expected the bundle untouched after a failed rotation, got %v", err)
	}
}

func TestVerifyVaultReportsHealthyAndCorrupt(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "vault.key")
	storeDir := filepath.Join(dir, "store")
	paths := newEncryptedStoreWithNBundles(t, storeDir, keyPath, 2)
	key, err := LoadVaultKey(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	healthy, corrupt, err := VerifyVault(storeDir, key, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(healthy) != 2 || len(corrupt) != 0 {
		t.Fatalf("expected 2 healthy, 0 corrupt before tampering, got healthy=%v corrupt=%v", healthy, corrupt)
	}
	// GCM authentication must catch tampering.
	raw, err := os.ReadFile(paths[0])
	if err != nil {
		t.Fatal(err)
	}
	raw[len(raw)-1] ^= 0xFF
	if err := os.WriteFile(paths[0], raw, 0600); err != nil {
		t.Fatal(err)
	}
	healthy, corrupt, err = VerifyVault(storeDir, key, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(healthy) != 1 || len(corrupt) != 1 {
		t.Fatalf("expected 1 healthy, 1 corrupt after tampering, got healthy=%v corrupt=%v", healthy, corrupt)
	}
}

func TestVerifyVaultReportsExpectClusterMismatchAsCorrupt(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "vault.key")
	storeDir := filepath.Join(dir, "store")
	newEncryptedStoreWithNBundles(t, storeDir, keyPath, 2)
	key, err := LoadVaultKey(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	healthy, corrupt, err := VerifyVault(storeDir, key, "fixture-cluster")
	if err != nil {
		t.Fatal(err)
	}
	if len(healthy) != 2 || len(corrupt) != 0 {
		t.Fatalf("expected 2 healthy, 0 corrupt for the matching scope, got healthy=%v corrupt=%v", healthy, corrupt)
	}
	healthy, corrupt, err = VerifyVault(storeDir, key, "some-other-cluster")
	if err != nil {
		t.Fatal(err)
	}
	if len(healthy) != 0 || len(corrupt) != 2 {
		t.Fatalf("expected 0 healthy, 2 corrupt for a mismatched scope, got healthy=%v corrupt=%v", healthy, corrupt)
	}
}

func TestPruneVaultRemovesOnlyFilesOlderThanCutoff(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "vault.key")
	storeDir := filepath.Join(dir, "store")
	paths := newEncryptedStoreWithNBundles(t, storeDir, keyPath, 2)
	old, recent := paths[0], paths[1]
	oldTime := time.Now().Add(-48 * time.Hour)
	if err := os.Chtimes(old, oldTime, oldTime); err != nil {
		t.Fatal(err)
	}
	n, err := PruneVault(storeDir, 24*time.Hour, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("expected exactly 1 file pruned, got %d", n)
	}
	if _, err := os.Stat(old); !os.IsNotExist(err) {
		t.Fatal("expected the old file to be removed")
	}
	if _, err := os.Stat(recent); err != nil {
		t.Fatal("expected the recent file to survive")
	}
}

func TestRotateVaultKeyRecoversFromAnInterruptedRotation(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "vault.key")
	storeDir := filepath.Join(dir, "store")
	paths := newEncryptedStoreWithNBundles(t, storeDir, keyPath, 2)
	oldKey, err := LoadVaultKey(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	// A rotation that died after writing its temp file but before the rename.
	stale := filepath.Join(storeDir, "."+filepath.Base(paths[0])+".rotating")
	if err := os.WriteFile(stale, []byte("partial"), 0o600); err != nil {
		t.Fatal(err)
	}
	newKeyPath := filepath.Join(dir, "vault-new.key")
	if err := NewVaultKey(newKeyPath); err != nil {
		t.Fatal(err)
	}
	newKey, err := LoadVaultKey(newKeyPath)
	if err != nil {
		t.Fatal(err)
	}
	if n, err := RotateVaultKey(storeDir, oldKey, newKey); err != nil || n != 2 {
		t.Fatalf("rotation after an interrupted one: n=%d err=%v", n, err)
	}
	if _, err := os.Stat(stale); !os.IsNotExist(err) {
		t.Fatalf("stale temp file must be gone, got %v", err)
	}
	for _, p := range paths {
		if _, err := OpenVault(p, newKey, ""); err != nil {
			t.Fatal(err)
		}
	}
}

func TestOpenVaultRefusesSymlinks(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "vault.key")
	paths := newEncryptedStoreWithNBundles(t, filepath.Join(dir, "store"), keyPath, 1)
	key, err := LoadVaultKey(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link.json.enc")
	if err := os.Symlink(paths[0], link); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenVault(link, key, ""); err == nil {
		t.Fatal("a symlinked bundle must be refused")
	}
	if _, err := OpenVault(paths[0], key, ""); err != nil {
		t.Fatal(err)
	}
}

// TestVaultReadsAreBounded: the key file and every *.json.enc file were
// read whole, so a large stray file in the vault directory was loaded
// into memory by verify and rotate.
func TestVaultReadsAreBounded(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "big.key")
	if err := os.WriteFile(keyPath, make([]byte, 4096), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadVaultKey(keyPath); err == nil {
		t.Fatal("an oversized key file was accepted")
	}
	vault := t.TempDir()
	f, err := os.OpenFile(filepath.Join(vault, "huge"+vaultSealedSuffix), os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(evidence.MaxBundleBytes + 1<<20); err != nil {
		t.Fatal(err)
	}
	f.Close()
	key := make([]byte, vaultKeySize)
	_, corrupt, err := VerifyVault(vault, key, "")
	if err != nil {
		t.Fatal(err)
	}
	if reason := corrupt["huge"+vaultSealedSuffix]; !strings.Contains(reason, "larger than a sealed bundle") {
		t.Fatalf("an oversized file was not refused before reading: %q", reason)
	}
}
