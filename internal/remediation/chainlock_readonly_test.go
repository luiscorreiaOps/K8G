//go:build unix

package remediation

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// readOnlyStateDir makes the state directory of s read-only (0500) for
// the rest of the test, after removing its lock file when removeLock.
func readOnlyStateDir(t *testing.T, s *State, removeLock bool) {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("root writes into a 0500 directory")
	}
	dir := s.root.Name()
	if removeLock {
		if err := os.Remove(filepath.Join(dir, auditChainLockName)); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
}

// Verification only reads: a copy of the state directory without write
// permission and without a lock file still verifies, and says it ran
// without the lock. Appends still require the lock.
func TestVerifyChainOnAReadOnlyStateDirectory(t *testing.T) {
	_, _, s := authority(t)
	writeAuditRecords(t, s, 3)
	readOnlyStateDir(t, s, true)
	r, err := s.VerifyChainReport()
	if err != nil || r.Records != 3 || !strings.HasPrefix(r.Unlocked, "verified without the chain lock: ") || !strings.Contains(r.Unlocked, "permission denied") {
		t.Fatalf("verify on a 0500 copy: %+v %v", r, err)
	}
	if n, err := s.VerifyChain(); err != nil || n != 3 {
		t.Fatalf("VerifyChain on a 0500 copy: %d %v", n, err)
	}
	if _, err := s.lockChainAppend(); err == nil {
		t.Fatal("an append took no lock on a directory without one")
	}
}

// With the lock file there, a read-only directory is still verified under
// the lock (through a read-only descriptor), and a broken chain is still
// reported.
func TestVerifyChainOnAReadOnlyStateDirectoryKeepsTheLock(t *testing.T) {
	_, _, s := authority(t)
	writeAuditRecords(t, s, 2)
	readOnlyStateDir(t, s, false)
	if err := os.Chmod(filepath.Join(s.root.Name(), auditChainLockName), 0o400); err != nil {
		t.Fatal(err)
	}
	r, err := s.VerifyChainReport()
	if err != nil || r.Records != 2 || r.Unlocked != "" {
		t.Fatalf("verify on a 0500 copy with its lock file: %+v %v", r, err)
	}
	_ = os.Chmod(s.root.Name(), 0o700)
	names := auditRecordNames(t, s)
	if err := os.Remove(filepath.Join(s.root.Name(), names[len(names)-1])); err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(filepath.Join(s.root.Name(), auditChainLockName))
	_ = os.Chmod(s.root.Name(), 0o500)
	if r, err := s.VerifyChainReport(); err == nil || r.Unlocked == "" {
		t.Fatalf("a removed record on a read-only copy: %+v %v", r, err)
	}
}
