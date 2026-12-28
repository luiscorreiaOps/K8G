//go:build unix

package remediation

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestStateOnAnFSGroupVolume reproduces what the kubelet does to a volume
// of a Pod with fsGroup: the root becomes setgid with group rwx and every
// file gains group rw, all in the fsGroup. The operator refused such a
// state directory, so remediation could not start on any volume type that
// applies fsGroup.
func TestStateOnAnFSGroupVolume(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "authority")
	targets := []Target{{Kind: "Deployment", Name: testDeploymentName, TemplateDigest: strings.Repeat("b", 64), Operations: []string{"restart"}}}
	p, err := Initialize(directory, strings.Repeat("a", 64), testNamespace, "k8g-lab-control-plane", targets, 0, 0, 0, false)
	if err != nil {
		t.Fatal(err)
	}
	gid := os.Getegid()
	fsGroup := func(dirMode, fileMode os.FileMode) {
		t.Helper()
		if err := filepath.Walk(p.StateDirectory, func(path string, info os.FileInfo, err error) error {
			if err != nil {
				return err
			}
			if err := os.Lchown(path, -1, gid); err != nil {
				return err
			}
			mode := fileMode
			if info.IsDir() {
				mode = dirMode
			}
			return os.Chmod(path, mode)
		}); err != nil {
			t.Fatal(err)
		}
	}
	fsGroup(0o2770, 0o660)
	if _, err := OpenState(p); err == nil || !strings.Contains(err.Error(), "--remediation-state-group-id") {
		t.Fatalf("strict access must refuse it and name the declaration: %v", err)
	}
	s, err := OpenStateWith(p, StateAccess{GroupID: gid})
	if err != nil {
		t.Fatalf("a declared fsGroup volume was refused: %v", err)
	}
	if _, err := s.readAuditHead(); err != nil && !strings.Contains(err.Error(), "missing") {
		t.Fatalf("the audit head on the volume was refused: %v", err)
	}
	s.Close()

	// Never for others, and never for a group that is not the declared one.
	fsGroup(0o2775, 0o664)
	if _, err := OpenStateWith(p, StateAccess{GroupID: gid}); err == nil {
		t.Fatal("permissions for others were accepted")
	}
	fsGroup(0o2770, 0o660)
	if _, err := OpenStateWith(p, StateAccess{GroupID: gid + 1}); err == nil {
		t.Fatal("a group the process does not hold was accepted")
	}
}
