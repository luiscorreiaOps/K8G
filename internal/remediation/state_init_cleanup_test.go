package remediation

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestARefusedInitLeavesNothingBehind pins that a policy refused after
// the directory was made (here a duplicate target) removes that directory,
// so the corrected retry is not refused with "file exists".
func TestARefusedInitLeavesNothingBehind(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "lab")
	target := Target{Kind: "Deployment", Name: testDeploymentName, TemplateDigest: strings.Repeat("b", 64), Operations: []string{"scale"}, MinReplicas: 1, MaxReplicas: 2}
	cluster := strings.Repeat("a", 64)
	if _, err := Initialize(dir, cluster, testNamespace, "node", []Target{target, target}, 0, 0, 0, false); err == nil {
		t.Fatal("a policy with a duplicate target must be refused")
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("a refused init left %s behind: %v", dir, err)
	}
	if _, err := Initialize(dir, cluster, testNamespace, "node", []Target{target}, 0, 0, 0, false); err != nil {
		t.Fatalf("the corrected retry must succeed: %v", err)
	}
}
