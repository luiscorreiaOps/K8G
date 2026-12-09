package gitops

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeFile(t *testing.T, dir, name, content string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0644); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestPatchReplicasSucceedsAndPreservesCommentsAndOtherDocuments(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "app.yaml", `apiVersion: v1
kind: ConfigMap
metadata:
  name: cm1
data:
  foo: bar
---
# a leading comment
apiVersion: apps/v1
kind: Deployment
metadata:
  name: checkout
  namespace: demo # trailing comment
spec:
  replicas: 1 # keep at one normally
  template:
    spec:
      containers:
        - name: c1
          image: busybox
`)
	result, err := PatchReplicas(dir, "Deployment", "demo", "checkout", 2)
	if err != nil {
		t.Fatal(err)
	}
	if result.BeforeValue != 1 || result.AfterValue != 2 {
		t.Fatalf("unexpected patch result: %+v", result)
	}
	raw, err := os.ReadFile(result.File)
	if err != nil {
		t.Fatal(err)
	}
	out := string(raw)
	for _, want := range []string{"kind: ConfigMap", "name: cm1", "# a leading comment", "# trailing comment", "# keep at one normally", "replicas: 2"} {
		if !strings.Contains(out, want) {
			t.Fatalf("expected output to still contain %q, got:\n%s", want, out)
		}
	}
	if strings.Contains(out, "replicas: 1") {
		t.Fatalf("expected the old replicas value to be gone, got:\n%s", out)
	}
}

func TestPatchReplicasRejectsNoMatch(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "app.yaml", `apiVersion: apps/v1
kind: Deployment
metadata:
  name: other
  namespace: demo
spec:
  replicas: 1
`)
	if _, err := PatchReplicas(dir, "Deployment", "demo", "checkout", 2); err == nil {
		t.Fatal("expected an error when no manifest matches")
	}
}

func TestPatchReplicasRejectsAmbiguousMatch(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "a.yaml", `apiVersion: apps/v1
kind: Deployment
metadata:
  name: checkout
  namespace: demo
spec:
  replicas: 1
`)
	writeFile(t, dir, "sub/b.yaml", `apiVersion: apps/v1
kind: Deployment
metadata:
  name: checkout
  namespace: demo
spec:
  replicas: 3
`)
	if _, err := PatchReplicas(dir, "Deployment", "demo", "checkout", 2); err == nil {
		t.Fatal("expected an error when more than one manifest matches")
	}
}

func TestPatchReplicasRejectsMissingNamespaceOnlyWhenPresentAndDifferent(t *testing.T) {
	dir := t.TempDir()
	// No namespace field at all in the manifest (common for a template
	// applied into whichever namespace the tool targets) must still match.
	writeFile(t, dir, "app.yaml", `apiVersion: apps/v1
kind: Deployment
metadata:
  name: checkout
spec:
  replicas: 1
`)
	result, err := PatchReplicas(dir, "Deployment", "demo", "checkout", 4)
	if err != nil {
		t.Fatal(err)
	}
	if result.AfterValue != 4 {
		t.Fatalf("unexpected result: %+v", result)
	}
}

func TestPatchReplicasRejectsNonIntegerReplicas(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "app.yaml", `apiVersion: apps/v1
kind: Deployment
metadata:
  name: checkout
  namespace: demo
spec:
  replicas: "{{ .Values.replicas }}"
`)
	if _, err := PatchReplicas(dir, "Deployment", "demo", "checkout", 2); err == nil {
		t.Fatal("expected a templated (non-integer) replicas value to be rejected, not silently overwritten")
	}
}

func TestPatchReplicasIgnoresNonYAMLFiles(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "README.md", "# not yaml\nkind: Deployment\n")
	writeFile(t, dir, "app.yaml", `apiVersion: apps/v1
kind: Deployment
metadata:
  name: checkout
  namespace: demo
spec:
  replicas: 1
`)
	result, err := PatchReplicas(dir, "Deployment", "demo", "checkout", 2)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(result.File, "app.yaml") {
		t.Fatalf("unexpected matched file: %s", result.File)
	}
}

func TestPatchReplicasSkipsGitDirectory(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, ".git/HEAD.yaml", `apiVersion: apps/v1
kind: Deployment
metadata:
  name: checkout
  namespace: demo
spec:
  replicas: 1
`)
	if _, err := PatchReplicas(dir, "Deployment", "demo", "checkout", 2); err == nil {
		t.Fatal("expected .git contents to never be treated as a candidate manifest")
	}
}
