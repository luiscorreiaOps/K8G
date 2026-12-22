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

func TestPatchRestartSetsAnnotationAndPreservesComments(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "app.yaml", `apiVersion: apps/v1
kind: Deployment
metadata:
  name: checkout
  namespace: demo
spec:
  replicas: 2
  template:
    metadata:
      labels:
        app: checkout # keep this
    spec:
      containers:
        - name: c1
          image: busybox
`)
	result, err := PatchRestart(dir, "Deployment", "demo", "checkout", "2024-01-02T03:04:05Z")
	if err != nil {
		t.Fatal(err)
	}
	if result.RestartedAt != "2024-01-02T03:04:05Z" {
		t.Fatalf("unexpected result: %+v", result)
	}
	raw, err := os.ReadFile(result.File)
	if err != nil {
		t.Fatal(err)
	}
	out := string(raw)
	for _, want := range []string{"kubectl.kubernetes.io/restartedAt: \"2024-01-02T03:04:05Z\"", "keep this", "app: checkout"} {
		if !strings.Contains(out, want) {
			t.Fatalf("expected output to contain %q, got:\n%s", want, out)
		}
	}
}

func TestPatchRestartIsIdempotentOnRerun(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "app.yaml", `apiVersion: apps/v1
kind: Deployment
metadata:
  name: checkout
  namespace: demo
spec:
  replicas: 1
  template:
    metadata:
      annotations:
        kubectl.kubernetes.io/restartedAt: "2020-01-01T00:00:00Z"
    spec:
      containers:
        - name: c1
          image: busybox
`)
	result, err := PatchRestart(dir, "Deployment", "demo", "checkout", "2024-01-02T03:04:05Z")
	if err != nil {
		t.Fatal(err)
	}
	if result.RestartedAt != "2024-01-02T03:04:05Z" {
		t.Fatalf("unexpected result: %+v", result)
	}
	raw, _ := os.ReadFile(result.File)
	if strings.Contains(string(raw), "2020-01-01T00:00:00Z") {
		t.Fatalf("expected the stale restartedAt value to be overwritten, got:\n%s", raw)
	}
}

func TestPatchProbeFixIncreasesFailureThreshold(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "app.yaml", `apiVersion: apps/v1
kind: Deployment
metadata:
  name: checkout
  namespace: demo
spec:
  replicas: 1
  template:
    spec:
      containers:
        - name: web
          image: busybox
          livenessProbe:
            httpGet:
              path: /healthz
              port: 8080
            failureThreshold: 3
`)
	result, err := PatchProbeFix(dir, "Deployment", "demo", "checkout", "web")
	if err != nil {
		t.Fatal(err)
	}
	if result.BeforeFailureThreshold != 3 || result.AfterFailureThreshold != 5 {
		t.Fatalf("unexpected result: %+v", result)
	}
	raw, _ := os.ReadFile(result.File)
	if !strings.Contains(string(raw), "failureThreshold: 5") {
		t.Fatalf("expected failureThreshold: 5, got:\n%s", raw)
	}
}

func TestPatchProbeFixRejectsMissingProbe(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "app.yaml", `apiVersion: apps/v1
kind: Deployment
metadata:
  name: checkout
  namespace: demo
spec:
  replicas: 1
  template:
    spec:
      containers:
        - name: web
          image: busybox
`)
	if _, err := PatchProbeFix(dir, "Deployment", "demo", "checkout", "web"); err == nil {
		t.Fatal("expected an error when the container has no livenessProbe configured")
	}
}

func TestPatchProbeFixRejectsCeiling(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "app.yaml", `apiVersion: apps/v1
kind: Deployment
metadata:
  name: checkout
  namespace: demo
spec:
  replicas: 1
  template:
    spec:
      containers:
        - name: web
          image: busybox
          livenessProbe:
            failureThreshold: 9
`)
	if _, err := PatchProbeFix(dir, "Deployment", "demo", "checkout", "web"); err == nil {
		t.Fatal("expected an error when the bump would exceed the safe ceiling")
	}
}

func TestPatchProbeFixRejectsUnknownContainer(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "app.yaml", `apiVersion: apps/v1
kind: Deployment
metadata:
  name: checkout
  namespace: demo
spec:
  replicas: 1
  template:
    spec:
      containers:
        - name: web
          image: busybox
          livenessProbe:
            failureThreshold: 3
`)
	if _, err := PatchProbeFix(dir, "Deployment", "demo", "checkout", "sidecar"); err == nil {
		t.Fatal("expected an error for a container name not present in spec.template.spec.containers")
	}
}

func TestPatchBumpMemoryLimitIncreasesByRatio(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "app.yaml", `apiVersion: apps/v1
kind: Deployment
metadata:
  name: checkout
  namespace: demo
spec:
  replicas: 1
  template:
    spec:
      containers:
        - name: web
          image: busybox
          resources:
            limits:
              memory: 256Mi
`)
	result, err := PatchBumpMemoryLimit(dir, "Deployment", "demo", "checkout", "web")
	if err != nil {
		t.Fatal(err)
	}
	if result.Before != "256Mi" || result.After != "384Mi" {
		t.Fatalf("unexpected result: %+v", result)
	}
	raw, _ := os.ReadFile(result.File)
	if !strings.Contains(string(raw), "memory: 384Mi") {
		t.Fatalf("expected memory: 384Mi, got:\n%s", raw)
	}
}

func TestPatchBumpMemoryLimitRejectsCeiling(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "app.yaml", `apiVersion: apps/v1
kind: Deployment
metadata:
  name: checkout
  namespace: demo
spec:
  replicas: 1
  template:
    spec:
      containers:
        - name: web
          image: busybox
          resources:
            limits:
              memory: 3Gi
`)
	if _, err := PatchBumpMemoryLimit(dir, "Deployment", "demo", "checkout", "web"); err == nil {
		t.Fatal("expected an error when the bump would exceed the 4Gi safe ceiling")
	}
}

func TestPatchBumpMemoryLimitRejectsUnsetLimit(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "app.yaml", `apiVersion: apps/v1
kind: Deployment
metadata:
  name: checkout
  namespace: demo
spec:
  replicas: 1
  template:
    spec:
      containers:
        - name: web
          image: busybox
`)
	if _, err := PatchBumpMemoryLimit(dir, "Deployment", "demo", "checkout", "web"); err == nil {
		t.Fatal("expected an error when no memory limit is configured")
	}
}

func TestPatchBumpCPURequestIncreasesByRatio(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "app.yaml", `apiVersion: apps/v1
kind: Deployment
metadata:
  name: checkout
  namespace: demo
spec:
  replicas: 1
  template:
    spec:
      containers:
        - name: web
          image: busybox
          resources:
            requests:
              cpu: 1000m
`)
	result, err := PatchBumpCPURequest(dir, "Deployment", "demo", "checkout", "web")
	if err != nil {
		t.Fatal(err)
	}
	if result.Before != "1" || result.After != "1500m" {
		t.Fatalf("unexpected result: %+v", result)
	}
	raw, _ := os.ReadFile(result.File)
	if !strings.Contains(string(raw), "cpu: 1500m") {
		t.Fatalf("expected cpu: 1500m, got:\n%s", raw)
	}
}

func TestPatchBumpCPURequestRejectsCeiling(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "app.yaml", `apiVersion: apps/v1
kind: Deployment
metadata:
  name: checkout
  namespace: demo
spec:
  replicas: 1
  template:
    spec:
      containers:
        - name: web
          image: busybox
          resources:
            requests:
              cpu: "7"
`)
	if _, err := PatchBumpCPURequest(dir, "Deployment", "demo", "checkout", "web"); err == nil {
		t.Fatal("expected an error when the bump would exceed the 8000m safe ceiling")
	}
}

func TestPatchRestartRejectsAmbiguousMatch(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "a.yaml", `apiVersion: apps/v1
kind: Deployment
metadata:
  name: checkout
  namespace: demo
spec:
  replicas: 1
  template:
    spec:
      containers:
        - name: c1
          image: busybox
`)
	writeFile(t, dir, "sub/b.yaml", `apiVersion: apps/v1
kind: Deployment
metadata:
  name: checkout
  namespace: demo
spec:
  replicas: 3
  template:
    spec:
      containers:
        - name: c1
          image: busybox
`)
	if _, err := PatchRestart(dir, "Deployment", "demo", "checkout", "2024-01-02T03:04:05Z"); err == nil {
		t.Fatal("expected an error when more than one manifest matches")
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

func TestPatchRefusesManifestSymlinkedOutsideTheRepository(t *testing.T) {
	repo, outside := t.TempDir(), t.TempDir()
	target := filepath.Join(outside, "deploy.yaml")
	original := "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: api\n  namespace: shop\nspec:\n  replicas: 1\n"
	if err := os.WriteFile(target, []byte(original), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(repo, "deploy.yaml")); err != nil {
		t.Skip("symlinks unavailable:", err)
	}
	if _, err := PatchReplicas(repo, "Deployment", "shop", "api", 2); err == nil {
		t.Fatal("a manifest symlinked outside the repository must be refused")
	}
	if raw, _ := os.ReadFile(target); string(raw) != original {
		t.Fatalf("file outside the repository was modified:\n%s", raw)
	}
}
