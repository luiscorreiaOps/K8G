package kubernetes

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestMissingContextNamesTheContextAndTheFilesRead(t *testing.T) {
	dir := t.TempDir()
	gone := filepath.Join(dir, "gone.yaml")
	t.Setenv("KUBECONFIG", gone)
	_, _, err := buildRESTConfig(Options{})
	if err == nil || !strings.Contains(err.Error(), "context not found") || !strings.Contains(err.Error(), "no current context") || !strings.Contains(err.Error(), "missing: "+gone) {
		t.Fatalf("a KUBECONFIG naming a missing file: %v", err)
	}

	hostile := filepath.Join(dir, "gone\x1b[2J\u202e.yaml")
	t.Setenv("KUBECONFIG", hostile)
	if _, _, err := buildRESTConfig(Options{}); err == nil || strings.ContainsAny(err.Error(), "\x1b\u202e") || !strings.Contains(err.Error(), "gone[2J.yaml") {
		t.Fatalf("a KUBECONFIG path reached the message unsanitized: %q", err)
	}

	kc := filepath.Join(dir, "config")
	body := `apiVersion: v1
kind: Config
current-context: lab
clusters:
- name: lab
  cluster: {server: "https://127.0.0.1:6443"}
users:
- name: lab
  user: {token: synthetic}
contexts:
- name: lab
  context: {cluster: lab, user: lab}
`
	if err := os.WriteFile(kc, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("KUBECONFIG", kc)
	_, _, err = buildRESTConfig(Options{Context: "other\x1b[31m"})
	if err == nil || !strings.Contains(err.Error(), `"other\x1b[31m" is not in the kubeconfig (read from `+kc+")") {
		t.Fatalf("an unknown --context: %v", err)
	}
	if strings.ContainsRune(err.Error(), 0x1b) {
		t.Fatalf("the context name reached the message unquoted: %q", err)
	}
	if _, _, err = buildRESTConfig(Options{}); err != nil && strings.Contains(err.Error(), "context not found") {
		t.Fatalf("the current context exists: %v", err)
	}
}
