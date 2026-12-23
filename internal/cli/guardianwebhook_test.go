package cli

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPolicyTestDeniesAgainstDefaultPolicy(t *testing.T) {
	var out, errOut bytes.Buffer
	code := Execute(context.Background(), []string{"guardian-webhook", "policy", "test", "--resource", "namespaces", "--operation", "DELETE", "--name", "k8g-action-lab"}, &out, &errOut)
	if code != 4 {
		t.Fatalf("expected exit 4 (denied by policy), got %d: out=%s err=%s", code, out.String(), errOut.String())
	}
	if !strings.Contains(out.String(), "DENIED") {
		t.Fatalf("expected DENIED in output, got %q", out.String())
	}
}

func TestPolicyTestAllowsUnrelatedRequestAgainstDefaultPolicy(t *testing.T) {
	var out, errOut bytes.Buffer
	code := Execute(context.Background(), []string{"guardian-webhook", "policy", "test", "--resource", "configmaps", "--operation", "DELETE", "--namespace", "demo", "--name", "foo"}, &out, &errOut)
	if code != 0 {
		t.Fatalf("expected exit 0, got %d: out=%s err=%s", code, out.String(), errOut.String())
	}
	if !strings.Contains(out.String(), "ALLOWED") {
		t.Fatalf("expected ALLOWED in output, got %q", out.String())
	}
}

func TestPolicyTestAgainstCustomFileReplacesDefault(t *testing.T) {
	path := filepath.Join(t.TempDir(), "policy.yaml")
	content := "rules:\n  - name: deny-secret-delete\n    apiGroups: [\"\"]\n    resources: [\"secrets\"]\n    operations: [\"DELETE\"]\n    reason: \"secrets protected\"\n"
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	var out1, errOut bytes.Buffer
	code := Execute(context.Background(), []string{"guardian-webhook", "policy", "test", "--file", path, "--resource", "secrets", "--operation", "DELETE", "--namespace", "demo", "--name", "creds"}, &out1, &errOut)
	if code != 4 || !strings.Contains(out1.String(), "DENIED") {
		t.Fatalf("expected the custom policy to deny deleting secrets, got code=%d out=%q", code, out1.String())
	}
	var out2 bytes.Buffer
	code2 := Execute(context.Background(), []string{"guardian-webhook", "policy", "test", "--file", path, "--resource", "namespaces", "--operation", "DELETE", "--name", "k8g-action-lab"}, &out2, &errOut)
	if code2 != 0 || !strings.Contains(out2.String(), "ALLOWED") {
		t.Fatalf("expected the custom policy to REPLACE the default (never mentions namespaces), got code=%d out=%q", code2, out2.String())
	}
}

func TestPolicyTestRejectsInvalidPolicyFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "policy.yaml")
	if err := os.WriteFile(path, []byte("rules:\n  - resources: [\"pods\"]\n"), 0600); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	code := Execute(context.Background(), []string{"guardian-webhook", "policy", "test", "--file", path, "--resource", "pods", "--operation", "DELETE"}, &out, &errOut)
	if code != 3 {
		t.Fatalf("expected exit 3 (invalid policy), got %d: %s", code, errOut.String())
	}
}

func TestServeRejectsPolicyFileAndPolicyCRDTogether(t *testing.T) {
	var out, errOut bytes.Buffer
	code := Execute(context.Background(), []string{"guardian-webhook", "serve", "--cert", "/nonexistent-cert", "--key", "/nonexistent-key", "--policy-file", "/nonexistent-policy.yaml", "--policy-crd-namespace", "k8g-system", "--policy-crd-name", "default"}, &out, &errOut)
	if code != 2 {
		t.Fatalf("expected exit 2 (mutually exclusive policy sources), got %d: %s", code, errOut.String())
	}
	if !strings.Contains(errOut.String(), "mutually exclusive") {
		t.Fatalf("expected a mutually-exclusive error, got %q", errOut.String())
	}
}

func TestServeRejectsPolicyCRDNamespaceWithoutName(t *testing.T) {
	var out, errOut bytes.Buffer
	code := Execute(context.Background(), []string{"guardian-webhook", "serve", "--cert", "/nonexistent-cert", "--key", "/nonexistent-key", "--policy-crd-namespace", "k8g-system"}, &out, &errOut)
	if code != 2 {
		t.Fatalf("expected exit 2 (--policy-crd-namespace without --policy-crd-name), got %d: %s", code, errOut.String())
	}
	if !strings.Contains(errOut.String(), "set together") {
		t.Fatalf("expected a 'must be set together' error, got %q", errOut.String())
	}
}

func TestServeRejectsMaxInFlightBelowOne(t *testing.T) {
	var out, errOut bytes.Buffer
	code := Execute(context.Background(), []string{"guardian-webhook", "serve", "--cert", "/nonexistent-cert", "--key", "/nonexistent-key", "--max-in-flight", "0"}, &out, &errOut)
	if code != 2 || !strings.Contains(errOut.String(), "--max-in-flight") {
		t.Fatalf("expected exit 2 naming --max-in-flight, got %d: %s", code, errOut.String())
	}
}

func TestPolicyTestRequiresResourceAndOperation(t *testing.T) {
	var out, errOut bytes.Buffer
	code := Execute(context.Background(), []string{"guardian-webhook", "policy", "test"}, &out, &errOut)
	if code != 2 {
		t.Fatalf("expected exit 2 (missing required flags), got %d: %s", code, errOut.String())
	}
}
