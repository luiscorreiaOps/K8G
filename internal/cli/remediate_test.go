package cli

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/luiscorreiaOps/K8G/internal/remediation"
)

func remediationAuthorityFixture(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "authority")
	target := remediation.Target{Kind: "Deployment", Name: "demo", TemplateDigest: strings.Repeat("a", 64), Operations: []string{"restart"}}
	if _, err := remediation.Initialize(dir, strings.Repeat("a", 64), "k8g-action-lab", "k8g-lab-control-plane", []remediation.Target{target}, 0, 0, 0, false); err != nil {
		t.Fatal(err)
	}
	return filepath.Join(dir, "policy.json")
}

func TestRemediateSuspendRequiresAReason(t *testing.T) {
	policyPath := remediationAuthorityFixture(t)
	var out, errOut bytes.Buffer
	code := Execute(context.Background(), []string{"lab-remediate", "suspend", "--policy", policyPath, "--identity", "agent-a"}, &out, &errOut)
	if code != 2 {
		t.Fatalf("expected exit 2 without --reason, got %d: %s", code, errOut.String())
	}
}

func TestRemediateSuspendResumeSuspendedRoundTrip(t *testing.T) {
	policyPath := remediationAuthorityFixture(t)
	var out, errOut bytes.Buffer

	if code := Execute(context.Background(), []string{"lab-remediate", "suspended", "--policy", policyPath, "--identity", "agent-a"}, &out, &errOut); code != 0 {
		t.Fatalf("expected exit 0 before any suspension, got %d: %s", code, errOut.String())
	}
	if !strings.Contains(out.String(), `"suspended":false`) {
		t.Fatalf("expected a never-suspended identity to report suspended:false, got %s", out.String())
	}

	out.Reset()
	if code := Execute(context.Background(), []string{"lab-remediate", "suspend", "--policy", policyPath, "--identity", "agent-a", "--reason", "burst of attempts without progress"}, &out, &errOut); code != 0 {
		t.Fatalf("expected exit 0 on suspend, got %d: %s", code, errOut.String())
	}

	out.Reset()
	if code := Execute(context.Background(), []string{"lab-remediate", "suspended", "--policy", policyPath, "--identity", "agent-a"}, &out, &errOut); code != 0 {
		t.Fatalf("expected exit 0 after suspension, got %d: %s", code, errOut.String())
	}
	if !strings.Contains(out.String(), `"suspended":true`) {
		t.Fatalf("expected agent-a to report suspended:true, got %s", out.String())
	}

	// A different identity must be unaffected by agent-a's suspension.
	out.Reset()
	if code := Execute(context.Background(), []string{"lab-remediate", "suspended", "--policy", policyPath, "--identity", "agent-b"}, &out, &errOut); code != 0 {
		t.Fatalf("expected exit 0 for an unrelated identity, got %d: %s", code, errOut.String())
	}
	if !strings.Contains(out.String(), `"suspended":false`) {
		t.Fatalf("expected agent-b to be unaffected by agent-a's suspension, got %s", out.String())
	}

	out.Reset()
	if code := Execute(context.Background(), []string{"lab-remediate", "resume", "--policy", policyPath, "--identity", "agent-a"}, &out, &errOut); code != 0 {
		t.Fatalf("expected exit 0 on resume, got %d: %s", code, errOut.String())
	}

	out.Reset()
	if code := Execute(context.Background(), []string{"lab-remediate", "suspended", "--policy", policyPath, "--identity", "agent-a"}, &out, &errOut); code != 0 {
		t.Fatalf("expected exit 0 after resume, got %d: %s", code, errOut.String())
	}
	if !strings.Contains(out.String(), `"suspended":false`) {
		t.Fatalf("expected agent-a to report suspended:false after resume, got %s", out.String())
	}
}

func TestLabRemediateInitRejectsMalformedSLOBeforeTouchingTheCluster(t *testing.T) {
	for _, tc := range []struct {
		name string
		slo  string
	}{
		{"wrong field count", "Deployment/demo:only-two-fields"},
		{"non-numeric threshold", "Deployment/demo:availability:gte:notanumber:up"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out, errOut bytes.Buffer
			code := Execute(context.Background(), []string{
				"lab-remediate", "init",
				"--enable-lab", "--directory", filepath.Join(t.TempDir(), "authority"),
				"--namespace", "k8g-action-lab",
				"--executor-kubeconfig", "/nonexistent-executor",
				"--verifier-kubeconfig", "/nonexistent-verifier",
				"--target", "Deployment/demo:restart",
				"--slo", tc.slo,
			}, &out, &errOut)
			if code != 2 {
				t.Fatalf("expected exit 2 for malformed --slo %q, got %d: %s", tc.slo, code, errOut.String())
			}
		})
	}
}

func TestRemediateResumeOfNeverSuspendedIdentityIsNotAnError(t *testing.T) {
	policyPath := remediationAuthorityFixture(t)
	var out, errOut bytes.Buffer
	if code := Execute(context.Background(), []string{"lab-remediate", "resume", "--policy", policyPath, "--identity", "never-suspended"}, &out, &errOut); code != 0 {
		t.Fatalf("expected exit 0, got %d: %s", code, errOut.String())
	}
}

func TestAuditSinkFlagsMustBeSetTogether(t *testing.T) {
	if sink, err := auditSink("", ""); err != nil || sink != nil {
		t.Fatalf("no flags means no sink: %v", err)
	}
	if _, err := auditSink("https://audit.example.com/in", ""); err == nil {
		t.Fatal("a URL without a secret file must be rejected")
	}
	secret := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(secret, []byte("0123456789abcdef\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := auditSink("http://audit.example.com/in", secret); err == nil {
		t.Fatal("plain http to a remote host must be rejected")
	}
	if sink, err := auditSink("https://audit.example.com/in", secret); err != nil || sink == nil {
		t.Fatalf("a valid pair must build a sink: %v", err)
	}
}
