package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/actionplan"
	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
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

func TestRemediateKeygenApproveAndCosign(t *testing.T) {
	dir := t.TempDir()
	run := func(args ...string) (int, string, string) {
		var out, errOut bytes.Buffer
		code := Execute(context.Background(), append([]string{"lab-remediate"}, args...), &out, &errOut)
		return code, out.String(), errOut.String()
	}
	coKeyPath := filepath.Join(dir, "co-approver.json")
	code, stdout, stderr := run("keygen", "--out", coKeyPath)
	if code != 0 {
		t.Fatal(code, stderr)
	}
	var generated map[string]string
	if err := json.Unmarshal([]byte(stdout), &generated); err != nil || generated["publicKey"] == "" || generated["keyID"] != remediation.ApproverKeyID(generated["publicKey"]) {
		t.Fatalf("unexpected keygen output %q: %v", stdout, err)
	}
	if strings.Contains(stdout, "seed") {
		t.Fatal("keygen must not print the private key")
	}
	authority := filepath.Join(dir, "authority")
	target := remediation.Target{Kind: "Deployment", Name: "demo", TemplateDigest: strings.Repeat("a", 64), Operations: []string{"restart"}}
	policy, err := remediation.InitializeWithKeys(authority, strings.Repeat("a", 64), "k8g-action-lab", "k8g-lab-control-plane", []remediation.Target{target}, 0, 0, 0, false, remediation.AuthorityKeys{CoApproverPublicKeys: []string{generated["publicKey"]}, RequiredApprovals: 2})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	ref := domain.ResourceRef{Cluster: policy.Cluster, APIVersion: "apps/v1", Kind: "Deployment", Namespace: policy.Namespace, Name: "demo", UID: "uid", ResourceVersion: "1"}
	bundle := domain.Bundle{SchemaVersion: domain.Version, Cluster: policy.Cluster, Namespace: policy.Namespace, CollectedAt: now.Add(-time.Second), Evidence: []domain.Evidence{evidence.New(domain.Observation{Ref: ref, Desired: 1}, now.Add(-time.Second))}, Coverage: []domain.Coverage{{Resource: "deployments", Namespace: policy.Namespace, Status: "complete"}}}
	plan, err := actionplan.BuildRestart(bundle, "Deployment", "demo", now)
	if err != nil {
		t.Fatal(err)
	}
	planPath := filepath.Join(dir, "plan.json")
	if err = actionplan.Save(planPath, plan, now); err != nil {
		t.Fatal(err)
	}
	policyPath := filepath.Join(authority, "policy.json")
	first, cosigned := filepath.Join(dir, "approval-1.json"), filepath.Join(dir, "approval-2.json")
	if code, _, stderr = run("approve", "--plan", planPath, "--policy", policyPath, "--key", filepath.Join(authority, "approver-key.json"), "--signer-config", filepath.Join(dir, "signer.json"), "--confirm-plan", plan.ID, "--out", first); code != 2 {
		t.Fatalf("--key with --signer-config must be a usage error, got %d %s", code, stderr)
	}
	if code, _, stderr = run("approve", "--plan", planPath, "--policy", policyPath, "--key", filepath.Join(authority, "approver-key.json"), "--confirm-plan", plan.ID, "--out", first); code != 0 {
		t.Fatal(code, stderr)
	}
	if code, _, stderr = run("cosign", "--plan", planPath, "--policy", policyPath, "--approval", first, "--key", coKeyPath, "--confirm-plan", plan.ID, "--out", cosigned); code != 0 {
		t.Fatal(code, stderr)
	}
	var approval remediation.Approval
	if err = remediation.ReadPrivate(cosigned, &approval); err != nil {
		t.Fatal(err)
	}
	if err = remediation.VerifyApproval(plan, policy, approval, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	if code, _, _ = run("cosign", "--plan", planPath, "--policy", policyPath, "--approval", cosigned, "--key", coKeyPath, "--confirm-plan", plan.ID, "--out", filepath.Join(dir, "approval-3.json")); code != 3 {
		t.Fatalf("a second signature by the same approver must be refused, got %d", code)
	}
}

// TestAutoRunRefusesARevokedPolicyBeforeTouchingTheCluster pins that
// auto-run on a revoked lab stops at the policy, not after connecting and
// reporting "no-action" as if the lab were live. The kubeconfigs point at
// nothing, so reaching the cluster would fail with a different error.
func TestAutoRunRefusesARevokedPolicyBeforeTouchingTheCluster(t *testing.T) {
	policyPath := remediationAuthorityFixture(t)
	dir := filepath.Dir(policyPath)
	var out, errOut bytes.Buffer
	if code := Execute(context.Background(), []string{"lab-remediate", "revoke", "--policy", policyPath}, &out, &errOut); code != 0 {
		t.Fatalf("revoke: exit %d: %s", code, errOut.String())
	}
	out.Reset()
	errOut.Reset()
	missing := filepath.Join(dir, "absent.kubeconfig")
	code := Execute(context.Background(), []string{"lab-remediate", "auto-run", "--policy", policyPath, "--key", filepath.Join(dir, "approver-key.json"), "--executor-kubeconfig", missing, "--verifier-kubeconfig", missing, "--kind", "Deployment", "--name", "demo"}, &out, &errOut)
	if code != 4 || !strings.Contains(errOut.String(), "laboratory policy is disabled") {
		t.Fatalf("auto-run on a revoked policy: exit %d, stderr %q; want exit 4 and the disabled policy named", code, errOut.String())
	}
}
