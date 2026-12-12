package remediation

import (
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// breakGlassAuthority mirrors authority() but with break-glass enabled,
// returning the normal approver key AND the separate break-glass key.
func breakGlassAuthority(t *testing.T) (Policy, SigningKey, SigningKey) {
	t.Helper()
	directory := filepath.Join(t.TempDir(), "authority")
	targets := []Target{{Kind: "Deployment", Name: testDeploymentName, TemplateDigest: strings.Repeat("b", 64), Operations: []string{"scale", "restart"}, MinReplicas: 1, MaxReplicas: 9}}
	p, err := Initialize(directory, strings.Repeat("a", 64), testNamespace, "k8g-lab-control-plane", targets, 0, 0, 0, true)
	if err != nil {
		t.Fatal(err)
	}
	var key, bgKey SigningKey
	if err = ReadPrivate(filepath.Join(directory, "approver-key.json"), &key); err != nil {
		t.Fatal(err)
	}
	if err = ReadPrivate(filepath.Join(directory, "breakglass-key.json"), &bgKey); err != nil {
		t.Fatal(err)
	}
	return p, key, bgKey
}

func TestBreakGlassSignAndVerify(t *testing.T) {
	p, _, bgKey := breakGlassAuthority(t)
	plan := draftRestart(t, p)
	now := time.Now().UTC()
	a, err := BreakGlassSign(plan, p, bgKey, plan.ID, "prod outage, on-call unreachable", now)
	if err != nil {
		t.Fatal(err)
	}
	if !a.BreakGlass || a.Reason == "" {
		t.Fatalf("expected a break-glass approval to carry BreakGlass/Reason, got %+v", a)
	}
	if err = VerifyApproval(plan, p, a, now); err != nil {
		t.Fatal(err)
	}
}

func TestBreakGlassSignRejectsShortReason(t *testing.T) {
	p, _, bgKey := breakGlassAuthority(t)
	plan := draftRestart(t, p)
	now := time.Now().UTC()
	if _, err := BreakGlassSign(plan, p, bgKey, plan.ID, "too short", now); err == nil {
		t.Fatal("expected a too-short reason to be rejected")
	}
}

func TestBreakGlassSignRejectsWhenPolicyHasNoBreakGlassKey(t *testing.T) {
	p, _, _ := authority(t) // break-glass NOT enabled for this authority
	plan := draft(t, p)
	// No break-glass key was ever generated for this policy -- construct
	// an arbitrary signing key and confirm it is never trusted, since
	// policy.BreakGlassPublicKey is empty.
	_, _, bgKey := breakGlassAuthority(t)
	if _, err := BreakGlassSign(plan, p, bgKey, plan.ID, "a perfectly good, long-enough reason", time.Now().UTC()); err == nil {
		t.Fatal("expected break-glass to be rejected when the policy has no BreakGlassPublicKey at all")
	}
}

func TestBreakGlassSignRejectsTheNormalApproverKey(t *testing.T) {
	p, key, _ := breakGlassAuthority(t)
	plan := draftRestart(t, p)
	// The ordinary approver key must never be accepted for a break-glass
	// approval, even on a policy that does have break-glass enabled --
	// the two credentials are deliberately independent.
	if _, err := BreakGlassSign(plan, p, key, plan.ID, "a perfectly good, long-enough reason", time.Now().UTC()); err == nil {
		t.Fatal("expected the normal approver key to be rejected for a break-glass approval")
	}
}

func TestVerifyApprovalRejectsAnOrdinaryApprovalCarryingAReason(t *testing.T) {
	p, key, _ := breakGlassAuthority(t)
	plan := draftRestart(t, p)
	now := time.Now().UTC()
	a, err := Sign(plan, p, key, plan.ID, now)
	if err != nil {
		t.Fatal(err)
	}
	// Tamper: attach a reason to an otherwise-ordinary approval without
	// setting BreakGlass -- VerifyApproval must still reject it rather
	// than silently accepting an ambiguous mixed state.
	a.Reason = "trying to sneak a reason into an ordinary approval"
	if VerifyApproval(plan, p, a, now) == nil {
		t.Fatal("expected an ordinary approval carrying a reason to be rejected")
	}
}

func TestVerifyApprovalRejectsBreakGlassFlagOnAnOrdinarySignature(t *testing.T) {
	p, key, _ := breakGlassAuthority(t)
	plan := draftRestart(t, p)
	now := time.Now().UTC()
	a, err := Sign(plan, p, key, plan.ID, now)
	if err != nil {
		t.Fatal(err)
	}
	// Tamper: flip BreakGlass true and forge a reason on an approval
	// actually signed by the NORMAL approver key -- VerifyApproval must
	// check the signature against BreakGlassPublicKey once BreakGlass is
	// set, so this forged combination fails signature verification
	// rather than being accepted as a legitimate emergency approval.
	a.BreakGlass = true
	a.Reason = "forged break-glass flag on a normal signature"
	if VerifyApproval(plan, p, a, now) == nil {
		t.Fatal("expected a forged BreakGlass flag on an ordinary signature to be rejected")
	}
}
