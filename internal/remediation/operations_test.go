package remediation

import (
	"path/filepath"
	"testing"
	"time"
)

func TestRevokeInvalidatesOutstandingApprovalsEvenAfterReenable(t *testing.T) {
	p, key, _ := authority(t)
	plan := draft(t, p)
	now := time.Now().UTC()
	approval, err := Sign(plan, p, key, plan.ID, now)
	if err != nil {
		t.Fatal(err)
	}
	if err = VerifyApproval(plan, p, approval, now); err != nil {
		t.Fatalf("approval should verify before revocation: %v", err)
	}

	policyPath := filepath.Join(filepath.Dir(p.StateDirectory), "policy.json")

	revoked, err := Revoke(policyPath)
	if err != nil {
		t.Fatal(err)
	}
	if revoked.Enabled {
		t.Fatal("revoked policy still enabled")
	}
	if revoked.Revision == p.Revision {
		t.Fatal("revocation did not rotate policy revision")
	}
	if revoked.Digest() == p.Digest() {
		t.Fatal("revocation did not change policy digest")
	}
	if VerifyApproval(plan, revoked, approval, now) == nil {
		t.Fatal("approval verified against disabled revoked policy")
	}

	// Simulate an operator naively flipping enabled back to true without a
	// fresh Initialize: the revision must still differ from the one the
	// approval was signed against, so the old signature stays dead.
	reenabled := revoked
	reenabled.Enabled = true
	if err = reenabled.Validate(); err != nil {
		t.Fatal(err)
	}
	if reenabled.Digest() == p.Digest() {
		t.Fatal("re-enabling restored the original signed policy digest")
	}
	if VerifyApproval(plan, reenabled, approval, now) == nil {
		t.Fatal("approval revived merely by restoring enabled=true")
	}

	if err = WritePrivate(filepath.Join(filepath.Dir(policyPath), "policy-reenabled.json"), reenabled); err != nil {
		t.Fatal(err)
	}
}

func TestRevokeRejectsTamperedPolicyFile(t *testing.T) {
	p, _, _ := authority(t)
	broken := p
	broken.StateID = "not-hex-id"
	if err := WritePrivate(filepath.Join(filepath.Dir(p.StateDirectory), "broken.json"), broken); err != nil {
		t.Fatal(err)
	}
	if _, err := Revoke(filepath.Join(filepath.Dir(p.StateDirectory), "broken.json")); err == nil {
		t.Fatal("revoke accepted an invalid policy identity")
	}
}

func TestStatusReportsConsumedApprovalsAndLocks(t *testing.T) {
	p, key, s := authority(t)
	plan := draft(t, p)
	approval, err := Sign(plan, p, key, plan.ID, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	if err = s.Consume(approval); err != nil {
		t.Fatal(err)
	}
	release, err := s.Lock(p.Cluster, "Deployment", p.Namespace, p.Targets[0].Name)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	status, err := s.Status(p)
	if err != nil {
		t.Fatal(err)
	}
	if status.ConsumedApprovals != 1 {
		t.Fatalf("expected 1 consumed approval, got %d", status.ConsumedApprovals)
	}
	if status.ActiveLocks != 1 {
		t.Fatalf("expected 1 active lock, got %d", status.ActiveLocks)
	}
	if status.PolicyDigest != p.Digest() {
		t.Fatal("status policy digest mismatch")
	}
}
