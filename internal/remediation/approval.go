package remediation

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/actionplan"
	"github.com/luiscorreiaOps/K8G/internal/domain"
)

type SigningKey struct {
	Seed string `json:"seed"`
}
type Approval struct {
	Version       string    `json:"version"`
	PlanID        string    `json:"planID"`
	PolicyDigest  string    `json:"policyDigest"`
	ApproverKeyID string    `json:"approverKeyID"`
	IssuedAt      time.Time `json:"issuedAt"`
	ExpiresAt     time.Time `json:"expiresAt"`
	Nonce         string    `json:"nonce"`
	Signature     string    `json:"signature"`
}

func randomID() (string, error) {
	raw := make([]byte, 16)
	_, err := rand.Read(raw)
	return hex.EncodeToString(raw), err
}
func signedBytes(a Approval) []byte { a.Signature = ""; raw, _ := json.Marshal(a); return raw }
func Sign(plan actionplan.Plan, policy Policy, key SigningKey, confirm string, now time.Time) (Approval, error) {
	var a Approval
	if err := policy.CheckPlan(plan, now); err != nil {
		return a, err
	}
	if confirm != plan.ID {
		return a, errors.New("explicit confirmation must equal the exact plan ID")
	}
	seed, err := base64.StdEncoding.DecodeString(key.Seed)
	if err != nil || len(seed) != ed25519.SeedSize {
		return a, errors.New("invalid approval signing key")
	}
	private := ed25519.NewKeyFromSeed(seed)
	pub := private.Public().(ed25519.PublicKey)
	if base64.StdEncoding.EncodeToString(pub) != policy.ApproverPublicKey {
		return a, errors.New("signer is not trusted by policy")
	}
	nonce, err := randomID()
	if err != nil {
		return a, err
	}
	expiry := now.Add(2 * time.Minute)
	if plan.ExpiresAt.Before(expiry) {
		expiry = plan.ExpiresAt
	}
	a = Approval{Version: "k8g-lab-approval-v1", PlanID: plan.ID, PolicyDigest: policy.Digest(), ApproverKeyID: domain.Hash(policy.ApproverPublicKey), IssuedAt: now.UTC(), ExpiresAt: expiry.UTC(), Nonce: nonce}
	a.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(private, signedBytes(a)))
	return a, nil
}
func VerifyApproval(plan actionplan.Plan, policy Policy, a Approval, now time.Time) error {
	if err := policy.CheckPlan(plan, now); err != nil {
		return err
	}
	if a.Version != "k8g-lab-approval-v1" || a.PlanID != plan.ID || a.PolicyDigest != policy.Digest() || a.ApproverKeyID != domain.Hash(policy.ApproverPublicKey) || !hexID(a.Nonce, 32) || a.IssuedAt.Before(plan.CreatedAt) || a.IssuedAt.After(now) || !now.Before(a.ExpiresAt) || !a.ExpiresAt.After(a.IssuedAt) || a.ExpiresAt.Sub(a.IssuedAt) > 2*time.Minute || a.ExpiresAt.After(plan.ExpiresAt) {
		return errors.New("approval binding or validity rejected")
	}
	public, _ := base64.StdEncoding.DecodeString(policy.ApproverPublicKey)
	sig, err := base64.StdEncoding.DecodeString(a.Signature)
	if err != nil || !ed25519.Verify(ed25519.PublicKey(public), signedBytes(a), sig) {
		return errors.New("approval signature rejected")
	}
	return nil
}
