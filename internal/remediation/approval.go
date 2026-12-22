package remediation

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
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
	// BreakGlass/Reason are set only by BreakGlassSign. BreakGlass means
	// the approval was verified against BreakGlassPublicKey instead of
	// ApproverPublicKey (ApproverKeyID still identifies the signing key);
	// Reason is the mandatory, audited justification.
	BreakGlass bool   `json:"breakGlass,omitempty"`
	Reason     string `json:"reason,omitempty"`
	// AllowRollback is signed with the rest of the approval, before the
	// apply. It only lets Execute's recovery path revert an unconfirmed
	// apply that re-observation shows diverged from both the expected and
	// the prior state (see buildRollbackPatch). It has no effect otherwise.
	AllowRollback bool `json:"allowRollback,omitempty"`
	// CoSignatures are further approvers' signatures over the same payload
	// as Signature (see signedBytes), added by Cosign when the policy
	// requires more than one approver.
	CoSignatures []CoSignature `json:"coSignatures,omitempty"`
}

// CoSignature is one additional approver's Ed25519 signature over the
// approval payload.
type CoSignature struct {
	ApproverKeyID string `json:"approverKeyID"`
	Signature     string `json:"signature"`
}

func randomID() (string, error) {
	raw := make([]byte, 16)
	_, err := rand.Read(raw)
	return hex.EncodeToString(raw), err
}

// signedBytes is the payload every signer of a, primary or co-signer, signs.
func signedBytes(a Approval) []byte {
	a.Signature = ""
	a.CoSignatures = nil
	raw, _ := json.Marshal(a)
	return raw
}

// staticSigner adapts an already constructed Signer to sign's lazy argument.
func staticSigner(s Signer) func() (Signer, error) {
	return func() (Signer, error) {
		if s == nil {
			return nil, errors.New("no approval signer configured")
		}
		return s, nil
	}
}

// sign checks the signer is trusted for the approval kind and issues a
// short-lived, single-use Approval bound to the plan and policy. signer is
// resolved only after the plan checks, so a bad plan is reported first.
func sign(ctx context.Context, plan actionplan.Plan, policy Policy, signer func() (Signer, error), confirm string, now time.Time, breakGlass bool, reason string, allowRollback bool) (Approval, error) {
	var a Approval
	if err := policy.CheckPlan(plan, now); err != nil {
		return a, err
	}
	if confirm != plan.ID {
		return a, errors.New("explicit confirmation must equal the exact plan ID")
	}
	s, err := signer()
	if err != nil {
		return a, err
	}
	public := s.PublicKey()
	trusted := public != "" && public == policy.BreakGlassPublicKey
	if !breakGlass {
		_, trusted = policy.approverKey(domain.Hash(public))
	}
	if !trusted {
		return a, errors.New("signer is not trusted by policy")
	}
	nonce, err := randomID()
	if err != nil {
		return a, err
	}
	expiry := now.Add(policy.approvalLifetime(breakGlass))
	if plan.ExpiresAt.Before(expiry) {
		expiry = plan.ExpiresAt
	}
	a = Approval{Version: "k8g-lab-approval-v1", PlanID: plan.ID, PolicyDigest: policy.Digest(), ApproverKeyID: domain.Hash(public), IssuedAt: now.UTC(), ExpiresAt: expiry.UTC(), Nonce: nonce, BreakGlass: breakGlass, Reason: reason, AllowRollback: allowRollback}
	if a.Signature, err = signWith(ctx, s, signedBytes(a)); err != nil {
		return Approval{}, err
	}
	return a, nil
}
func Sign(plan actionplan.Plan, policy Policy, key SigningKey, confirm string, now time.Time) (Approval, error) {
	return sign(context.Background(), plan, policy, key.Signer, confirm, now, false, "", false)
}

// SignAllowRollback is Sign plus AllowRollback (see Approval.AllowRollback).
// BreakGlassSign has no such variant: adding a standing rollback
// authorization to an emergency approval would widen its blast radius.
func SignAllowRollback(plan actionplan.Plan, policy Policy, key SigningKey, confirm string, now time.Time) (Approval, error) {
	return sign(context.Background(), plan, policy, key.Signer, confirm, now, false, "", true)
}

// SignWith is Sign (or SignAllowRollback) with any Signer, such as an
// external CommandSigner. The signer's key must be a trusted approver key.
func SignWith(ctx context.Context, plan actionplan.Plan, policy Policy, signer Signer, confirm string, now time.Time, allowRollback bool) (Approval, error) {
	return sign(ctx, plan, policy, staticSigner(signer), confirm, now, false, "", allowRollback)
}

// BreakGlassSign issues an Approval verified against the policy's separate
// BreakGlassPublicKey; it always fails unless break-glass was enabled at
// initialization. reason (at least minBreakGlassReasonLength bytes) is
// mandatory so emergency access stays auditable. All CheckPlan
// restrictions still apply, and under a quorum policy the approval still
// needs approver co-signatures unless BreakGlassBypassesQuorum is set.
func BreakGlassSign(plan actionplan.Plan, policy Policy, key SigningKey, confirm, reason string, now time.Time) (Approval, error) {
	return breakGlassSign(context.Background(), plan, policy, key.Signer, confirm, reason, now)
}

// BreakGlassSignWith is BreakGlassSign with any Signer.
func BreakGlassSignWith(ctx context.Context, plan actionplan.Plan, policy Policy, signer Signer, confirm, reason string, now time.Time) (Approval, error) {
	return breakGlassSign(ctx, plan, policy, staticSigner(signer), confirm, reason, now)
}

func breakGlassSign(ctx context.Context, plan actionplan.Plan, policy Policy, signer func() (Signer, error), confirm, reason string, now time.Time) (Approval, error) {
	if len(strings.TrimSpace(reason)) < minBreakGlassReasonLength {
		return Approval{}, errors.New("break-glass approval requires an explicit reason of at least " + strconv.Itoa(minBreakGlassReasonLength) + " characters")
	}
	return sign(ctx, plan, policy, signer, confirm, now, true, reason, false)
}

// Cosign adds signer's signature to a, which must still be valid for plan
// and policy and not yet carry the signatures the policy requires. The
// co-signer reviews the same plan (confirm must equal its ID) and signs the
// identical payload; it must be a trusted approver key that has not signed
// a yet. The returned copy shares nothing with a.
func Cosign(ctx context.Context, plan actionplan.Plan, policy Policy, a Approval, signer Signer, confirm string, now time.Time) (Approval, error) {
	if err := policy.CheckPlan(plan, now); err != nil {
		return Approval{}, err
	}
	if confirm != plan.ID {
		return Approval{}, errors.New("explicit confirmation must equal the exact plan ID")
	}
	if signer == nil {
		return Approval{}, errors.New("no approval signer configured")
	}
	if err := verifyApproval(plan, policy, a, now, true); err != nil {
		return Approval{}, err
	}
	if 1+len(a.CoSignatures) >= policy.requiredSignatures(a.BreakGlass) {
		return Approval{}, errors.New("approval already carries the " + strconv.Itoa(policy.requiredSignatures(a.BreakGlass)) + " signature(s) the policy requires")
	}
	id := domain.Hash(signer.PublicKey())
	if _, ok := policy.approverKey(id); !ok {
		return Approval{}, errors.New("co-signer is not a trusted approver key")
	}
	if id == a.ApproverKeyID {
		return Approval{}, errors.New("this approver has already signed the approval")
	}
	for _, c := range a.CoSignatures {
		if c.ApproverKeyID == id {
			return Approval{}, errors.New("this approver has already signed the approval")
		}
	}
	signature, err := signWith(ctx, signer, signedBytes(a))
	if err != nil {
		return Approval{}, err
	}
	out := a
	out.CoSignatures = append(append([]CoSignature(nil), a.CoSignatures...), CoSignature{ApproverKeyID: id, Signature: signature})
	return out, nil
}

// VerifyApproval accepts a only if it is bound to plan and policy, within
// its validity, and carries exactly the signatures the policy requires,
// each valid over the same payload and from a distinct trusted key.
func VerifyApproval(plan actionplan.Plan, policy Policy, a Approval, now time.Time) error {
	return verifyApproval(plan, policy, a, now, false)
}

// verifyApproval with partial accepts fewer co-signatures than required
// (Cosign builds on a partial approval) but still checks every one present.
func verifyApproval(plan actionplan.Plan, policy Policy, a Approval, now time.Time, partial bool) error {
	if err := policy.CheckPlan(plan, now); err != nil {
		return err
	}
	var primaryKey string
	if a.BreakGlass {
		primaryKey = policy.BreakGlassPublicKey
		if primaryKey == "" || len(strings.TrimSpace(a.Reason)) < minBreakGlassReasonLength {
			return errors.New("break-glass approval rejected: disabled by policy or missing a sufficient reason")
		}
		if a.ApproverKeyID != domain.Hash(primaryKey) {
			return errors.New("approval binding or validity rejected")
		}
	} else {
		if a.Reason != "" {
			return errors.New("an ordinary approval must not carry a break-glass reason")
		}
		var ok bool
		if primaryKey, ok = policy.approverKey(a.ApproverKeyID); !ok {
			return errors.New("approval binding or validity rejected")
		}
	}
	if a.Version != "k8g-lab-approval-v1" || a.PlanID != plan.ID || a.PolicyDigest != policy.Digest() || !hexID(a.Nonce, 32) || a.IssuedAt.Before(plan.CreatedAt) || a.IssuedAt.After(now) || !now.Before(a.ExpiresAt) || !a.ExpiresAt.After(a.IssuedAt) || a.ExpiresAt.Sub(a.IssuedAt) > policy.approvalLifetime(a.BreakGlass) || a.ExpiresAt.After(plan.ExpiresAt) {
		return errors.New("approval binding or validity rejected")
	}
	payload := signedBytes(a)
	if !validSignature(primaryKey, payload, a.Signature) {
		return errors.New("approval signature rejected")
	}
	required := policy.requiredSignatures(a.BreakGlass)
	if 1+len(a.CoSignatures) > required || (!partial && 1+len(a.CoSignatures) < required) {
		return errors.New("approval carries " + strconv.Itoa(1+len(a.CoSignatures)) + " signature(s); the policy requires exactly " + strconv.Itoa(required))
	}
	seen := map[string]bool{a.ApproverKeyID: true}
	for _, c := range a.CoSignatures {
		key, ok := policy.approverKey(c.ApproverKeyID)
		if !ok {
			return errors.New("co-signature from a key the policy does not trust rejected")
		}
		if seen[c.ApproverKeyID] {
			return errors.New("duplicate approver rejected: each signature must come from a distinct key")
		}
		seen[c.ApproverKeyID] = true
		if !validSignature(key, payload, c.Signature) {
			return errors.New("co-signature rejected")
		}
	}
	return nil
}

func validSignature(publicKey string, payload []byte, signature string) bool {
	public, err := base64.StdEncoding.DecodeString(publicKey)
	if err != nil || len(public) != ed25519.PublicKeySize {
		return false
	}
	sig, err := base64.StdEncoding.DecodeString(signature)
	return err == nil && ed25519.Verify(ed25519.PublicKey(public), payload, sig)
}

// ApproverKeyID is the key ID approvals and audit records use for a base64
// Ed25519 public key.
func ApproverKeyID(publicKey string) string { return domain.Hash(publicKey) }
