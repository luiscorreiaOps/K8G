package remediation

import (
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
	// BreakGlass/Reason are set only by BreakGlassSign, never by Sign --
	// BreakGlass marks that this approval was authenticated against the
	// policy's own SEPARATE BreakGlassPublicKey rather than its normal
	// ApproverPublicKey (ApproverKeyID still holds a hash of whichever
	// key actually signed, so it stays independently checkable), and
	// Reason is the mandatory, audited justification an emergency
	// approval must carry.
	BreakGlass bool   `json:"breakGlass,omitempty"`
	Reason     string `json:"reason,omitempty"`
	// AllowRollback is decided and signed together with the rest of this
	// Approval, before the apply it authorizes is ever attempted -- never
	// added after the fact. It is the one and only thing that can make
	// Execute's recovery path revert an apply whose outcome it could not
	// confirm and that it independently re-observed to have diverged from
	// both the expected and the prior state (see
	// engine.go's buildRollbackPatch); it has no effect on a confirmed or
	// cleanly-unapplied outcome, which never attempt a rollback regardless
	// of this flag.
	AllowRollback bool `json:"allowRollback,omitempty"`
}

func randomID() (string, error) {
	raw := make([]byte, 16)
	_, err := rand.Read(raw)
	return hex.EncodeToString(raw), err
}
func signedBytes(a Approval) []byte { a.Signature = ""; raw, _ := json.Marshal(a); return raw }

// sign is Sign/BreakGlassSign's shared core: authenticate key against
// trustedPublicKey (whichever of policy's two independent public keys the
// caller is using), then issue a short-lived, single-use, plan-and-
// policy-bound Approval. breakGlass/reason are only ever set by
// BreakGlassSign.
func sign(plan actionplan.Plan, policy Policy, key SigningKey, confirm string, now time.Time, trustedPublicKey string, breakGlass bool, reason string, allowRollback bool) (Approval, error) {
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
	if trustedPublicKey == "" || base64.StdEncoding.EncodeToString(pub) != trustedPublicKey {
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
	a = Approval{Version: "k8g-lab-approval-v1", PlanID: plan.ID, PolicyDigest: policy.Digest(), ApproverKeyID: domain.Hash(trustedPublicKey), IssuedAt: now.UTC(), ExpiresAt: expiry.UTC(), Nonce: nonce, BreakGlass: breakGlass, Reason: reason, AllowRollback: allowRollback}
	a.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(private, signedBytes(a)))
	return a, nil
}
func Sign(plan actionplan.Plan, policy Policy, key SigningKey, confirm string, now time.Time) (Approval, error) {
	return sign(plan, policy, key, confirm, now, policy.ApproverPublicKey, false, "", false)
}

// SignAllowRollback mirrors Sign exactly, except the issued Approval also
// pre-authorizes Execute's own recovery path to roll this specific plan
// back -- but only in the one case that path ever considers a rollback at
// all: an apply whose outcome could not be confirmed and that, once
// independently re-observed, turns out to have diverged from both the
// expected and the prior state (see engine.go's buildRollbackPatch). A
// confirmed-applied or cleanly-unapplied outcome never rolls back,
// regardless of this flag. There is deliberately no equivalent for
// BreakGlassSign: an emergency approval already bypasses the normal
// human-review channel, and compounding that with a standing rollback
// authorization would widen, not limit, its blast radius.
func SignAllowRollback(plan actionplan.Plan, policy Policy, key SigningKey, confirm string, now time.Time) (Approval, error) {
	return sign(plan, policy, key, confirm, now, policy.ApproverPublicKey, false, "", true)
}

// BreakGlassSign issues an Approval authenticated against the policy's
// own SEPARATE BreakGlassPublicKey instead of its normal ApproverPublicKey
// -- disabled entirely (an empty trustedPublicKey always fails `sign`'s
// own check) unless the policy was initialized with break-glass enabled.
// reason is mandatory (at least minBreakGlassReasonLength bytes): the
// entire mechanism exists to grant emergency access while staying
// authenticated, scope-limited (every other CheckPlan restriction still
// applies in full) and auditable, and an approval with no stated reason
// would defeat that last property outright.
func BreakGlassSign(plan actionplan.Plan, policy Policy, key SigningKey, confirm, reason string, now time.Time) (Approval, error) {
	if len(strings.TrimSpace(reason)) < minBreakGlassReasonLength {
		return Approval{}, errors.New("break-glass approval requires an explicit reason of at least " + strconv.Itoa(minBreakGlassReasonLength) + " characters")
	}
	return sign(plan, policy, key, confirm, now, policy.BreakGlassPublicKey, true, reason, false)
}
func VerifyApproval(plan actionplan.Plan, policy Policy, a Approval, now time.Time) error {
	if err := policy.CheckPlan(plan, now); err != nil {
		return err
	}
	trustedPublicKey := policy.ApproverPublicKey
	if a.BreakGlass {
		trustedPublicKey = policy.BreakGlassPublicKey
		if trustedPublicKey == "" || len(strings.TrimSpace(a.Reason)) < minBreakGlassReasonLength {
			return errors.New("break-glass approval rejected: disabled by policy or missing a sufficient reason")
		}
	} else if a.Reason != "" {
		return errors.New("an ordinary approval must not carry a break-glass reason")
	}
	if a.Version != "k8g-lab-approval-v1" || a.PlanID != plan.ID || a.PolicyDigest != policy.Digest() || a.ApproverKeyID != domain.Hash(trustedPublicKey) || !hexID(a.Nonce, 32) || a.IssuedAt.Before(plan.CreatedAt) || a.IssuedAt.After(now) || !now.Before(a.ExpiresAt) || !a.ExpiresAt.After(a.IssuedAt) || a.ExpiresAt.Sub(a.IssuedAt) > 2*time.Minute || a.ExpiresAt.After(plan.ExpiresAt) {
		return errors.New("approval binding or validity rejected")
	}
	public, _ := base64.StdEncoding.DecodeString(trustedPublicKey)
	sig, err := base64.StdEncoding.DecodeString(a.Signature)
	if err != nil || !ed25519.Verify(ed25519.PublicKey(public), signedBytes(a), sig) {
		return errors.New("approval signature rejected")
	}
	return nil
}
