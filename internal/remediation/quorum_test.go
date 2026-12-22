package remediation

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"
)

func newKey(t *testing.T) (Signer, string) {
	t.Helper()
	key, public, err := GenerateSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	s, err := key.Signer()
	if err != nil {
		t.Fatal(err)
	}
	return s, public
}

// quorumAuthority initializes an authority trusting three approver keys
// (the generated one plus b and c) with the given quorum.
func quorumAuthority(t *testing.T, required int, breakGlass, bypass bool) (p Policy, a, b, c, bg Signer, state *State) {
	t.Helper()
	b, pubB := newKey(t)
	c, pubC := newKey(t)
	keys := AuthorityKeys{CoApproverPublicKeys: []string{pubB, pubC}, RequiredApprovals: required, BreakGlassBypassesQuorum: bypass}
	if breakGlass {
		var pubBG string
		bg, pubBG = newKey(t)
		keys.BreakGlassPublicKey = pubBG
	}
	directory := filepath.Join(t.TempDir(), "authority")
	targets := []Target{{Kind: "Deployment", Name: testDeploymentName, TemplateDigest: strings.Repeat("b", 64), Operations: []string{"scale", "restart", "fix-probe"}, MinReplicas: 1, MaxReplicas: 9}}
	p, err := InitializeWithKeys(directory, strings.Repeat("a", 64), testNamespace, "k8g-lab-control-plane", targets, 0, 0, 0, false, keys)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = os.Stat(filepath.Join(directory, "breakglass-key.json")); !os.IsNotExist(err) {
		t.Fatal("an external break-glass key must not produce a local key file")
	}
	var key SigningKey
	if err = ReadPrivate(filepath.Join(directory, "approver-key.json"), &key); err != nil {
		t.Fatal(err)
	}
	if a, err = key.Signer(); err != nil {
		t.Fatal(err)
	}
	if state, err = OpenState(p); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { state.Close() })
	return p, a, b, c, bg, state
}

func TestQuorumOneKeepsSingleApproverBehaviour(t *testing.T) {
	p, a, b, _, _, _ := quorumAuthority(t, 0, false, false)
	plan := draft(t, p)
	now := time.Now().UTC()
	approval, err := SignWith(context.Background(), plan, p, a, plan.ID, now, false)
	if err != nil {
		t.Fatal(err)
	}
	if err = VerifyApproval(plan, p, approval, now); err != nil {
		t.Fatal(err)
	}
	if approval.ExpiresAt.Sub(approval.IssuedAt) != singleApprovalLifetime {
		t.Fatalf("a single-approver approval must keep the 2m lifetime, got %s", approval.ExpiresAt.Sub(approval.IssuedAt))
	}
	if _, err = Cosign(context.Background(), plan, p, approval, b, plan.ID, now); err == nil {
		t.Fatal("co-signing an approval that already has the required signature must fail")
	}
	// Any trusted approver may create the approval.
	byB, err := SignWith(context.Background(), plan, p, b, plan.ID, now, false)
	if err != nil {
		t.Fatal(err)
	}
	if err = VerifyApproval(plan, p, byB, now); err != nil {
		t.Fatal(err)
	}
}

func TestQuorumTwoAndThree(t *testing.T) {
	for _, required := range []int{2, 3} {
		t.Run(string(rune('0'+required)), func(t *testing.T) {
			p, a, b, c, _, _ := quorumAuthority(t, required, false, false)
			plan := draft(t, p)
			now := time.Now().UTC()
			approval, err := SignWith(context.Background(), plan, p, a, plan.ID, now, false)
			if err != nil {
				t.Fatal(err)
			}
			if !approval.ExpiresAt.Equal(plan.ExpiresAt) {
				t.Fatal("a quorum approval should stay valid until its plan expires, so co-signers have time to review")
			}
			for i, cosigner := range []Signer{b, c}[:required-1] {
				if VerifyApproval(plan, p, approval, now) == nil {
					t.Fatalf("approval with %d of %d signatures accepted", i+1, required)
				}
				if _, err = Cosign(context.Background(), plan, p, approval, cosigner, "not-the-plan", now); err == nil {
					t.Fatal("co-signing without the exact plan confirmation accepted")
				}
				if approval, err = Cosign(context.Background(), plan, p, approval, cosigner, plan.ID, now.Add(time.Second)); err != nil {
					t.Fatal(err)
				}
			}
			if err = VerifyApproval(plan, p, approval, now.Add(2*time.Second)); err != nil {
				t.Fatal(err)
			}
			if len(approval.CoSignatures) != required-1 {
				t.Fatalf("expected %d co-signatures, got %d", required-1, len(approval.CoSignatures))
			}
		})
	}
}

func TestQuorumRejections(t *testing.T) {
	p, a, b, c, _, _ := quorumAuthority(t, 2, false, false)
	plan := draft(t, p)
	now := time.Now().UTC()
	ctx := context.Background()
	partial, err := SignWith(ctx, plan, p, a, plan.ID, now, false)
	if err != nil {
		t.Fatal(err)
	}
	full, err := Cosign(ctx, plan, p, partial, b, plan.ID, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(partial.CoSignatures) != 0 {
		t.Fatal("Cosign must not modify its input approval")
	}
	if _, err = Cosign(ctx, plan, p, partial, a, plan.ID, now); err == nil || !strings.Contains(err.Error(), "already signed") {
		t.Fatalf("the creator co-signing its own approval must be rejected, got %v", err)
	}
	outsider, outsiderPub := newKey(t)
	if _, err = Cosign(ctx, plan, p, partial, outsider, plan.ID, now); err == nil || !strings.Contains(err.Error(), "not a trusted approver") {
		t.Fatalf("an untrusted co-signer must be rejected, got %v", err)
	}
	if _, err = SignWith(ctx, plan, p, outsider, plan.ID, now, false); err == nil {
		t.Fatal("an untrusted creator must be rejected")
	}
	if _, err = Cosign(ctx, plan, p, partial, b, plan.ID, partial.ExpiresAt); err == nil {
		t.Fatal("co-signing an expired approval must be rejected")
	}
	outsiderSig, err := signWith(ctx, outsider, signedBytes(partial))
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]func(Approval) Approval{
		"duplicate co-signer": func(x Approval) Approval {
			x.CoSignatures = []CoSignature{{ApproverKeyID: x.ApproverKeyID, Signature: x.Signature}}
			return x
		},
		"untrusted co-signer": func(x Approval) Approval {
			x.CoSignatures = []CoSignature{{ApproverKeyID: domain.Hash(outsiderPub), Signature: outsiderSig}}
			return x
		},
		"co-signature under another trusted id": func(x Approval) Approval {
			x.CoSignatures = []CoSignature{{ApproverKeyID: domain.Hash(c.PublicKey()), Signature: x.CoSignatures[0].Signature}}
			return x
		},
		"tampered payload": func(x Approval) Approval {
			x.AllowRollback = true
			return x
		},
		"tampered co-signature": func(x Approval) Approval {
			x.CoSignatures = []CoSignature{{ApproverKeyID: x.CoSignatures[0].ApproverKeyID, Signature: x.Signature}}
			return x
		},
		"too many signatures": func(x Approval) Approval {
			extra, _ := Cosign(ctx, plan, p, partial, c, plan.ID, now)
			x.CoSignatures = append(append([]CoSignature(nil), x.CoSignatures...), extra.CoSignatures...)
			return x
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			if err := VerifyApproval(plan, p, mutate(full), now); err == nil {
				t.Fatal("accepted")
			}
		})
	}
	if VerifyApproval(plan, p, full, full.ExpiresAt) == nil {
		t.Fatal("an expired quorum approval must be rejected")
	}
	// Approvals for a single-approver policy keep the 2m lifetime cap.
	single := p
	single.RequiredApprovals = 1
	stretched, err := SignWith(ctx, plan, single, a, plan.ID, now, false)
	if err != nil {
		t.Fatal(err)
	}
	stretched.ExpiresAt = stretched.IssuedAt.Add(3 * time.Minute)
	if VerifyApproval(plan, single, stretched, now) == nil {
		t.Fatal("a single-approver approval longer than 2m must be rejected")
	}
}

func TestQuorumReplayRejected(t *testing.T) {
	p, a, b, c, _, state := quorumAuthority(t, 2, false, false)
	plan := draft(t, p)
	now := time.Now().UTC()
	ctx := context.Background()
	partial, err := SignWith(ctx, plan, p, a, plan.ID, now, false)
	if err != nil {
		t.Fatal(err)
	}
	withB, err := Cosign(ctx, plan, p, partial, b, plan.ID, now)
	if err != nil {
		t.Fatal(err)
	}
	withC, err := Cosign(ctx, plan, p, partial, c, plan.ID, now)
	if err != nil {
		t.Fatal(err)
	}
	if err = state.Consume(withB); err != nil {
		t.Fatal(err)
	}
	if state.Consume(withB) == nil || state.Consume(withC) == nil {
		t.Fatal("the same approval with the same or a different co-signer set must be single-use")
	}
}

func TestBreakGlassUnderQuorum(t *testing.T) {
	ctx := context.Background()
	reason := "prod outage, on-call unreachable"
	t.Run("conservative default", func(t *testing.T) {
		p, a, b, _, bg, _ := quorumAuthority(t, 2, true, false)
		plan := draft(t, p)
		now := time.Now().UTC()
		approval, err := BreakGlassSignWith(ctx, plan, p, bg, plan.ID, reason, now)
		if err != nil {
			t.Fatal(err)
		}
		if VerifyApproval(plan, p, approval, now) == nil {
			t.Fatal("a lone break-glass signature must not satisfy a quorum unless the policy opts in")
		}
		if _, err = Cosign(ctx, plan, p, approval, bg, plan.ID, now); err == nil {
			t.Fatal("the break-glass key must not co-sign")
		}
		if approval, err = Cosign(ctx, plan, p, approval, b, plan.ID, now); err != nil {
			t.Fatal(err)
		}
		if err = VerifyApproval(plan, p, approval, now); err != nil {
			t.Fatal(err)
		}
		if _, err = BreakGlassSignWith(ctx, plan, p, a, plan.ID, reason, now); err == nil {
			t.Fatal("an approver key must not sign as break-glass")
		}
	})
	t.Run("explicit bypass", func(t *testing.T) {
		p, _, b, _, bg, _ := quorumAuthority(t, 2, true, true)
		plan := draft(t, p)
		now := time.Now().UTC()
		approval, err := BreakGlassSignWith(ctx, plan, p, bg, plan.ID, reason, now)
		if err != nil {
			t.Fatal(err)
		}
		if err = VerifyApproval(plan, p, approval, now); err != nil {
			t.Fatal(err)
		}
		if approval.ExpiresAt.Sub(approval.IssuedAt) != singleApprovalLifetime {
			t.Fatal("a bypassing break-glass approval is single-signature and keeps the 2m lifetime")
		}
		if _, err = Cosign(ctx, plan, p, approval, b, plan.ID, now); err == nil {
			t.Fatal("co-signing a bypassing break-glass approval must be rejected")
		}
	})
}

func TestQuorumPolicyValidation(t *testing.T) {
	base, _, _, _, _, _ := quorumAuthority(t, 2, true, false)
	_, extra := newKey(t)
	cases := map[string]func(*Policy){
		"quorum above key count":   func(p *Policy) { p.RequiredApprovals = 4 },
		"negative quorum":          func(p *Policy) { p.RequiredApprovals = -1 },
		"duplicate approver key":   func(p *Policy) { p.ApproverPublicKeys = []string{p.ApproverPublicKey} },
		"same key, other spelling": func(p *Policy) { p.ApproverPublicKeys = []string{respell(t, p.ApproverPublicKey)} },
		"invalid approver key":     func(p *Policy) { p.ApproverPublicKeys = []string{"bm90LWEta2V5"} },
		"break-glass is an approver": func(p *Policy) {
			p.ApproverPublicKeys = append([]string{p.BreakGlassPublicKey}, p.ApproverPublicKeys...)
		},
		"bypass without quorum":      func(p *Policy) { p.RequiredApprovals = 1; p.BreakGlassBypassesQuorum = true },
		"bypass without break-glass": func(p *Policy) { p.BreakGlassPublicKey = ""; p.BreakGlassBypassesQuorum = true },
		"too many approvers": func(p *Policy) {
			p.ApproverPublicKeys = append(p.ApproverPublicKeys, extra, extra, extra, extra, extra, extra, extra, extra)
		},
		"quorum with auto-remediation": func(p *Policy) {
			p.Targets = append([]Target{}, p.Targets...)
			p.Targets[0].AutoRemediate = []string{"restart"}
			p.AutoCooldown, p.AutoBudgetWindow, p.AutoBudgetMax = time.Minute, time.Hour, 1
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			p := base
			p.ApproverPublicKeys = append([]string(nil), base.ApproverPublicKeys...)
			mutate(&p)
			if p.ValidateIdentity() == nil {
				t.Fatal("accepted")
			}
		})
	}
	if err := base.ValidateIdentity(); err != nil {
		t.Fatal(err)
	}
}

// respell returns another base64 spelling of the same 32-byte key by
// setting the unused low bits of the last character.
func respell(t *testing.T, key string) string {
	t.Helper()
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	last := strings.IndexByte(alphabet, key[42])
	other := key[:42] + string(alphabet[last^1]) + key[43:]
	raw, err := base64.StdEncoding.DecodeString(other)
	original, _ := base64.StdEncoding.DecodeString(key)
	if err != nil || other == key || !bytes.Equal(raw, original) {
		t.Fatal("fixture: could not respell the key")
	}
	return other
}

func TestQuorumExecutionAuditListsEveryApprover(t *testing.T) {
	p, a, b, _, _, state := quorumAuthority(t, 2, false, false)
	d := deploymentFixture(t)
	p.Targets[0].TemplateDigest = domain.Hash(d.Spec.Template)
	plan := draftProbeFix(t, p)
	now := time.Now().UTC()
	approval, err := SignWith(context.Background(), plan, p, a, plan.ID, now, false)
	if err != nil {
		t.Fatal(err)
	}
	if approval, err = Cosign(context.Background(), plan, p, approval, b, plan.ID, now); err != nil {
		t.Fatal(err)
	}
	objects := []runtime.Object{d, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: testNamespace, Labels: map[string]string{"k8g.io/action-lab": "true", "pod-security.kubernetes.io/enforce": "restricted"}}}, &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "k8g-lab-control-plane", Labels: map[string]string{"kubernetes.io/hostname": "k8g-lab-control-plane"}}}}
	verifier := fake.NewSimpleClientset(objects...)
	executor := fake.NewSimpleClientset()
	identity(executor, executorIdentity(testNamespace))
	identity(verifier, verifierIdentity(testNamespace))
	var apply atomic.Int32
	executor.PrependReactor("patch", "deployments", func(action ktesting.Action) (bool, runtime.Object, error) {
		options := action.(interface{ GetPatchOptions() metav1.PatchOptions }).GetPatchOptions()
		after := d.DeepCopy()
		after.Spec.Template.Spec.Containers[0].LivenessProbe.FailureThreshold = 5
		after.Generation = 2
		after.ResourceVersion = "2"
		if len(options.DryRun) > 0 {
			return true, after, nil
		}
		apply.Add(1)
		after.Status = appsv1.DeploymentStatus{ObservedGeneration: 2, Replicas: 1, UpdatedReplicas: 1, ReadyReplicas: 1, AvailableReplicas: 1}
		if err := verifier.Tracker().Update(appsv1.SchemeGroupVersion.WithResource("deployments"), after.DeepCopy(), testNamespace); err != nil {
			t.Fatal(err)
		}
		return true, after, nil
	})
	reload := func() (Policy, error) { return p, nil }
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	clients := Clients{Executor: executor, Verifier: verifier, Cluster: p.Cluster}
	result, err := Execute(ctx, plan, p, approval, clients, state, reload, false)
	if err != nil || result.Status != "verified" || apply.Load() != 1 {
		t.Fatal(result, err)
	}
	want := []string{approval.ApproverKeyID, approval.CoSignatures[0].ApproverKeyID}
	if strings.Join(result.ApproverKeyIDs, ",") != strings.Join(want, ",") {
		t.Fatalf("result must list every approver key id, got %v want %v", result.ApproverKeyIDs, want)
	}
	entries, err := os.ReadDir(p.StateDirectory)
	if err != nil {
		t.Fatal(err)
	}
	records := 0
	for _, e := range entries {
		if !auditFilePattern.MatchString(e.Name()) {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(p.StateDirectory, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		var r Result
		if err = json.Unmarshal(raw, &r); err != nil {
			t.Fatal(err)
		}
		if strings.Join(r.ApproverKeyIDs, ",") != strings.Join(want, ",") {
			t.Fatalf("audit record %s does not list every approver: %v", e.Name(), r.ApproverKeyIDs)
		}
		records++
	}
	if records < 3 {
		t.Fatalf("expected intent, before-apply and result records, got %d", records)
	}
	replay, err := Execute(ctx, plan, p, approval, clients, state, reload, false)
	if err == nil || replay.Stage != "nonce" || apply.Load() != 1 {
		t.Fatalf("replaying a consumed quorum approval must be denied at the nonce stage, got %+v %v", replay, err)
	}
}

// The quorum goldens are real signatures: every one must verify over the
// shared payload with the policy's keys, and both files must decode
// strictly into the current types.
func TestQuorumGoldens(t *testing.T) {
	var p Policy
	var a Approval
	decodeStrict(t, "../../testdata/lab-policy-quorum.json", &p)
	decodeStrict(t, "../../testdata/lab-approval-quorum.json", &a)
	if err := p.ValidateIdentity(); err != nil {
		t.Fatal(err)
	}
	if a.PolicyDigest != p.Digest() || p.quorum() != 1+len(a.CoSignatures) {
		t.Fatal("quorum approval golden is not bound to the quorum policy golden")
	}
	primary, ok := p.approverKey(a.ApproverKeyID)
	if !ok || !validSignature(primary, signedBytes(a), a.Signature) {
		t.Fatal("primary golden signature does not verify")
	}
	for _, c := range a.CoSignatures {
		key, ok := p.approverKey(c.ApproverKeyID)
		if !ok || !validSignature(key, signedBytes(a), c.Signature) {
			t.Fatal("co-signature golden does not verify")
		}
	}
}

// Approvals and policies written before quorum support decode and keep
// their signed payload and digest.
func TestPreQuorumGoldensUnchanged(t *testing.T) {
	var a Approval
	decodeStrict(t, "../../testdata/lab-approval.json", &a)
	if bytes.Contains(signedBytes(a), []byte("coSignatures")) {
		t.Fatal("a single-signature payload must not mention co-signatures")
	}
	var p Policy
	decodeStrict(t, "../../testdata/lab-policy.json", &p)
	reencoded, _ := json.Marshal(p)
	for _, field := range []string{"approverPublicKeys", "requiredApprovals", "breakGlassBypassesQuorum"} {
		if bytes.Contains(reencoded, []byte(field)) {
			t.Fatalf("an existing policy must keep its digest: %s must be omitted when unset", field)
		}
	}
}

func decodeStrict(t *testing.T, path string, out any) {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err = dec.Decode(out); err != nil {
		t.Fatal(path, err)
	}
}
