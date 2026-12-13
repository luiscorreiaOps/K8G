package remediation

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/actionplan"
	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/fake"
)

// healthyAutoVerifier is a fake verifier clientset carrying just enough --
// the target Deployment, with no Services at all -- for AutoApprove's
// pre-check (targetPodLabels + checkDependentServices) to pass trivially.
func healthyAutoVerifier(t *testing.T) kubernetes.Interface {
	t.Helper()
	return fake.NewSimpleClientset(deploymentFixture(t))
}

// autoAuthority mirrors authority() in approval_test.go but opts
// testDeploymentName's "restart" operation into AutoRemediate, bounded by
// the given cooldown/budget.
func autoAuthority(t *testing.T, cooldown, budgetWindow time.Duration, budgetMax int) (Policy, SigningKey, *State) {
	t.Helper()
	directory := filepath.Join(t.TempDir(), "authority")
	targets := []Target{{Kind: "Deployment", Name: testDeploymentName, TemplateDigest: strings.Repeat("b", 64), Operations: []string{"scale", "restart"}, AutoRemediate: []string{"restart"}, MinReplicas: 1, MaxReplicas: 9}}
	p, err := Initialize(directory, strings.Repeat("a", 64), testNamespace, "k8g-lab-control-plane", targets, cooldown, budgetWindow, budgetMax, false)
	if err != nil {
		t.Fatal(err)
	}
	var key SigningKey
	if err = ReadPrivate(filepath.Join(directory, "approver-key.json"), &key); err != nil {
		t.Fatal(err)
	}
	s, err := OpenState(p)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return p, key, s
}

func TestTargetValidateRejectsAutoRemediateOutsideOperations(t *testing.T) {
	t.Helper()
	target := Target{Kind: "Deployment", Name: "x", TemplateDigest: strings.Repeat("b", 64), Operations: []string{"restart"}, AutoRemediate: []string{"scale"}}
	if err := target.validate(); err == nil {
		t.Fatal("expected autoRemediate outside the target's own Operations to be rejected")
	}
}

func TestTargetValidateRejectsDuplicateAutoRemediate(t *testing.T) {
	target := Target{Kind: "Deployment", Name: "x", TemplateDigest: strings.Repeat("b", 64), Operations: []string{"restart"}, AutoRemediate: []string{"restart", "restart"}}
	if err := target.validate(); err == nil {
		t.Fatal("expected a duplicated autoRemediate entry to be rejected")
	}
}

func TestPolicyValidateRequiresBoundedAutoCooldownBudget(t *testing.T) {
	base := Policy{Version: PolicyVersion, Revision: strings.Repeat("c", 32), Enabled: true, Cluster: strings.Repeat("a", 64), Namespace: testNamespace, Node: "k8g-lab-control-plane", StateID: strings.Repeat("d", 32), StateDirectory: "/tmp/x", ApproverPublicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", Targets: []Target{{Kind: "Deployment", Name: "x", TemplateDigest: strings.Repeat("b", 64), Operations: []string{"restart"}, AutoRemediate: []string{"restart"}}}}
	for _, mode := range []string{"zero", "cooldown-too-short", "window-too-long", "budget-too-high", "budget-zero"} {
		t.Run(mode, func(t *testing.T) {
			p := base
			switch mode {
			case "zero":
				// No cooldown/budget at all despite an autoRemediate target.
			case "cooldown-too-short":
				p.AutoCooldown, p.AutoBudgetWindow, p.AutoBudgetMax = time.Second, time.Hour, 5
			case "window-too-long":
				p.AutoCooldown, p.AutoBudgetWindow, p.AutoBudgetMax = time.Minute, 30*24*time.Hour, 5
			case "budget-too-high":
				p.AutoCooldown, p.AutoBudgetWindow, p.AutoBudgetMax = time.Minute, time.Hour, 1000
			case "budget-zero":
				p.AutoCooldown, p.AutoBudgetWindow, p.AutoBudgetMax = time.Minute, time.Hour, 0
			}
			if err := p.ValidateIdentity(); err == nil {
				t.Fatal("expected an invalid auto-remediation bound to be rejected")
			}
		})
	}
	// A policy with NO autoRemediate target must not carry any bound either.
	noAuto := base
	noAuto.Targets = []Target{{Kind: "Deployment", Name: "x", TemplateDigest: strings.Repeat("b", 64), Operations: []string{"restart"}}}
	noAuto.AutoCooldown, noAuto.AutoBudgetWindow, noAuto.AutoBudgetMax = time.Minute, time.Hour, 5
	if err := noAuto.ValidateIdentity(); err == nil {
		t.Fatal("expected automatic-remediation bounds with no autoRemediate target to be rejected")
	}
}

func TestAutoApproveSignsWithinCooldownAndBudget(t *testing.T) {
	p, key, state := autoAuthority(t, time.Minute, time.Hour, 2)
	plan := draftRestart(t, p)
	now := time.Now().UTC()
	approval, err := AutoApprove(context.Background(), plan, p, key, state, healthyAutoVerifier(t), nil, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyApproval(plan, p, approval, now); err != nil {
		t.Fatal(err)
	}
}

func TestAutoApproveRejectsOperationNotOptedIn(t *testing.T) {
	p, key, state := autoAuthority(t, time.Minute, time.Hour, 2)
	plan := draft(t, p) // "scale-up" -- allowed by the target's Operations, but not its AutoRemediate
	if _, err := AutoApprove(context.Background(), plan, p, key, state, healthyAutoVerifier(t), nil, time.Now().UTC()); err == nil {
		t.Fatal("expected an operation outside the target's own AutoRemediate to be rejected")
	}
}

func TestAutoApproveRejectsWithoutAVerifier(t *testing.T) {
	p, key, state := autoAuthority(t, time.Minute, time.Hour, 2)
	plan := draftRestart(t, p)
	if _, err := AutoApprove(context.Background(), plan, p, key, state, nil, nil, time.Now().UTC()); err == nil {
		t.Fatal("expected automatic remediation with no verifier client to be rejected")
	}
}

func TestAutoApproveRejectsWhenADependentServiceHasNoReadyEndpoint(t *testing.T) {
	p, key, state := autoAuthority(t, time.Minute, time.Hour, 2)
	plan := draftRestart(t, p)
	d := deploymentFixture(t)
	svc := &corev1.Service{ObjectMeta: metav1.ObjectMeta{Name: "scale-demo", Namespace: testNamespace}, Spec: corev1.ServiceSpec{Selector: d.Spec.Template.Labels}}
	verifier := fake.NewSimpleClientset(d, svc)
	if _, err := AutoApprove(context.Background(), plan, p, key, state, verifier, nil, time.Now().UTC()); err == nil {
		t.Fatal("expected a dependent service with no ready endpoint to refuse automatic remediation")
	}
}

func TestAutoApproveRejectsWhenADeclaredSLOIsAlreadyFailing(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "authority")
	targets := []Target{{Kind: "Deployment", Name: testDeploymentName, TemplateDigest: strings.Repeat("b", 64), Operations: []string{"restart"}, AutoRemediate: []string{"restart"}, SLOs: []SLO{{Name: "availability", Query: "up", Compare: "gte", Threshold: 1}}}}
	p, err := Initialize(directory, strings.Repeat("a", 64), testNamespace, "k8g-lab-control-plane", targets, time.Minute, time.Hour, 2, false)
	if err != nil {
		t.Fatal(err)
	}
	var key SigningKey
	if err = ReadPrivate(filepath.Join(directory, "approver-key.json"), &key); err != nil {
		t.Fatal(err)
	}
	state, err := OpenState(p)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { state.Close() })
	plan := draftRestart(t, p)
	metrics := &fakeSLOQuerier{result: scalarResult(0)}
	if _, err := AutoApprove(context.Background(), plan, p, key, state, healthyAutoVerifier(t), metrics, time.Now().UTC()); err == nil {
		t.Fatal("expected an already-failing declared SLO to refuse automatic remediation")
	}
}

// draftRestartAt is draftRestart with an explicit, caller-chosen "now" --
// AutoApprove's own cooldown/budget tests simulate time passing between
// separate automatic attempts, each of which (exactly as a real
// unattended caller would) re-drafts its OWN fresh plan against that
// moment's own evidence, rather than reusing one Plan object across a
// time-shifted "now" (a real plan's own actionplan.Lifetime -- 5 minutes --
// would otherwise make a later, time-shifted call see it as expired).
func draftRestartAt(t *testing.T, p Policy, now time.Time) actionplan.Plan {
	t.Helper()
	name := p.Targets[0].Name
	ref := domain.ResourceRef{Cluster: p.Cluster, APIVersion: "apps/v1", Kind: "Deployment", Namespace: p.Namespace, Name: name, UID: "uid", ResourceVersion: "1"}
	b := domain.Bundle{SchemaVersion: domain.Version, Cluster: p.Cluster, Namespace: p.Namespace, CollectedAt: now.Add(-time.Second), Evidence: []domain.Evidence{evidence.New(domain.Observation{Ref: ref, Desired: 1}, now.Add(-time.Second))}, Coverage: []domain.Coverage{{Resource: "deployments", Namespace: p.Namespace, Status: "complete"}}}
	plan, err := actionplan.BuildRestart(b, "Deployment", name, now)
	if err != nil {
		t.Fatal(err)
	}
	return plan
}

func TestAutoApproveEnforcesCooldown(t *testing.T) {
	p, key, state := autoAuthority(t, time.Hour, 24*time.Hour, 10)
	verifier := healthyAutoVerifier(t)
	now := time.Now().UTC()
	if _, err := AutoApprove(context.Background(), draftRestartAt(t, p, now), p, key, state, verifier, nil, now); err != nil {
		t.Fatal(err)
	}
	// A second attempt moments later, well inside the one-hour cooldown,
	// must be rejected even though the budget has ample room left.
	soon := now.Add(time.Second)
	if _, err := AutoApprove(context.Background(), draftRestartAt(t, p, soon), p, key, state, verifier, nil, soon); err == nil {
		t.Fatal("expected a second automatic attempt inside the cooldown to be rejected")
	}
	// Past the cooldown, it is permitted again.
	later := now.Add(time.Hour + time.Second)
	if _, err := AutoApprove(context.Background(), draftRestartAt(t, p, later), p, key, state, verifier, nil, later); err != nil {
		t.Fatal(err)
	}
}

func TestAutoApproveEnforcesBudget(t *testing.T) {
	p, key, state := autoAuthority(t, time.Minute, time.Hour, 2)
	verifier := healthyAutoVerifier(t)
	now := time.Now().UTC()
	if _, err := AutoApprove(context.Background(), draftRestartAt(t, p, now), p, key, state, verifier, nil, now); err != nil {
		t.Fatal(err)
	}
	second := now.Add(2 * time.Minute)
	if _, err := AutoApprove(context.Background(), draftRestartAt(t, p, second), p, key, state, verifier, nil, second); err != nil {
		t.Fatal(err)
	}
	// A third attempt within the same budget window, past the cooldown
	// both prior attempts have long since cleared, must still be rejected
	// once the window's own budget is exhausted.
	third := now.Add(4 * time.Minute)
	if _, err := AutoApprove(context.Background(), draftRestartAt(t, p, third), p, key, state, verifier, nil, third); err == nil {
		t.Fatal("expected a third automatic attempt to exceed the budget and be rejected")
	}
}
