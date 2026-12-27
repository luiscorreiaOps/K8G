package remediation

import (
	"context"
	"errors"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/actionplan"
	"github.com/luiscorreiaOps/K8G/internal/domain"
	appsv1 "k8s.io/api/apps/v1"
	authenticationv1 "k8s.io/api/authentication/v1"
	autoscalingv2 "k8s.io/api/autoscaling/v2"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	policyv1 "k8s.io/api/policy/v1"
	apiresource "k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"
	"sigs.k8s.io/yaml"
)

func deploymentFixture(t *testing.T) *appsv1.Deployment {
	t.Helper()
	raw, err := os.ReadFile("../../examples/lab/remediation.yaml")
	if err != nil {
		t.Fatal(err)
	}
	d := &appsv1.Deployment{}
	for _, doc := range strings.Split(string(raw), "\n---\n") {
		if strings.Contains(doc, "kind: Deployment\n") {
			if err := yaml.Unmarshal([]byte(doc), d); err != nil {
				t.Fatal(err)
			}
		}
	}
	d.UID = "uid"
	d.ResourceVersion = "1"
	d.Generation = 1
	d.Status = appsv1.DeploymentStatus{ObservedGeneration: 1, Replicas: 1, UpdatedReplicas: 1, ReadyReplicas: 1, AvailableReplicas: 1}
	if err := SafeTemplate(d.Spec.Template); err != nil {
		t.Fatal(err)
	}
	return d
}
func identity(client *fake.Clientset, username string) {
	client.PrependReactor("create", "selfsubjectreviews", func(ktesting.Action) (bool, runtime.Object, error) {
		return true, &authenticationv1.SelfSubjectReview{Status: authenticationv1.SelfSubjectReviewStatus{UserInfo: authenticationv1.UserInfo{Username: username}}}, nil
	})
}

func TestExecutionStateMachine(t *testing.T) {
	for _, mode := range []string{"success", "dry-run-only", "wrong-identity", "changed-uid", "changed-version", "unhealthy", "hpa", "quota", "limits", "denied-list", "dry-run-denied", "dry-run-extra-change", "policy-changed", "apply-unknown", "verify-recreated", "verify-timeout", "revoked-after-apply", "audit-unavailable"} {
		t.Run(mode, func(t *testing.T) {
			p, key, state := authority(t)
			d := deploymentFixture(t)
			p.Targets[0].TemplateDigest = domain.Hash(d.Spec.Template)
			plan := draft(t, p)
			approval, err := Sign(plan, p, key, plan.ID, time.Now().UTC())
			if err != nil {
				t.Fatal(err)
			}
			switch mode {
			case "changed-uid":
				d.UID = "replacement"
			case "changed-version":
				d.ResourceVersion = "2"
			case "unhealthy":
				d.Status.AvailableReplicas = 0
			}
			objects := []runtime.Object{d, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: testNamespace, Labels: map[string]string{"k8g.io/action-lab": "true", "pod-security.kubernetes.io/enforce": "restricted"}}}, &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "k8g-lab-control-plane", Labels: map[string]string{"kubernetes.io/hostname": "k8g-lab-control-plane"}}}}
			meta := metav1.ObjectMeta{Name: "deny", Namespace: testNamespace}
			switch mode {
			case "hpa":
				objects = append(objects, &autoscalingv2.HorizontalPodAutoscaler{ObjectMeta: meta})
			case "quota":
				// The fixture requests cpu:10m; Used 10m plus the
				// projected +10m exceeds a Hard of 10m.
				objects = append(objects, &corev1.ResourceQuota{ObjectMeta: meta, Status: corev1.ResourceQuotaStatus{
					Hard: corev1.ResourceList{corev1.ResourceRequestsCPU: apiresource.MustParse("10m")},
					Used: corev1.ResourceList{corev1.ResourceRequestsCPU: apiresource.MustParse("10m")},
				}})
			case "limits":
				// The fixture requests cpu:10m, below this Min of 50m.
				objects = append(objects, &corev1.LimitRange{ObjectMeta: meta, Spec: corev1.LimitRangeSpec{Limits: []corev1.LimitRangeItem{{
					Type: corev1.LimitTypeContainer,
					Min:  corev1.ResourceList{corev1.ResourceCPU: apiresource.MustParse("50m")},
				}}}})
			}
			verifier := fake.NewSimpleClientset(objects...)
			executor := fake.NewSimpleClientset()
			actor := executorIdentity(testNamespace)
			if mode == "wrong-identity" {
				actor = "system:admin"
			}
			identity(executor, actor)
			identity(verifier, verifierIdentity(testNamespace))
			if mode == "denied-list" {
				verifier.PrependReactor("list", "resourcequotas", func(ktesting.Action) (bool, runtime.Object, error) { return true, nil, errors.New("forbidden") })
			}
			var dry, apply atomic.Int32
			executor.PrependReactor("patch", "deployments", func(action ktesting.Action) (bool, runtime.Object, error) {
				options := action.(interface{ GetPatchOptions() metav1.PatchOptions }).GetPatchOptions()
				after := d.DeepCopy()
				replicas := int32(2)
				after.Spec.Replicas = &replicas
				after.Generation = 2
				after.ResourceVersion = "2"
				if len(options.DryRun) > 0 {
					dry.Add(1)
					if mode == "dry-run-denied" {
						return true, nil, errors.New("admission denied")
					}
					if mode == "dry-run-extra-change" {
						after.Labels["unexpected"] = "changed"
					}
					return true, after, nil
				}
				apply.Add(1)
				after.Status = appsv1.DeploymentStatus{ObservedGeneration: 2, Replicas: 2, UpdatedReplicas: 2, ReadyReplicas: 2, AvailableReplicas: 2}
				stored := after.DeepCopy()
				if mode == "verify-recreated" {
					stored.UID = "replacement"
				}
				if mode == "verify-timeout" {
					stored.Status.AvailableReplicas = 1
				}
				if err := verifier.Tracker().Update(appsv1.SchemeGroupVersion.WithResource("deployments"), stored, testNamespace); err != nil {
					t.Fatal(err)
				}
				if mode == "apply-unknown" {
					return true, nil, errors.New("connection lost after possible apply")
				}
				return true, after, nil
			})
			reloads := 0
			reload := func() (Policy, error) {
				reloads++
				current := p
				if mode == "policy-changed" || mode == "revoked-after-apply" && reloads > 1 {
					current.Enabled = false
				}
				return current, nil
			}
			budget := 3 * time.Second
			if mode == "verify-timeout" {
				budget = 100 * time.Millisecond
			}
			ctx, cancel := context.WithTimeout(context.Background(), budget)
			defer cancel()
			if mode == "audit-unavailable" {
				state.Close()
			}
			result, err := Execute(ctx, plan, p, approval, Clients{Executor: executor, Verifier: verifier, Cluster: p.Cluster}, state, reload, mode == "dry-run-only")
			if mode == "success" || mode == "apply-unknown" {
				if err != nil || result.Status != "verified" || !result.ApprovalVerified || !result.IdentitiesVerified || result.VerificationSamples < 3 {
					t.Fatal(result, err)
				}
				if mode == "apply-unknown" && result.RecoveryStatus != "confirmed-applied" {
					t.Fatal("expected recovery to confirm the apply actually took effect", result)
				}
			} else if mode == "dry-run-only" {
				if err != nil || result.Status != "dry-run-passed" || result.ApplyAttempted || result.ApprovalVerified {
					t.Fatal(result, err)
				}
			} else if err == nil || result.Verified {
				t.Fatal("failure reported success", result, err)
			}
			if dry.Load() > 1 || apply.Load() > 1 {
				t.Fatal("write retry", dry.Load(), apply.Load())
			}
			liveExpected := mode == "success" || mode == "apply-unknown" || mode == "verify-recreated" || mode == "verify-timeout" || mode == "revoked-after-apply"
			if liveExpected != (apply.Load() == 1) {
				t.Fatal("unexpected live write", mode, apply.Load(), result)
			}
			switch mode {
			case "dry-run-only", "audit-unavailable":
			case "wrong-identity":
				// Identities are checked before the nonce is consumed, so
				// the approval is still usable once the identity is fixed.
				if err := state.Consume(approval); err != nil {
					t.Fatal("an identity denial must not consume the nonce", err)
				}
			default:
				if state.Consume(approval) == nil {
					t.Fatal("failed/successful attempt did not consume nonce")
				}
			}
		})
	}
}

// TestRecoverUnknownOutcome covers Execute's recovery after an apply error,
// for three re-observation results: the write never took effect
// ("lost-write"), divergence without AllowRollback ("divergent-denied"),
// and divergence with AllowRollback, which must roll back and verify
// ("divergent-rollback"). The confirmed-applied case is covered by
// TestExecutionStateMachine's "apply-unknown" mode.
func TestRecoverUnknownOutcome(t *testing.T) {
	for _, mode := range []string{"lost-write", "divergent-denied", "divergent-rollback"} {
		t.Run(mode, func(t *testing.T) {
			p, key, state := authority(t)
			d := deploymentFixture(t)
			p.Targets[0].TemplateDigest = domain.Hash(d.Spec.Template)
			plan := draft(t, p)
			var approval Approval
			var err error
			if mode == "divergent-rollback" {
				approval, err = SignAllowRollback(plan, p, key, plan.ID, time.Now().UTC())
			} else {
				approval, err = Sign(plan, p, key, plan.ID, time.Now().UTC())
			}
			if err != nil {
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
				if len(options.DryRun) > 0 {
					after := d.DeepCopy()
					replicas := int32(2)
					after.Spec.Replicas = &replicas
					after.Generation = 2
					after.ResourceVersion = "2"
					return true, after, nil
				}
				n := apply.Add(1)
				if n == 1 {
					if mode == "divergent-denied" || mode == "divergent-rollback" {
						divergent := d.DeepCopy()
						weird := int32(5)
						divergent.Spec.Replicas = &weird
						divergent.Generation = 2
						divergent.ResourceVersion = "2"
						divergent.Status = appsv1.DeploymentStatus{ObservedGeneration: 2, Replicas: 5, UpdatedReplicas: 5, ReadyReplicas: 5, AvailableReplicas: 5}
						if err := verifier.Tracker().Update(appsv1.SchemeGroupVersion.WithResource("deployments"), divergent, testNamespace); err != nil {
							t.Fatal(err)
						}
					}
					return true, nil, errors.New("connection lost after possible apply")
				}
				restored := d.DeepCopy()
				restored.Generation = 3
				restored.ResourceVersion = "3"
				restored.Status = appsv1.DeploymentStatus{ObservedGeneration: 3, Replicas: 1, UpdatedReplicas: 1, ReadyReplicas: 1, AvailableReplicas: 1}
				if err := verifier.Tracker().Update(appsv1.SchemeGroupVersion.WithResource("deployments"), restored, testNamespace); err != nil {
					t.Fatal(err)
				}
				return true, restored, nil
			})
			reload := func() (Policy, error) { return p, nil }
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			result, err := Execute(ctx, plan, p, approval, Clients{Executor: executor, Verifier: verifier, Cluster: p.Cluster}, state, reload, false)
			switch mode {
			case "lost-write":
				if err == nil || result.Status != "apply-outcome-unknown" || result.RecoveryStatus != "confirmed-not-applied" {
					t.Fatal(result, err)
				}
				if apply.Load() != 1 {
					t.Fatal("expected no rollback attempt for a confirmed-not-applied outcome", apply.Load())
				}
			case "divergent-denied":
				if err == nil || result.Status != "apply-outcome-unknown" || result.RecoveryStatus != "divergent" || result.RolledBack {
					t.Fatal(result, err)
				}
				if apply.Load() != 1 {
					t.Fatal("expected no rollback attempt without a pre-authorized approval", apply.Load())
				}
			case "divergent-rollback":
				if err != nil || result.Status != "rolled-back" || result.RecoveryStatus != "divergent" || !result.RolledBack {
					t.Fatal(result, err)
				}
				if apply.Load() != 2 {
					t.Fatal("expected exactly one forward and one rollback patch call", apply.Load())
				}
			}
			if state.Consume(approval) == nil {
				t.Fatal("recovery attempt did not consume nonce")
			}
		})
	}
}

func TestBuildRollbackPatch(t *testing.T) {
	p, _, _ := authority(t)
	cases := []struct {
		name string
		plan actionplan.Plan
	}{
		{"scale-up", draft(t, p)},
		{"fix-probe", draftProbeFix(t, p)},
		{"bump-memory-limit", draftBumpMemory(t, p)},
		{"bump-cpu-request", draftBumpCPU(t, p)},
		{"bump-cpu-limit", draftBumpCPULimit(t, p)},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			raw, err := buildRollbackPatch(c.plan, "uid", "1")
			if err != nil {
				t.Fatal(err)
			}
			if len(raw) == 0 {
				t.Fatal("expected a non-empty rollback patch")
			}
		})
	}
	t.Run("restart", func(t *testing.T) {
		if _, err := buildRollbackPatch(draftRestart(t, p), "uid", "1"); err == nil {
			t.Fatal("expected restart to have no supported rollback")
		}
	})
}

func TestUnsafeFixtureRejected(t *testing.T) {
	// Custom command, env, resources and lifecycle hooks are allowed, so
	// they are not in this list.
	for _, mode := range []string{"mount", "privileged", "token", "host", "user", "capability"} {
		t.Run(mode, func(t *testing.T) {
			d := deploymentFixture(t)
			c := &d.Spec.Template.Spec.Containers[0]
			yes := true
			switch mode {
			case "mount":
				d.Spec.Template.Spec.Volumes = []corev1.Volume{{Name: "host", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/"}}}}
			case "privileged":
				c.SecurityContext.Privileged = &yes
			case "token":
				d.Spec.Template.Spec.AutomountServiceAccountToken = &yes
			case "host":
				d.Spec.Template.Spec.HostNetwork = true
			case "user":
				zero := int64(0)
				c.SecurityContext.RunAsUser = &zero
			case "capability":
				c.SecurityContext.Capabilities.Add = []corev1.Capability{"SYS_ADMIN"}
			}
			if SafeTemplate(d.Spec.Template) == nil {
				t.Fatal("unsafe fixture accepted")
			}
		})
	}
}

func TestExecuteFixProbeAppliesAndVerifies(t *testing.T) {
	p, key, state := authority(t)
	d := deploymentFixture(t)
	p.Targets[0].TemplateDigest = domain.Hash(d.Spec.Template)
	plan := draftProbeFix(t, p)
	approval, err := Sign(plan, p, key, plan.ID, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	if d.Spec.Template.Spec.Containers[0].LivenessProbe == nil || d.Spec.Template.Spec.Containers[0].LivenessProbe.FailureThreshold != 3 {
		t.Fatalf("fixture assumption broken: expected the real examples/lab/remediation.yaml liveness probe (failureThreshold 3), got %+v", d.Spec.Template.Spec.Containers[0].LivenessProbe)
	}
	objects := []runtime.Object{d, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: testNamespace, Labels: map[string]string{"k8g.io/action-lab": "true", "pod-security.kubernetes.io/enforce": "restricted"}}}, &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "k8g-lab-control-plane", Labels: map[string]string{"kubernetes.io/hostname": "k8g-lab-control-plane"}}}}
	verifier := fake.NewSimpleClientset(objects...)
	executor := fake.NewSimpleClientset()
	identity(executor, executorIdentity(testNamespace))
	identity(verifier, verifierIdentity(testNamespace))
	var dry, apply atomic.Int32
	executor.PrependReactor("patch", "deployments", func(action ktesting.Action) (bool, runtime.Object, error) {
		options := action.(interface{ GetPatchOptions() metav1.PatchOptions }).GetPatchOptions()
		after := d.DeepCopy()
		after.Spec.Template.Spec.Containers[0].LivenessProbe.FailureThreshold = 5
		after.Generation = 2
		after.ResourceVersion = "2"
		if len(options.DryRun) > 0 {
			dry.Add(1)
			return true, after, nil
		}
		apply.Add(1)
		after.Status = appsv1.DeploymentStatus{ObservedGeneration: 2, Replicas: 1, UpdatedReplicas: 1, ReadyReplicas: 1, AvailableReplicas: 1}
		stored := after.DeepCopy()
		if err := verifier.Tracker().Update(appsv1.SchemeGroupVersion.WithResource("deployments"), stored, testNamespace); err != nil {
			t.Fatal(err)
		}
		return true, after, nil
	})
	reload := func() (Policy, error) { return p, nil }
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	result, err := Execute(ctx, plan, p, approval, Clients{Executor: executor, Verifier: verifier, Cluster: p.Cluster}, state, reload, false)
	if err != nil || result.Status != "verified" || !result.ApprovalVerified || !result.IdentitiesVerified {
		t.Fatal(result, err)
	}
	if dry.Load() != 1 || apply.Load() != 1 {
		t.Fatal("unexpected write count", dry.Load(), apply.Load())
	}
}

func TestExecuteFixProbeRejectsStaleFailureThreshold(t *testing.T) {
	p, key, state := authority(t)
	d := deploymentFixture(t)
	p.Targets[0].TemplateDigest = domain.Hash(d.Spec.Template)
	plan := draftProbeFix(t, p)
	approval, err := Sign(plan, p, key, plan.ID, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	// The live failureThreshold no longer matches the baseline; it must be
	// rejected, not re-based onto the live value.
	d.Spec.Template.Spec.Containers[0].LivenessProbe.FailureThreshold = 4
	objects := []runtime.Object{d, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: testNamespace, Labels: map[string]string{"k8g.io/action-lab": "true", "pod-security.kubernetes.io/enforce": "restricted"}}}, &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "k8g-lab-control-plane", Labels: map[string]string{"kubernetes.io/hostname": "k8g-lab-control-plane"}}}}
	verifier := fake.NewSimpleClientset(objects...)
	executor := fake.NewSimpleClientset()
	identity(executor, executorIdentity(testNamespace))
	identity(verifier, verifierIdentity(testNamespace))
	reload := func() (Policy, error) { return p, nil }
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	result, err := Execute(ctx, plan, p, approval, Clients{Executor: executor, Verifier: verifier, Cluster: p.Cluster}, state, reload, true)
	if err == nil || result.Verified {
		t.Fatal("expected a stale failureThreshold to be rejected", result)
	}
}

// executeFixProbeWithSLOs runs the TestExecuteFixProbeAppliesAndVerifies
// scenario with the given SLOs and querier as Clients.Metrics.
func executeFixProbeWithSLOs(t *testing.T, slos []SLO, querier SLOQuerier) (Result, error) {
	t.Helper()
	p, key, state := authority(t)
	d := deploymentFixture(t)
	p.Targets[0].TemplateDigest = domain.Hash(d.Spec.Template)
	p.Targets[0].SLOs = slos
	plan := draftProbeFix(t, p)
	approval, err := Sign(plan, p, key, plan.ID, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	objects := []runtime.Object{d, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: testNamespace, Labels: map[string]string{"k8g.io/action-lab": "true", "pod-security.kubernetes.io/enforce": "restricted"}}}, &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "k8g-lab-control-plane", Labels: map[string]string{"kubernetes.io/hostname": "k8g-lab-control-plane"}}}}
	verifier := fake.NewSimpleClientset(objects...)
	executor := fake.NewSimpleClientset()
	identity(executor, executorIdentity(testNamespace))
	identity(verifier, verifierIdentity(testNamespace))
	executor.PrependReactor("patch", "deployments", func(action ktesting.Action) (bool, runtime.Object, error) {
		options := action.(interface{ GetPatchOptions() metav1.PatchOptions }).GetPatchOptions()
		after := d.DeepCopy()
		after.Spec.Template.Spec.Containers[0].LivenessProbe.FailureThreshold = 5
		after.Generation = 2
		after.ResourceVersion = "2"
		if len(options.DryRun) > 0 {
			return true, after, nil
		}
		after.Status = appsv1.DeploymentStatus{ObservedGeneration: 2, Replicas: 1, UpdatedReplicas: 1, ReadyReplicas: 1, AvailableReplicas: 1}
		stored := after.DeepCopy()
		if err := verifier.Tracker().Update(appsv1.SchemeGroupVersion.WithResource("deployments"), stored, testNamespace); err != nil {
			t.Fatal(err)
		}
		return true, after, nil
	})
	reload := func() (Policy, error) { return p, nil }
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	return Execute(ctx, plan, p, approval, Clients{Executor: executor, Verifier: verifier, Cluster: p.Cluster, Metrics: querier}, state, reload, false)
}

func TestExecuteReportsVerifiedWhenDeclaredSLOsHold(t *testing.T) {
	slos := []SLO{{Name: "availability", Query: "sum(up)", Compare: "gte", Threshold: 1}}
	result, err := executeFixProbeWithSLOs(t, slos, &fakeSLOQuerier{result: scalarResult(1)})
	if err != nil || result.Status != "verified" || !result.Verified {
		t.Fatal(result, err)
	}
}

func TestExecuteDowngradesAnOtherwiseHealthyRolloutWhenADeclaredSLOFails(t *testing.T) {
	slos := []SLO{{Name: "availability", Query: "sum(up)", Compare: "gte", Threshold: 1}}
	result, err := executeFixProbeWithSLOs(t, slos, &fakeSLOQuerier{result: scalarResult(0)})
	if err == nil || result.Verified || result.Status != "slo-not-met" || result.Stage != "slo-verification" {
		t.Fatal("expected rollout health to be overridden by a failing SLO", result, err)
	}
}

func TestExecuteFailsClosedWhenSLOsAreDeclaredButNoMetricsBackendIsConfigured(t *testing.T) {
	slos := []SLO{{Name: "availability", Query: "sum(up)", Compare: "gte", Threshold: 1}}
	result, err := executeFixProbeWithSLOs(t, slos, nil)
	if err == nil || result.Verified || result.Status != "slo-not-met" {
		t.Fatal("expected a declared SLO with no configured metrics backend to fail closed", result, err)
	}
}

// executeFixProbeWithServiceObjects runs the
// TestExecuteFixProbeAppliesAndVerifies scenario with extra objects
// (Services, EndpointSlices) on the verifier clientset, to exercise
// checkDependentServices.
func executeFixProbeWithServiceObjects(t *testing.T, extra ...runtime.Object) (Result, error) {
	t.Helper()
	p, key, state := authority(t)
	d := deploymentFixture(t)
	p.Targets[0].TemplateDigest = domain.Hash(d.Spec.Template)
	plan := draftProbeFix(t, p)
	approval, err := Sign(plan, p, key, plan.ID, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	objects := append([]runtime.Object{d, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: testNamespace, Labels: map[string]string{"k8g.io/action-lab": "true", "pod-security.kubernetes.io/enforce": "restricted"}}}, &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "k8g-lab-control-plane", Labels: map[string]string{"kubernetes.io/hostname": "k8g-lab-control-plane"}}}}, extra...)
	verifier := fake.NewSimpleClientset(objects...)
	executor := fake.NewSimpleClientset()
	identity(executor, executorIdentity(testNamespace))
	identity(verifier, verifierIdentity(testNamespace))
	executor.PrependReactor("patch", "deployments", func(action ktesting.Action) (bool, runtime.Object, error) {
		options := action.(interface{ GetPatchOptions() metav1.PatchOptions }).GetPatchOptions()
		after := d.DeepCopy()
		after.Spec.Template.Spec.Containers[0].LivenessProbe.FailureThreshold = 5
		after.Generation = 2
		after.ResourceVersion = "2"
		if len(options.DryRun) > 0 {
			return true, after, nil
		}
		after.Status = appsv1.DeploymentStatus{ObservedGeneration: 2, Replicas: 1, UpdatedReplicas: 1, ReadyReplicas: 1, AvailableReplicas: 1}
		stored := after.DeepCopy()
		if err := verifier.Tracker().Update(appsv1.SchemeGroupVersion.WithResource("deployments"), stored, testNamespace); err != nil {
			t.Fatal(err)
		}
		return true, after, nil
	})
	reload := func() (Policy, error) { return p, nil }
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	return Execute(ctx, plan, p, approval, Clients{Executor: executor, Verifier: verifier, Cluster: p.Cluster}, state, reload, false)
}

func TestExecuteReportsVerifiedWhenADependentServiceHasAReadyEndpoint(t *testing.T) {
	// The fixture's pod template is labelled app: scale-demo.
	svc := &corev1.Service{ObjectMeta: metav1.ObjectMeta{Name: "scale-demo", Namespace: testNamespace}, Spec: corev1.ServiceSpec{Selector: map[string]string{"app": "scale-demo"}}}
	ep := &discoveryv1.EndpointSlice{ObjectMeta: metav1.ObjectMeta{Name: "scale-demo-abcde", Namespace: testNamespace, Labels: map[string]string{discoveryv1.LabelServiceName: "scale-demo"}}, AddressType: discoveryv1.AddressTypeIPv4, Endpoints: []discoveryv1.Endpoint{{Addresses: []string{"10.0.0.1"}}}}
	result, err := executeFixProbeWithServiceObjects(t, svc, ep)
	if err != nil || result.Status != "verified" || !result.Verified {
		t.Fatal(result, err)
	}
}

func TestExecuteDowngradesAnOtherwiseHealthyRolloutWhenADependentServiceHasNoReadyEndpoint(t *testing.T) {
	svc := &corev1.Service{ObjectMeta: metav1.ObjectMeta{Name: "scale-demo", Namespace: testNamespace}, Spec: corev1.ServiceSpec{Selector: map[string]string{"app": "scale-demo"}}}
	ep := &discoveryv1.EndpointSlice{ObjectMeta: metav1.ObjectMeta{Name: "scale-demo-abcde", Namespace: testNamespace, Labels: map[string]string{discoveryv1.LabelServiceName: "scale-demo"}}, AddressType: discoveryv1.AddressTypeIPv4}
	result, err := executeFixProbeWithServiceObjects(t, svc, ep)
	if err == nil || result.Verified || result.Status != "dependency-unhealthy" || result.Stage != "impact-verification" {
		t.Fatal("expected rollout health to be overridden by a Service with no ready endpoint", result, err)
	}
}

func TestExecuteIgnoresAServiceThatDoesNotSelectThisTarget(t *testing.T) {
	svc := &corev1.Service{ObjectMeta: metav1.ObjectMeta{Name: "unrelated", Namespace: testNamespace}, Spec: corev1.ServiceSpec{Selector: map[string]string{"app": "other"}}}
	ep := &discoveryv1.EndpointSlice{ObjectMeta: metav1.ObjectMeta{Name: "unrelated-abcde", Namespace: testNamespace, Labels: map[string]string{discoveryv1.LabelServiceName: "unrelated"}}, AddressType: discoveryv1.AddressTypeIPv4}
	result, err := executeFixProbeWithServiceObjects(t, svc, ep)
	if err != nil || result.Status != "verified" || !result.Verified {
		t.Fatal("expected a Service selecting a different target to be ignored", result, err)
	}
}

func TestExecuteBumpMemoryLimitAppliesAndVerifies(t *testing.T) {
	p, key, state := authority(t)
	d := deploymentFixture(t)
	p.Targets[0].TemplateDigest = domain.Hash(d.Spec.Template)
	plan := draftBumpMemory(t, p)
	approval, err := Sign(plan, p, key, plan.ID, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	liveLimit := d.Spec.Template.Spec.Containers[0].Resources.Limits[corev1.ResourceMemory]
	if liveLimit.String() != "32Mi" {
		t.Fatalf("fixture assumption broken: expected the real examples/lab/remediation.yaml memory limit (32Mi), got %s", liveLimit.String())
	}
	objects := []runtime.Object{d, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: testNamespace, Labels: map[string]string{"k8g.io/action-lab": "true", "pod-security.kubernetes.io/enforce": "restricted"}}}, &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "k8g-lab-control-plane", Labels: map[string]string{"kubernetes.io/hostname": "k8g-lab-control-plane"}}}}
	verifier := fake.NewSimpleClientset(objects...)
	executor := fake.NewSimpleClientset()
	identity(executor, executorIdentity(testNamespace))
	identity(verifier, verifierIdentity(testNamespace))
	var dry, apply atomic.Int32
	executor.PrependReactor("patch", "deployments", func(action ktesting.Action) (bool, runtime.Object, error) {
		options := action.(interface{ GetPatchOptions() metav1.PatchOptions }).GetPatchOptions()
		after := d.DeepCopy()
		after.Spec.Template.Spec.Containers[0].Resources.Limits[corev1.ResourceMemory] = apiresource.MustParse("48Mi")
		after.Generation = 2
		after.ResourceVersion = "2"
		if len(options.DryRun) > 0 {
			dry.Add(1)
			return true, after, nil
		}
		apply.Add(1)
		after.Status = appsv1.DeploymentStatus{ObservedGeneration: 2, Replicas: 1, UpdatedReplicas: 1, ReadyReplicas: 1, AvailableReplicas: 1}
		stored := after.DeepCopy()
		if err := verifier.Tracker().Update(appsv1.SchemeGroupVersion.WithResource("deployments"), stored, testNamespace); err != nil {
			t.Fatal(err)
		}
		return true, after, nil
	})
	reload := func() (Policy, error) { return p, nil }
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	result, err := Execute(ctx, plan, p, approval, Clients{Executor: executor, Verifier: verifier, Cluster: p.Cluster}, state, reload, false)
	if err != nil || result.Status != "verified" || !result.ApprovalVerified || !result.IdentitiesVerified {
		t.Fatal(result, err)
	}
	if dry.Load() != 1 || apply.Load() != 1 {
		t.Fatal("unexpected write count", dry.Load(), apply.Load())
	}
}

func TestExecuteBumpMemoryLimitRejectsStaleLimit(t *testing.T) {
	p, key, state := authority(t)
	d := deploymentFixture(t)
	p.Targets[0].TemplateDigest = domain.Hash(d.Spec.Template)
	plan := draftBumpMemory(t, p)
	approval, err := Sign(plan, p, key, plan.ID, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	// The live memory limit no longer matches the baseline; it must be
	// rejected, not re-based onto the live value.
	d.Spec.Template.Spec.Containers[0].Resources.Limits[corev1.ResourceMemory] = apiresource.MustParse("64Mi")
	objects := []runtime.Object{d, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: testNamespace, Labels: map[string]string{"k8g.io/action-lab": "true", "pod-security.kubernetes.io/enforce": "restricted"}}}, &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "k8g-lab-control-plane", Labels: map[string]string{"kubernetes.io/hostname": "k8g-lab-control-plane"}}}}
	verifier := fake.NewSimpleClientset(objects...)
	executor := fake.NewSimpleClientset()
	identity(executor, executorIdentity(testNamespace))
	identity(verifier, verifierIdentity(testNamespace))
	reload := func() (Policy, error) { return p, nil }
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	result, err := Execute(ctx, plan, p, approval, Clients{Executor: executor, Verifier: verifier, Cluster: p.Cluster}, state, reload, true)
	if err == nil || result.Verified {
		t.Fatal("expected a stale memory limit to be rejected", result)
	}
}

func TestExecuteBumpCPURequestAppliesAndVerifies(t *testing.T) {
	p, key, state := authority(t)
	d := deploymentFixture(t)
	p.Targets[0].TemplateDigest = domain.Hash(d.Spec.Template)
	plan := draftBumpCPU(t, p)
	approval, err := Sign(plan, p, key, plan.ID, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	liveRequest := d.Spec.Template.Spec.Containers[0].Resources.Requests[corev1.ResourceCPU]
	if liveRequest.String() != "10m" {
		t.Fatalf("fixture assumption broken: expected the real examples/lab/remediation.yaml CPU request (10m), got %s", liveRequest.String())
	}
	objects := []runtime.Object{d, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: testNamespace, Labels: map[string]string{"k8g.io/action-lab": "true", "pod-security.kubernetes.io/enforce": "restricted"}}}, &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "k8g-lab-control-plane", Labels: map[string]string{"kubernetes.io/hostname": "k8g-lab-control-plane"}}}}
	verifier := fake.NewSimpleClientset(objects...)
	executor := fake.NewSimpleClientset()
	identity(executor, executorIdentity(testNamespace))
	identity(verifier, verifierIdentity(testNamespace))
	var dry, apply atomic.Int32
	executor.PrependReactor("patch", "deployments", func(action ktesting.Action) (bool, runtime.Object, error) {
		options := action.(interface{ GetPatchOptions() metav1.PatchOptions }).GetPatchOptions()
		after := d.DeepCopy()
		after.Spec.Template.Spec.Containers[0].Resources.Requests[corev1.ResourceCPU] = apiresource.MustParse("15m")
		after.Generation = 2
		after.ResourceVersion = "2"
		if len(options.DryRun) > 0 {
			dry.Add(1)
			return true, after, nil
		}
		apply.Add(1)
		after.Status = appsv1.DeploymentStatus{ObservedGeneration: 2, Replicas: 1, UpdatedReplicas: 1, ReadyReplicas: 1, AvailableReplicas: 1}
		stored := after.DeepCopy()
		if err := verifier.Tracker().Update(appsv1.SchemeGroupVersion.WithResource("deployments"), stored, testNamespace); err != nil {
			t.Fatal(err)
		}
		return true, after, nil
	})
	reload := func() (Policy, error) { return p, nil }
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	result, err := Execute(ctx, plan, p, approval, Clients{Executor: executor, Verifier: verifier, Cluster: p.Cluster}, state, reload, false)
	if err != nil || result.Status != "verified" || !result.ApprovalVerified || !result.IdentitiesVerified {
		t.Fatal(result, err)
	}
	if dry.Load() != 1 || apply.Load() != 1 {
		t.Fatal("unexpected write count", dry.Load(), apply.Load())
	}
}

func TestExecuteBumpCPURequestRejectsStaleRequest(t *testing.T) {
	p, key, state := authority(t)
	d := deploymentFixture(t)
	p.Targets[0].TemplateDigest = domain.Hash(d.Spec.Template)
	plan := draftBumpCPU(t, p)
	approval, err := Sign(plan, p, key, plan.ID, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	// The live CPU request no longer matches the baseline; it must be
	// rejected, not re-based onto the live value.
	d.Spec.Template.Spec.Containers[0].Resources.Requests[corev1.ResourceCPU] = apiresource.MustParse("20m")
	objects := []runtime.Object{d, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: testNamespace, Labels: map[string]string{"k8g.io/action-lab": "true", "pod-security.kubernetes.io/enforce": "restricted"}}}, &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "k8g-lab-control-plane", Labels: map[string]string{"kubernetes.io/hostname": "k8g-lab-control-plane"}}}}
	verifier := fake.NewSimpleClientset(objects...)
	executor := fake.NewSimpleClientset()
	identity(executor, executorIdentity(testNamespace))
	identity(verifier, verifierIdentity(testNamespace))
	reload := func() (Policy, error) { return p, nil }
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	result, err := Execute(ctx, plan, p, approval, Clients{Executor: executor, Verifier: verifier, Cluster: p.Cluster}, state, reload, true)
	if err == nil || result.Verified {
		t.Fatal("expected a stale CPU request to be rejected", result)
	}
}

func TestExecuteBumpCPULimitAppliesAndVerifies(t *testing.T) {
	p, key, state := authority(t)
	d := deploymentFixture(t)
	p.Targets[0].TemplateDigest = domain.Hash(d.Spec.Template)
	p.Targets[0].Operations = append(p.Targets[0].Operations, "bump-cpu-limit")
	plan := draftBumpCPULimit(t, p)
	approval, err := Sign(plan, p, key, plan.ID, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	liveLimit := d.Spec.Template.Spec.Containers[0].Resources.Limits[corev1.ResourceCPU]
	if liveLimit.String() != "100m" {
		t.Fatalf("fixture assumption broken: expected the real examples/lab/remediation.yaml CPU limit (100m), got %s", liveLimit.String())
	}
	objects := []runtime.Object{d, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: testNamespace, Labels: map[string]string{"k8g.io/action-lab": "true", "pod-security.kubernetes.io/enforce": "restricted"}}}, &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "k8g-lab-control-plane", Labels: map[string]string{"kubernetes.io/hostname": "k8g-lab-control-plane"}}}}
	verifier := fake.NewSimpleClientset(objects...)
	executor := fake.NewSimpleClientset()
	identity(executor, executorIdentity(testNamespace))
	identity(verifier, verifierIdentity(testNamespace))
	var dry, apply atomic.Int32
	executor.PrependReactor("patch", "deployments", func(action ktesting.Action) (bool, runtime.Object, error) {
		options := action.(interface{ GetPatchOptions() metav1.PatchOptions }).GetPatchOptions()
		after := d.DeepCopy()
		after.Spec.Template.Spec.Containers[0].Resources.Limits[corev1.ResourceCPU] = apiresource.MustParse("150m")
		after.Generation = 2
		after.ResourceVersion = "2"
		if len(options.DryRun) > 0 {
			dry.Add(1)
			return true, after, nil
		}
		apply.Add(1)
		after.Status = appsv1.DeploymentStatus{ObservedGeneration: 2, Replicas: 1, UpdatedReplicas: 1, ReadyReplicas: 1, AvailableReplicas: 1}
		stored := after.DeepCopy()
		if err := verifier.Tracker().Update(appsv1.SchemeGroupVersion.WithResource("deployments"), stored, testNamespace); err != nil {
			t.Fatal(err)
		}
		return true, after, nil
	})
	reload := func() (Policy, error) { return p, nil }
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	result, err := Execute(ctx, plan, p, approval, Clients{Executor: executor, Verifier: verifier, Cluster: p.Cluster}, state, reload, false)
	if err != nil || result.Status != "verified" || !result.ApprovalVerified || !result.IdentitiesVerified {
		t.Fatal(result, err)
	}
	if dry.Load() != 1 || apply.Load() != 1 {
		t.Fatal("unexpected write count", dry.Load(), apply.Load())
	}
}

func TestExecuteBumpCPULimitRejectsStaleLimit(t *testing.T) {
	p, key, state := authority(t)
	d := deploymentFixture(t)
	p.Targets[0].TemplateDigest = domain.Hash(d.Spec.Template)
	p.Targets[0].Operations = append(p.Targets[0].Operations, "bump-cpu-limit")
	plan := draftBumpCPULimit(t, p)
	approval, err := Sign(plan, p, key, plan.ID, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	// The live CPU limit no longer matches the baseline; it must be
	// rejected, not re-based onto the live value.
	d.Spec.Template.Spec.Containers[0].Resources.Limits[corev1.ResourceCPU] = apiresource.MustParse("200m")
	objects := []runtime.Object{d, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: testNamespace, Labels: map[string]string{"k8g.io/action-lab": "true", "pod-security.kubernetes.io/enforce": "restricted"}}}, &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "k8g-lab-control-plane", Labels: map[string]string{"kubernetes.io/hostname": "k8g-lab-control-plane"}}}}
	verifier := fake.NewSimpleClientset(objects...)
	executor := fake.NewSimpleClientset()
	identity(executor, executorIdentity(testNamespace))
	identity(verifier, verifierIdentity(testNamespace))
	reload := func() (Policy, error) { return p, nil }
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	result, err := Execute(ctx, plan, p, approval, Clients{Executor: executor, Verifier: verifier, Cluster: p.Cluster}, state, reload, true)
	if err == nil || result.Verified {
		t.Fatal("expected a stale CPU limit to be rejected", result)
	}
}

// labNamespaceAndNode returns the lab namespace and node CheckEnvironment
// requires before evaluating PDB, LimitRange, quota and HPA.
func labNamespaceAndNode() []runtime.Object {
	return []runtime.Object{
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: testNamespace, Labels: map[string]string{"k8g.io/action-lab": "true", "pod-security.kubernetes.io/enforce": "restricted"}}},
		&corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "k8g-lab-control-plane", Labels: map[string]string{"kubernetes.io/hostname": "k8g-lab-control-plane"}}},
	}
}

// TestCheckEnvironmentNodeIsOperatorChosen: the lab Node is a parameter,
// not the fixed "k8g-lab-control-plane"; a differently named Node is
// accepted when named, and a Node that is not present is rejected.
func TestCheckEnvironmentNodeIsOperatorChosen(t *testing.T) {
	const altNode = "second-lab-worker-7f3"
	objects := []runtime.Object{
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: testNamespace, Labels: map[string]string{"k8g.io/action-lab": "true", "pod-security.kubernetes.io/enforce": "restricted"}}},
		&corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: altNode, Labels: map[string]string{"kubernetes.io/hostname": altNode}}},
	}
	verifier := fake.NewSimpleClientset(objects...)
	if err := CheckEnvironment(context.Background(), Clients{Verifier: verifier}, testNamespace, 0, map[string]string{"app": "scale-demo"}, []corev1.Container{{Name: "app"}}, altNode); err != nil {
		t.Fatalf("operator-chosen node name rejected: %v", err)
	}
	if err := CheckEnvironment(context.Background(), Clients{Verifier: verifier}, testNamespace, 0, map[string]string{"app": "scale-demo"}, []corev1.Container{{Name: "app"}}, "k8g-lab-control-plane"); err == nil {
		t.Fatal("the default literal node name was accepted even though it is absent from this cluster")
	}
}

func TestCheckEnvironmentPDB(t *testing.T) {
	podLabels := map[string]string{"app": "scale-demo"}
	zeroSlackPDB := &policyv1.PodDisruptionBudget{
		ObjectMeta: metav1.ObjectMeta{Name: "pdb", Namespace: testNamespace},
		Spec:       policyv1.PodDisruptionBudgetSpec{Selector: &metav1.LabelSelector{MatchLabels: podLabels}},
		Status:     policyv1.PodDisruptionBudgetStatus{DisruptionsAllowed: 0},
	}
	slackPDB := zeroSlackPDB.DeepCopy()
	slackPDB.Status.DisruptionsAllowed = 1
	nonMatchingPDB := zeroSlackPDB.DeepCopy()
	nonMatchingPDB.Spec.Selector = &metav1.LabelSelector{MatchLabels: map[string]string{"app": "other"}}

	for _, tc := range []struct {
		name          string
		objects       []runtime.Object
		afterReplicas int64
		podLabels     map[string]string
		wantErr       bool
	}{
		{"matching PDB with zero slack denies a restart", append(labNamespaceAndNode(), zeroSlackPDB), 0, podLabels, true},
		{"matching PDB with slack allows a restart", append(labNamespaceAndNode(), slackPDB), 0, podLabels, false},
		{"non-matching PDB never blocks", append(labNamespaceAndNode(), nonMatchingPDB), 0, podLabels, false},
		{"scale-up always skips PDB checking, even with zero slack", append(labNamespaceAndNode(), zeroSlackPDB), 2, podLabels, false},
		{"nil pod labels fall back to deny-outright", append(labNamespaceAndNode(), zeroSlackPDB), 0, nil, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			verifier := fake.NewSimpleClientset(tc.objects...)
			err := CheckEnvironment(context.Background(), Clients{Verifier: verifier}, testNamespace, tc.afterReplicas, tc.podLabels, []corev1.Container{{Name: "app"}}, "k8g-lab-control-plane")
			if tc.wantErr && err == nil {
				t.Fatal("expected denial, got nil")
			}
			if !tc.wantErr && err != nil {
				t.Fatal("expected allow, got", err)
			}
		})
	}
}

func TestCheckEnvironmentLimitRange(t *testing.T) {
	satisfying := corev1.Container{Name: "app", Resources: corev1.ResourceRequirements{
		Requests: corev1.ResourceList{corev1.ResourceCPU: apiresource.MustParse("100m")},
		Limits:   corev1.ResourceList{corev1.ResourceCPU: apiresource.MustParse("200m")},
	}}
	belowMin := corev1.Container{Name: "app", Resources: corev1.ResourceRequirements{
		Requests: corev1.ResourceList{corev1.ResourceCPU: apiresource.MustParse("10m")},
	}}
	missingExplicit := corev1.Container{Name: "app"}

	cpuBounded := &corev1.LimitRange{ObjectMeta: metav1.ObjectMeta{Name: "lr", Namespace: testNamespace}, Spec: corev1.LimitRangeSpec{Limits: []corev1.LimitRangeItem{{
		Type: corev1.LimitTypeContainer,
		Min:  corev1.ResourceList{corev1.ResourceCPU: apiresource.MustParse("50m")},
	}}}}
	podScoped := &corev1.LimitRange{ObjectMeta: metav1.ObjectMeta{Name: "lr", Namespace: testNamespace}, Spec: corev1.LimitRangeSpec{Limits: []corev1.LimitRangeItem{{
		Type: corev1.LimitTypePod,
	}}}}
	ratioBounded := &corev1.LimitRange{ObjectMeta: metav1.ObjectMeta{Name: "lr", Namespace: testNamespace}, Spec: corev1.LimitRangeSpec{Limits: []corev1.LimitRangeItem{{
		Type:                 corev1.LimitTypeContainer,
		MaxLimitRequestRatio: corev1.ResourceList{corev1.ResourceCPU: apiresource.MustParse("4")},
	}}}}
	storageBounded := &corev1.LimitRange{ObjectMeta: metav1.ObjectMeta{Name: "lr", Namespace: testNamespace}, Spec: corev1.LimitRangeSpec{Limits: []corev1.LimitRangeItem{{
		Type: corev1.LimitTypeContainer,
		Min:  corev1.ResourceList{corev1.ResourceEphemeralStorage: apiresource.MustParse("1Gi")},
	}}}}

	for _, tc := range []struct {
		name          string
		limitRange    *corev1.LimitRange
		containers    []corev1.Container
		nilContainers bool
		wantErr       bool
	}{
		{"satisfying container allowed", cpuBounded, []corev1.Container{satisfying}, false, false},
		{"below-minimum container denied", cpuBounded, []corev1.Container{belowMin}, false, true},
		{"container missing an explicit value is denied, not defaulted", cpuBounded, []corev1.Container{missingExplicit}, false, true},
		{"Pod-scoped item denied outright regardless of containers", podScoped, []corev1.Container{satisfying}, false, true},
		{"limit/request ratio bound denied outright", ratioBounded, []corev1.Container{satisfying}, false, true},
		{"non-cpu/memory resource bound denied outright", storageBounded, []corev1.Container{satisfying}, false, true},
		{"nil containers fall back to deny-outright", cpuBounded, nil, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			objects := append(labNamespaceAndNode(), tc.limitRange)
			verifier := fake.NewSimpleClientset(objects...)
			containers := tc.containers
			if !tc.nilContainers && containers == nil {
				containers = []corev1.Container{}
			}
			err := CheckEnvironment(context.Background(), Clients{Verifier: verifier}, testNamespace, 0, map[string]string{"app": "scale-demo"}, containers, "k8g-lab-control-plane")
			if tc.wantErr && err == nil {
				t.Fatal("expected denial, got nil")
			}
			if !tc.wantErr && err != nil {
				t.Fatal("expected allow, got", err)
			}
		})
	}
}

func TestPodRequestsFootprint(t *testing.T) {
	cpu, mem := podRequestsFootprint([]corev1.Container{
		{Resources: corev1.ResourceRequirements{Requests: corev1.ResourceList{corev1.ResourceCPU: apiresource.MustParse("10m"), corev1.ResourceMemory: apiresource.MustParse("8Mi")}}},
		{Resources: corev1.ResourceRequirements{Requests: corev1.ResourceList{corev1.ResourceCPU: apiresource.MustParse("5m")}}},
	})
	if cpu != "15m" {
		t.Fatal("expected summed cpu requests, got", cpu)
	}
	if mem != "8Mi" {
		t.Fatal("expected single memory request carried through, got", mem)
	}
	cpu, mem = podRequestsFootprint([]corev1.Container{{}})
	if cpu != "" || mem != "" {
		t.Fatal("expected empty footprint when nothing is requested, got", cpu, mem)
	}
}

func TestCheckEnvironmentQuotaFootprint(t *testing.T) {
	tightQuota := &corev1.ResourceQuota{ObjectMeta: metav1.ObjectMeta{Name: "q", Namespace: testNamespace}, Status: corev1.ResourceQuotaStatus{
		Hard: corev1.ResourceList{corev1.ResourceRequestsCPU: apiresource.MustParse("10m")},
		Used: corev1.ResourceList{corev1.ResourceRequestsCPU: apiresource.MustParse("10m")},
	}}
	roomyQuota := tightQuota.DeepCopy()
	roomyQuota.Status.Hard[corev1.ResourceRequestsCPU] = apiresource.MustParse("1")

	for _, tc := range []struct {
		name    string
		quota   *corev1.ResourceQuota
		wantErr bool
	}{
		{"no headroom left for this target's real footprint denies", tightQuota, true},
		{"ample headroom allows", roomyQuota, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			objects := append(labNamespaceAndNode(), tc.quota)
			verifier := fake.NewSimpleClientset(objects...)
			containers := []corev1.Container{{Resources: corev1.ResourceRequirements{Requests: corev1.ResourceList{corev1.ResourceCPU: apiresource.MustParse("10m")}}}}
			err := CheckEnvironment(context.Background(), Clients{Verifier: verifier}, testNamespace, 2, map[string]string{"app": "scale-demo"}, containers, "k8g-lab-control-plane")
			if tc.wantErr && err == nil {
				t.Fatal("expected denial, got nil")
			}
			if !tc.wantErr && err != nil {
				t.Fatal("expected allow, got", err)
			}
		})
	}
}

func TestReplicaCountRejectsUnrepresentableValues(t *testing.T) {
	if n, err := replicaCount(3); err != nil || n != 3 {
		t.Fatalf("replicaCount(3) = %d, %v", n, err)
	}
	for _, bad := range []int64{-1, 1 << 40} {
		if _, err := replicaCount(bad); err == nil {
			t.Fatalf("replicaCount(%d) should fail", bad)
		}
	}
}
