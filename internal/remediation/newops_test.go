package remediation

import (
	"context"
	"errors"
	"net/http"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/actionplan"
	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
	appsv1 "k8s.io/api/apps/v1"
	autoscalingv2 "k8s.io/api/autoscaling/v2"
	corev1 "k8s.io/api/core/v1"
	apiresource "k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"
)

const testHPAName = "scale-demo-hpa"

func int32p(v int32) *int32 { return &v }

// draftBumpMemoryRequest mirrors draft() for "bump-memory-request"; the
// request and limit match examples/lab/remediation.yaml.
func draftBumpMemoryRequest(t *testing.T, p Policy) actionplan.Plan {
	t.Helper()
	now := time.Now().UTC()
	ref := domain.ResourceRef{Cluster: p.Cluster, APIVersion: "apps/v1", Kind: "Deployment", Namespace: p.Namespace, Name: testDeploymentName, UID: "uid", ResourceVersion: "1"}
	containers := []domain.Container{{Name: "app", MemoryRequest: "8Mi", MemoryLimit: "32Mi"}}
	b := domain.Bundle{SchemaVersion: domain.Version, Cluster: p.Cluster, Namespace: p.Namespace, CollectedAt: now.Add(-time.Second), Evidence: []domain.Evidence{evidence.New(domain.Observation{Ref: ref, Desired: 1, Containers: containers}, now.Add(-time.Second))}, Coverage: []domain.Coverage{{Resource: "deployments", Namespace: p.Namespace, Status: "complete"}}}
	plan, err := actionplan.BuildBumpMemoryRequest(b, "Deployment", testDeploymentName, "app", now)
	if err != nil {
		t.Fatal(err)
	}
	return plan
}

// hpaFixture is an HPA pinned at maxReplicas 4 with CPU above its 70%
// target, scaling the scale-demo Deployment.
func hpaFixture() *autoscalingv2.HorizontalPodAutoscaler {
	return &autoscalingv2.HorizontalPodAutoscaler{
		ObjectMeta: metav1.ObjectMeta{Name: testHPAName, Namespace: testNamespace, UID: "hpa-uid", ResourceVersion: "1", Labels: map[string]string{"k8g.io/action-lab": "true"}},
		Spec: autoscalingv2.HorizontalPodAutoscalerSpec{
			ScaleTargetRef: autoscalingv2.CrossVersionObjectReference{APIVersion: "apps/v1", Kind: "Deployment", Name: testDeploymentName},
			MinReplicas:    int32p(1),
			MaxReplicas:    4,
			Metrics: []autoscalingv2.MetricSpec{{Type: autoscalingv2.ResourceMetricSourceType, Resource: &autoscalingv2.ResourceMetricSource{
				Name: corev1.ResourceCPU, Target: autoscalingv2.MetricTarget{Type: autoscalingv2.UtilizationMetricType, AverageUtilization: int32p(70)},
			}}},
		},
		Status: autoscalingv2.HorizontalPodAutoscalerStatus{CurrentReplicas: 4, DesiredReplicas: 4, CurrentMetrics: []autoscalingv2.MetricStatus{{Type: autoscalingv2.ResourceMetricSourceType, Resource: &autoscalingv2.ResourceMetricStatus{
			Name: corev1.ResourceCPU, Current: autoscalingv2.MetricValueStatus{AverageUtilization: int32p(95)},
		}}}},
	}
}

func hpaAuthority(t *testing.T, h *autoscalingv2.HorizontalPodAutoscaler) (Policy, SigningKey, *State) {
	t.Helper()
	directory := filepath.Join(t.TempDir(), "authority")
	targets := []Target{{Kind: hpaKind, Name: testHPAName, TemplateDigest: HPASpecDigest(h.Spec), Operations: []string{"raise-hpa-max"}, MinReplicas: 1, MaxReplicas: 10}}
	p, err := Initialize(directory, strings.Repeat("a", 64), testNamespace, "k8g-lab-control-plane", targets, 0, 0, 0, false)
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

func draftRaiseHPAMax(t *testing.T, p Policy) actionplan.Plan {
	t.Helper()
	now := time.Now().UTC()
	ref := domain.ResourceRef{Cluster: p.Cluster, APIVersion: "autoscaling/v2", Kind: hpaKind, Namespace: p.Namespace, Name: testHPAName, UID: "hpa-uid", ResourceVersion: "1"}
	target, current := int64(70), int64(95)
	o := domain.Observation{Ref: ref,
		HPATargetRef:      &domain.ResourceRef{Cluster: p.Cluster, APIVersion: "apps/v1", Kind: "Deployment", Namespace: p.Namespace, Name: testDeploymentName},
		HPABoundsObserved: true, HPAMinReplicas: 1, HPAMaxReplicas: 4, HPAObservedReplicas: true, HPACurrentReplicas: 4, HPADesiredReplicas: 4,
		HPAResourceMetrics: []domain.HPAResourceMetric{{Resource: "cpu", TargetType: "Utilization", TargetAverageUtilization: &target, CurrentAverageUtilization: &current}},
	}
	b := domain.Bundle{SchemaVersion: domain.Version, Cluster: p.Cluster, Namespace: p.Namespace, CollectedAt: now.Add(-time.Second), Evidence: []domain.Evidence{evidence.New(o, now.Add(-time.Second))}, Coverage: []domain.Coverage{{Resource: "horizontalpodautoscalers", Namespace: p.Namespace, Status: "complete"}}}
	plan, err := actionplan.BuildRaiseHPAMax(b, testHPAName, now)
	if err != nil {
		t.Fatal(err)
	}
	return plan
}

func TestTargetValidateNewOperations(t *testing.T) {
	digest := strings.Repeat("b", 64)
	cases := []struct {
		name   string
		target Target
		ok     bool
	}{
		{"memory request on deployment", Target{Kind: "Deployment", Name: "a", TemplateDigest: digest, Operations: []string{"bump-memory-request"}}, true},
		{"memory request on daemonset", Target{Kind: "DaemonSet", Name: "a", TemplateDigest: digest, Operations: []string{"bump-memory-request"}}, true},
		{"memory request on hpa", Target{Kind: hpaKind, Name: "a", TemplateDigest: digest, Operations: []string{"bump-memory-request"}}, false},
		{"hpa raise with bounds", Target{Kind: hpaKind, Name: "a", TemplateDigest: digest, Operations: []string{"raise-hpa-max"}, MinReplicas: 2, MaxReplicas: 20}, true},
		{"hpa raise without bounds", Target{Kind: hpaKind, Name: "a", TemplateDigest: digest, Operations: []string{"raise-hpa-max"}}, false},
		{"hpa raise above ceiling", Target{Kind: hpaKind, Name: "a", TemplateDigest: digest, Operations: []string{"raise-hpa-max"}, MinReplicas: 1, MaxReplicas: 51}, false},
		{"hpa with restart", Target{Kind: hpaKind, Name: "a", TemplateDigest: digest, Operations: []string{"raise-hpa-max", "restart"}, MinReplicas: 1, MaxReplicas: 9}, false},
		{"hpa with scale", Target{Kind: hpaKind, Name: "a", TemplateDigest: digest, Operations: []string{"scale"}, MinReplicas: 1, MaxReplicas: 9}, false},
		{"hpa raise on deployment", Target{Kind: "Deployment", Name: "a", TemplateDigest: digest, Operations: []string{"raise-hpa-max"}, MinReplicas: 1, MaxReplicas: 9}, false},
		{"hpa auto remediate", Target{Kind: hpaKind, Name: "a", TemplateDigest: digest, Operations: []string{"raise-hpa-max"}, AutoRemediate: []string{"raise-hpa-max"}, MinReplicas: 1, MaxReplicas: 9}, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if err := c.target.validate(); (err == nil) != c.ok {
				t.Fatalf("validate() = %v, want ok=%v", err, c.ok)
			}
		})
	}
}

func TestCheckPlanDeniesNewOperationsOutsidePolicy(t *testing.T) {
	t.Run("memory request not allowed", func(t *testing.T) {
		p, _, _ := authority(t)
		plan := draftBumpMemoryRequest(t, p)
		if p.CheckPlan(plan, time.Now().UTC()) == nil {
			t.Fatal("bump-memory-request accepted for a target that does not allow it")
		}
		p.Targets[0].Operations = append(p.Targets[0].Operations, "bump-memory-request")
		if err := p.CheckPlan(plan, time.Now().UTC()); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("hpa raise outside bounds", func(t *testing.T) {
		p, _, _ := hpaAuthority(t, hpaFixture())
		plan := draftRaiseHPAMax(t, p)
		if err := p.CheckPlan(plan, time.Now().UTC()); err != nil {
			t.Fatal(err)
		}
		p.Targets[0].MaxReplicas = 4
		if p.CheckPlan(plan, time.Now().UTC()) == nil {
			t.Fatal("maxReplicas above the target's own policy bound accepted")
		}
	})
	t.Run("hpa raise disabled policy", func(t *testing.T) {
		p, _, _ := hpaAuthority(t, hpaFixture())
		plan := draftRaiseHPAMax(t, p)
		p.Enabled = false
		if p.CheckPlan(plan, time.Now().UTC()) == nil {
			t.Fatal("disabled policy accepted a raise-hpa-max plan")
		}
	})
}

func TestBuildRollbackPatchNewOperations(t *testing.T) {
	p, _, _ := authority(t)
	raw, err := buildRollbackPatch(draftBumpMemoryRequest(t, p), "uid", "7")
	if err != nil {
		t.Fatal(err)
	}
	want := `[{"op":"test","path":"/metadata/uid","value":"uid"},{"op":"test","path":"/metadata/resourceVersion","value":"7"},{"op":"test","path":"/spec/template/spec/containers/0/resources/requests/memory","value":"12Mi"},{"op":"replace","path":"/spec/template/spec/containers/0/resources/requests/memory","value":"8Mi"}]`
	if string(raw) != want {
		t.Fatalf("unexpected memory-request rollback: %s", raw)
	}
	hp, _, _ := hpaAuthority(t, hpaFixture())
	raw, err = buildRollbackPatch(draftRaiseHPAMax(t, hp), "hpa-uid", "7")
	if err != nil {
		t.Fatal(err)
	}
	want = `[{"op":"test","path":"/metadata/uid","value":"hpa-uid"},{"op":"test","path":"/metadata/resourceVersion","value":"7"},{"op":"test","path":"/spec/maxReplicas","value":5},{"op":"replace","path":"/spec/maxReplicas","value":4}]`
	if string(raw) != want {
		t.Fatalf("unexpected raise-hpa-max rollback: %s", raw)
	}
}

func memoryRequestExecution(t *testing.T, liveRequest string) (Result, int32, error) {
	t.Helper()
	p, key, state := authority(t)
	p.Targets[0].Operations = append(p.Targets[0].Operations, "bump-memory-request")
	d := deploymentFixture(t)
	p.Targets[0].TemplateDigest = domain.Hash(d.Spec.Template)
	plan := draftBumpMemoryRequest(t, p)
	approval, err := Sign(plan, p, key, plan.ID, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	d.Spec.Template.Spec.Containers[0].Resources.Requests[corev1.ResourceMemory] = apiresource.MustParse(liveRequest)
	verifier := fake.NewSimpleClientset(append([]runtime.Object{d}, labNamespaceAndNode()...)...)
	executor := fake.NewSimpleClientset()
	identity(executor, executorIdentity(testNamespace))
	identity(verifier, verifierIdentity(testNamespace))
	var apply atomic.Int32
	executor.PrependReactor("patch", "deployments", func(action ktesting.Action) (bool, runtime.Object, error) {
		options := action.(interface{ GetPatchOptions() metav1.PatchOptions }).GetPatchOptions()
		after := d.DeepCopy()
		after.Spec.Template.Spec.Containers[0].Resources.Requests[corev1.ResourceMemory] = apiresource.MustParse("12Mi")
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
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	result, err := Execute(ctx, plan, p, approval, Clients{Executor: executor, Verifier: verifier, Cluster: p.Cluster}, state, func() (Policy, error) { return p, nil }, false)
	return result, apply.Load(), err
}

func TestExecuteBumpMemoryRequestAppliesAndVerifies(t *testing.T) {
	result, applies, err := memoryRequestExecution(t, "8Mi")
	if err != nil || result.Status != "verified" || !result.Verified || result.VerificationSamples < 3 || applies != 1 {
		t.Fatal(result, err, applies)
	}
}

func TestExecuteBumpMemoryRequestRejectsStaleRequest(t *testing.T) {
	result, applies, err := memoryRequestExecution(t, "16Mi")
	if err == nil || result.Verified || applies != 0 || result.Stage != "precheck" {
		t.Fatal("expected a stale memory request to be rejected before any write", result, err, applies)
	}
}

func TestMemoryRequestPreconditionAndVerifier(t *testing.T) {
	p, _, _ := authority(t)
	plan := draftBumpMemoryRequest(t, p)
	container := func(request, limit string) []corev1.Container {
		c := corev1.Container{Name: "app", Resources: corev1.ResourceRequirements{Requests: corev1.ResourceList{}, Limits: corev1.ResourceList{}}}
		if request != "" {
			c.Resources.Requests[corev1.ResourceMemory] = apiresource.MustParse(request)
		}
		if limit != "" {
			c.Resources.Limits[corev1.ResourceMemory] = apiresource.MustParse(limit)
		}
		return []corev1.Container{c}
	}
	if err := checkMemoryRequestBumpPrecondition(plan, container("8Mi", "32Mi")); err != nil {
		t.Fatal(err)
	}
	if checkMemoryRequestBumpPrecondition(plan, container("8Mi", "10Mi")) == nil {
		t.Fatal("precondition accepted a limit below the raised request")
	}
	if checkMemoryRequestBumpPrecondition(plan, container("", "32Mi")) == nil {
		t.Fatal("precondition accepted a container without a memory request")
	}
	if err := verifyContainerEffect(plan, container("12Mi", "32Mi")); err != nil {
		t.Fatal(err)
	}
	if verifyContainerEffect(plan, container("8Mi", "32Mi")) == nil {
		t.Fatal("verifier passed an unchanged memory request")
	}
	if verifyContainerEffect(plan, container("12Mi", "10Mi")) == nil {
		t.Fatal("verifier passed a request above the limit")
	}
	if err := verifyContainerEffect(draft(t, p), nil); err != nil {
		t.Fatal("verifier must not constrain other operations", err)
	}
}

func TestHPARaiseRelieved(t *testing.T) {
	relievedByHeadroom := hpaFixture()
	relievedByHeadroom.Spec.MaxReplicas, relievedByHeadroom.ResourceVersion, relievedByHeadroom.Status.DesiredReplicas = 5, "3", 4
	relievedByMetrics := relievedByHeadroom.DeepCopy()
	relievedByMetrics.Status.DesiredReplicas = 5
	relievedByMetrics.Status.CurrentMetrics[0].Resource.Current.AverageUtilization = int32p(60)
	stillPinned := relievedByMetrics.DeepCopy()
	stillPinned.Status.CurrentMetrics[0].Resource.Current.AverageUtilization = int32p(90)
	notReconciled := relievedByHeadroom.DeepCopy()
	notReconciled.ResourceVersion = "2"
	inactive := relievedByHeadroom.DeepCopy()
	inactive.Status.Conditions = []autoscalingv2.HorizontalPodAutoscalerCondition{{Type: autoscalingv2.ScalingActive, Status: corev1.ConditionFalse, Reason: "FailedGetResourceMetric"}}
	staleGeneration := relievedByHeadroom.DeepCopy()
	staleGeneration.Generation = 2
	staleGeneration.Status.ObservedGeneration = func() *int64 { g := int64(1); return &g }()
	noMetrics := relievedByMetrics.DeepCopy()
	noMetrics.Status.CurrentMetrics = nil
	for name, c := range map[string]struct {
		h  *autoscalingv2.HorizontalPodAutoscaler
		ok bool
	}{
		"headroom below new max": {relievedByHeadroom, true},
		"utilization at target":  {relievedByMetrics, true},
		"still pinned":           {stillPinned, false},
		"not reconciled":         {notReconciled, false},
		"scaling inactive":       {inactive, false},
		"stale generation":       {staleGeneration, false},
		"pinned without metrics": {noMetrics, false},
	} {
		t.Run(name, func(t *testing.T) {
			if err := hpaRaiseRelieved(c.h, "2"); (err == nil) != c.ok {
				t.Fatalf("hpaRaiseRelieved() = %v, want ok=%v", err, c.ok)
			}
		})
	}
}

// hpaExecution runs a raise-hpa-max plan against fake clients. stored
// mutates the HPA the verifier sees after the apply; rollback makes the
// apply diverge and pre-authorizes recovery.
func hpaExecution(t *testing.T, budget time.Duration, mode string, stored func(*autoscalingv2.HorizontalPodAutoscaler), extra ...runtime.Object) (Result, int32, error) {
	t.Helper()
	interval := hpaVerificationInterval
	hpaVerificationInterval = 100 * time.Millisecond
	t.Cleanup(func() { hpaVerificationInterval = interval })
	h := hpaFixture()
	p, key, state := hpaAuthority(t, h)
	plan := draftRaiseHPAMax(t, p)
	sign := Sign
	if mode == "divergent-rollback" {
		sign = SignAllowRollback
	}
	approval, err := sign(plan, p, key, plan.ID, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	switch mode {
	case "status-written":
		h.ResourceVersion = "17"
	case "spec-changed":
		h.Spec.MinReplicas = int32p(2)
	}
	objects := append([]runtime.Object{h, deploymentFixture(t)}, labNamespaceAndNode()...)
	verifier := fake.NewSimpleClientset(append(objects, extra...)...)
	executor := fake.NewSimpleClientset()
	identity(executor, executorIdentity(testNamespace))
	identity(verifier, verifierIdentity(testNamespace))
	hpaResource := autoscalingv2.SchemeGroupVersion.WithResource("horizontalpodautoscalers")
	var apply atomic.Int32
	executor.PrependReactor("patch", "horizontalpodautoscalers", func(action ktesting.Action) (bool, runtime.Object, error) {
		options := action.(interface{ GetPatchOptions() metav1.PatchOptions }).GetPatchOptions()
		after := h.DeepCopy()
		after.Spec.MaxReplicas = 5
		after.ResourceVersion = "2"
		if len(options.DryRun) > 0 {
			return true, after, nil
		}
		n := apply.Add(1)
		if mode == "divergent-rollback" {
			if n == 1 {
				divergent := after.DeepCopy()
				divergent.Spec.MaxReplicas = 9
				if err := verifier.Tracker().Update(hpaResource, divergent, testNamespace); err != nil {
					t.Fatal(err)
				}
				return true, nil, errors.New("connection lost after possible apply")
			}
			restored := h.DeepCopy()
			restored.ResourceVersion = "3"
			if err := verifier.Tracker().Update(hpaResource, restored, testNamespace); err != nil {
				t.Fatal(err)
			}
			return true, restored, nil
		}
		live := after.DeepCopy()
		live.ResourceVersion = "3"
		if stored != nil {
			stored(live)
		}
		if err := verifier.Tracker().Update(hpaResource, live, testNamespace); err != nil {
			t.Fatal(err)
		}
		return true, after, nil
	})
	ctx, cancel := context.WithTimeout(context.Background(), budget)
	defer cancel()
	result, err := Execute(ctx, plan, p, approval, Clients{Executor: executor, Verifier: verifier, Cluster: p.Cluster}, state, func() (Policy, error) { return p, nil }, mode == "dry-run")
	return result, apply.Load(), err
}

func TestExecuteRaiseHPAMax(t *testing.T) {
	t.Run("status written after planning still executes", func(t *testing.T) {
		result, applies, err := hpaExecution(t, 5*time.Second, "status-written", func(h *autoscalingv2.HorizontalPodAutoscaler) {
			h.Status.CurrentReplicas, h.Status.DesiredReplicas = 4, 4
		})
		if err != nil || result.Status != "verified" || applies != 1 {
			t.Fatal(result, err, applies)
		}
	})
	t.Run("spec changed after planning denies", func(t *testing.T) {
		result, applies, err := hpaExecution(t, 5*time.Second, "spec-changed", nil)
		if err == nil || result.Stage != "precheck" || applies != 0 {
			t.Fatal(result, err, applies)
		}
	})
	t.Run("verified with headroom", func(t *testing.T) {
		result, applies, err := hpaExecution(t, 5*time.Second, "", func(h *autoscalingv2.HorizontalPodAutoscaler) {
			h.Status.CurrentReplicas, h.Status.DesiredReplicas = 4, 4
		})
		if err != nil || result.Status != "verified" || !result.Verified || result.VerificationSamples < 3 || applies != 1 || result.AvailableReplicas != 1 {
			t.Fatal(result, err, applies)
		}
	})
	t.Run("dry-run only", func(t *testing.T) {
		result, applies, err := hpaExecution(t, 5*time.Second, "dry-run", nil)
		if err != nil || result.Status != "dry-run-passed" || applies != 0 {
			t.Fatal(result, err, applies)
		}
	})
	t.Run("still pinned fails verification", func(t *testing.T) {
		result, applies, err := hpaExecution(t, 2*time.Second, "", func(h *autoscalingv2.HorizontalPodAutoscaler) {
			h.Status.CurrentReplicas, h.Status.DesiredReplicas = 5, 5
		})
		if err == nil || result.Verified || result.Stage != "verification" || applies != 1 || !strings.Contains(err.Error(), "still pinned") {
			t.Fatal(result, err, applies)
		}
	})
	t.Run("controller never reconciles", func(t *testing.T) {
		result, _, err := hpaExecution(t, 2*time.Second, "", func(h *autoscalingv2.HorizontalPodAutoscaler) {
			h.ResourceVersion = "2"
		})
		if err == nil || result.Verified || !strings.Contains(err.Error(), "not reconciled") {
			t.Fatal(result, err)
		}
	})
	t.Run("divergent apply rolled back", func(t *testing.T) {
		result, applies, err := hpaExecution(t, 5*time.Second, "divergent-rollback", nil)
		if err != nil || result.Status != "rolled-back" || !result.RolledBack || result.RecoveryStatus != "divergent" || applies != 2 {
			t.Fatal(result, err, applies)
		}
	})
	t.Run("second HPA in namespace denies", func(t *testing.T) {
		other := &autoscalingv2.HorizontalPodAutoscaler{ObjectMeta: metav1.ObjectMeta{Name: "aaa-other", Namespace: testNamespace}}
		result, applies, err := hpaExecution(t, 5*time.Second, "", nil, other)
		if err == nil || result.Verified || applies != 0 || result.Stage != "revalidation" {
			t.Fatal(result, err, applies)
		}
	})
	t.Run("quota without headroom denies", func(t *testing.T) {
		quota := &corev1.ResourceQuota{ObjectMeta: metav1.ObjectMeta{Name: "q", Namespace: testNamespace}, Status: corev1.ResourceQuotaStatus{
			Hard: corev1.ResourceList{corev1.ResourceRequestsCPU: apiresource.MustParse("100m")},
			Used: corev1.ResourceList{corev1.ResourceRequestsCPU: apiresource.MustParse("95m")},
		}}
		result, applies, err := hpaExecution(t, 5*time.Second, "", nil, quota)
		if err == nil || result.Verified || applies != 0 || !strings.Contains(err.Error(), "headroom") {
			t.Fatal(result, err, applies)
		}
	})
}

func TestExecuteRaiseHPAMaxRejectsChangedSpec(t *testing.T) {
	h := hpaFixture()
	p, key, state := hpaAuthority(t, h)
	plan := draftRaiseHPAMax(t, p)
	approval, err := Sign(plan, p, key, plan.ID, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	h.Spec.MinReplicas = int32p(2)
	verifier := fake.NewSimpleClientset(append([]runtime.Object{h, deploymentFixture(t)}, labNamespaceAndNode()...)...)
	executor := fake.NewSimpleClientset()
	identity(executor, executorIdentity(testNamespace))
	identity(verifier, verifierIdentity(testNamespace))
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	result, err := Execute(ctx, plan, p, approval, Clients{Executor: executor, Verifier: verifier, Cluster: p.Cluster}, state, func() (Policy, error) { return p, nil }, false)
	if err == nil || result.Stage != "precheck" || result.ApplyAttempted {
		t.Fatal(result, err)
	}
}

func TestCheckInitEnvironmentToleratesOnlyNamedHPA(t *testing.T) {
	ctx := context.Background()
	objects := append([]runtime.Object{hpaFixture()}, labNamespaceAndNode()...)
	c := Clients{Verifier: fake.NewSimpleClientset(objects...)}
	if CheckEnvironment(ctx, c, testNamespace, 0, nil, nil, "k8g-lab-control-plane") == nil {
		t.Fatal("plan-less environment check must still deny an HPA")
	}
	if err := CheckInitEnvironment(ctx, c, testNamespace, "k8g-lab-control-plane", []string{testHPAName}); err != nil {
		t.Fatal(err)
	}
	if CheckInitEnvironment(ctx, c, testNamespace, "k8g-lab-control-plane", []string{"other"}) == nil {
		t.Fatal("an HPA that is not a raise-hpa-max target must deny")
	}
}

func TestScopeForPlanAndGuardForHPA(t *testing.T) {
	p, _, _ := hpaAuthority(t, hpaFixture())
	plan := draftRaiseHPAMax(t, p)
	scope, err := ScopeForPlan(plan, p.Node)
	if err != nil {
		t.Fatal(err)
	}
	hpaPath := "/apis/autoscaling/v2/namespaces/" + testNamespace + "/horizontalpodautoscalers/" + testHPAName
	deployPath := "/apis/apps/v1/namespaces/" + testNamespace + "/deployments/" + testDeploymentName
	if scope.resourcePath() != hpaPath || scope.scaleTargetPath() != deployPath {
		t.Fatal("unexpected scope paths", scope.resourcePath(), scope.scaleTargetPath())
	}
	host := "127.0.0.1:6443"
	for _, path := range []string{hpaPath, deployPath} {
		g := &guard{next: fakeNext(t, []byte("{}"), 2), host: host, scope: scope}
		if _, err := g.RoundTrip(newRequest(t, http.MethodGet, "https://"+host+path, nil)); err != nil {
			t.Fatalf("verifier GET %s denied: %v", path, err)
		}
	}
	g := &guard{next: fakeNext(t, scope.Patch, int64(len(scope.Patch))), host: host, executor: true, scope: scope}
	if _, err := g.RoundTrip(newRequest(t, http.MethodPatch, "https://"+host+hpaPath+"?fieldManager=k8g-lab-executor", scope.Patch)); err != nil {
		t.Fatalf("executor PATCH on the HPA denied: %v", err)
	}
	g = &guard{next: fakeNext(t, scope.Patch, int64(len(scope.Patch))), host: host, executor: true, scope: scope}
	if _, err := g.RoundTrip(newRequest(t, http.MethodPatch, "https://"+host+deployPath+"?fieldManager=k8g-lab-executor", scope.Patch)); err == nil {
		t.Fatal("executor PATCH on the scale target accepted")
	}
	workloadScope, err := ScopeForPlan(draft(t, p), p.Node)
	if err != nil {
		t.Fatal(err)
	}
	g = &guard{next: fakeNext(t, []byte("{}"), 2), host: host, scope: workloadScope}
	if _, err := g.RoundTrip(newRequest(t, http.MethodGet, "https://"+host+hpaPath, nil)); err == nil {
		t.Fatal("a workload plan's verifier may not GET the HPA")
	}
}
