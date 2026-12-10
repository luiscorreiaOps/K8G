package remediation

import (
	"context"
	"errors"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	appsv1 "k8s.io/api/apps/v1"
	authenticationv1 "k8s.io/api/authentication/v1"
	autoscalingv2 "k8s.io/api/autoscaling/v2"
	corev1 "k8s.io/api/core/v1"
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
	for _, mode := range []string{"success", "dry-run-only", "wrong-identity", "changed-uid", "changed-version", "unhealthy", "pdb", "hpa", "quota", "limits", "denied-list", "dry-run-denied", "dry-run-extra-change", "policy-changed", "apply-unknown", "verify-recreated", "verify-timeout", "revoked-after-apply", "audit-unavailable"} {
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
			case "pdb":
				objects = append(objects, &policyv1.PodDisruptionBudget{ObjectMeta: meta})
			case "hpa":
				objects = append(objects, &autoscalingv2.HorizontalPodAutoscaler{ObjectMeta: meta})
			case "quota":
				objects = append(objects, &corev1.ResourceQuota{ObjectMeta: meta})
			case "limits":
				objects = append(objects, &corev1.LimitRange{ObjectMeta: meta})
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
			if mode == "success" {
				if err != nil || result.Status != "verified" || !result.ApprovalVerified || !result.IdentitiesVerified || result.VerificationSamples < 3 {
					t.Fatal(result, err)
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
			if mode == "apply-unknown" && result.Status != "apply-outcome-unknown" {
				t.Fatal(result)
			}
			if mode != "dry-run-only" && mode != "audit-unavailable" {
				if state.Consume(approval) == nil {
					t.Fatal("failed/successful attempt did not consume nonce")
				}
			}
		})
	}
}

func TestUnsafeFixtureRejected(t *testing.T) {
	// "command"/"env"/"resources"/"hook" are deliberately NOT in this list:
	// those were only unsafe under the earlier single-fixture exact-match
	// SafeTemplate; under the generalized, operator-configurable safety
	// PROPERTIES this function now enforces, an arbitrary command, env,
	// resource request/limit or lifecycle hook is legitimate and must stay
	// allowed (see engine.go's SafeTemplate doc comment).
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
	// The live object's own failureThreshold no longer matches the
	// baseline the plan was built against (any live drift, probe-related
	// or not, also changes the overall template digest -- these two
	// checks can never disagree, by construction) -- this must be
	// rejected, not quietly re-based onto the live value.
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
	// The live object's own memory limit no longer matches the baseline
	// the plan was built against (any live drift also changes the
	// overall template digest -- these two checks can never disagree, by
	// construction) -- this must be rejected, not quietly re-based onto
	// the live value.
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
