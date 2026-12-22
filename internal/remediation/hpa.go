package remediation

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/actionplan"
	"github.com/luiscorreiaOps/K8G/internal/domain"
	autoscalingv2 "k8s.io/api/autoscaling/v2"
	corev1 "k8s.io/api/core/v1"
	apiresource "k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"
	autoscalingv2client "k8s.io/client-go/kubernetes/typed/autoscaling/v2"
)

type hpaClient = autoscalingv2client.HorizontalPodAutoscalerInterface

// hpaVerificationAttempts bounds raise-hpa-max verification. Each attempt
// reads the HPA, and every third stable one also reads the scale target, so
// the loop stays within the guard's 80-call budget alongside the prechecks
// and the dependency check.
const hpaVerificationAttempts = 40

// hpaVerificationInterval spaces verification samples so the window (about
// two minutes) spans several HPA controller syncs and metrics-server windows;
// relief only shows once new replicas are ready and reporting.
var hpaVerificationInterval = 3 * time.Second

// scaleTarget is the live state of the Deployment or StatefulSet an HPA
// scales.
type scaleTarget struct {
	template    corev1.PodTemplateSpec
	labels      map[string]string
	annotations map[string]string
	owners      []metav1.OwnerReference
	available   int32
	healthErr   error
}

func readScaleTarget(ctx context.Context, verifier kubernetes.Interface, namespace, kind, name string) (scaleTarget, error) {
	switch kind {
	case "Deployment":
		d, err := verifier.AppsV1().Deployments(namespace).Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			return scaleTarget{}, err
		}
		return scaleTarget{template: d.Spec.Template, labels: d.Labels, annotations: d.Annotations, owners: d.OwnerReferences, available: d.Status.AvailableReplicas,
			healthErr: checkBaselineHealth(d.Status.ObservedGeneration, d.Generation, d.Status.AvailableReplicas, d.Status.ReadyReplicas, d.Status.UpdatedReplicas, d.Spec.Replicas)}, nil
	case "StatefulSet":
		s, err := verifier.AppsV1().StatefulSets(namespace).Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			return scaleTarget{}, err
		}
		return scaleTarget{template: s.Spec.Template, labels: s.Labels, annotations: s.Annotations, owners: s.OwnerReferences, available: s.Status.AvailableReplicas,
			healthErr: checkBaselineHealth(s.Status.ObservedGeneration, s.Generation, s.Status.AvailableReplicas, s.Status.ReadyReplicas, s.Status.UpdatedReplicas, s.Spec.Replicas)}, nil
	default:
		return scaleTarget{}, errors.New("HorizontalPodAutoscaler scale target must be a Deployment or StatefulSet")
	}
}

// checkLabScope verifies the labelled, restricted action-lab namespace and
// the lab node.
func checkLabScope(ctx context.Context, c Clients, namespace, nodeName string) error {
	ns, err := c.Verifier.CoreV1().Namespaces().Get(ctx, namespace, metav1.GetOptions{})
	if err != nil || ns.Labels["k8g.io/action-lab"] != "true" || ns.Labels["pod-security.kubernetes.io/enforce"] != "restricted" {
		return errors.New("dedicated action-lab namespace not verified")
	}
	node, err := c.Verifier.CoreV1().Nodes().Get(ctx, nodeName, metav1.GetOptions{})
	if err != nil || node.Labels["kubernetes.io/hostname"] != nodeName {
		return errors.New("dedicated lab node not verified")
	}
	return nil
}

// checkHPAEnvironment is CheckEnvironment for raise-hpa-max. Raising a
// ceiling replaces no Pod and changes no template, so PDBs and LimitRanges
// only need readable coverage. The target must be the namespace's only
// HPA, and a ResourceQuota must have headroom for extraPods more Pods with
// the scale target's per-Pod requests.
func checkHPAEnvironment(ctx context.Context, c Clients, namespace, nodeName, hpaName string, extraPods int64, containers []corev1.Container) error {
	if err := checkLabScope(ctx, c, namespace, nodeName); err != nil {
		return err
	}
	opts := metav1.ListOptions{Limit: 1}
	pdb, err := c.Verifier.PolicyV1().PodDisruptionBudgets(namespace).List(ctx, opts)
	if err != nil || pdb.Continue != "" {
		return errors.New("PDB coverage unavailable; laboratory policy denies")
	}
	hpa, err := c.Verifier.AutoscalingV2().HorizontalPodAutoscalers(namespace).List(ctx, opts)
	if err != nil || hpa.Continue != "" {
		return errors.New("HPA coverage unavailable; laboratory policy denies")
	}
	if len(hpa.Items) != 1 || hpa.Items[0].Name != hpaName {
		return errors.New("the target must be the only HorizontalPodAutoscaler in the lab namespace")
	}
	limits, err := c.Verifier.CoreV1().LimitRanges(namespace).List(ctx, opts)
	if err != nil || limits.Continue != "" {
		return errors.New("LimitRange coverage unavailable; laboratory policy denies")
	}
	quotas, err := c.Verifier.CoreV1().ResourceQuotas(namespace).List(ctx, opts)
	if err != nil || quotas.Continue != "" {
		return errors.New("quota coverage unavailable; laboratory policy denies")
	}
	if len(quotas.Items) != 0 {
		cpu, memory := podRequestsFootprint(containers)
		if cpu == "" && memory == "" {
			return errors.New("ResourceQuota coverage present; laboratory policy denies without an estimated resource footprint")
		}
		cpu, err = scaledQuantity(cpu, extraPods)
		if err != nil {
			return err
		}
		memory, err = scaledQuantity(memory, extraPods)
		if err != nil {
			return err
		}
		if err := checkQuotaHeadroom(quotas.Items[0], cpu, memory); err != nil {
			return err
		}
	}
	return nil
}

// scaledQuantity multiplies a per-Pod quantity by n; "" stays "".
func scaledQuantity(raw string, n int64) (string, error) {
	if raw == "" {
		return "", nil
	}
	q, err := apiresource.ParseQuantity(raw)
	if err != nil || n < 1 {
		return "", errors.New("cannot evaluate quota headroom: invalid estimated resource request")
	}
	total := apiresource.Quantity{Format: q.Format}
	for i := int64(0); i < n; i++ {
		total.Add(q)
	}
	return total.String(), nil
}

// hpaRaiseRelieved is the raise-hpa-max verifier for one HPA sample. The
// controller must have written status since the raise (a resourceVersion
// other than the applied one, and observedGeneration when reported), still
// be able to scale, and either want fewer replicas than the raised ceiling
// or report every Resource utilization at or below its target.
func hpaRaiseRelieved(h *autoscalingv2.HorizontalPodAutoscaler, appliedResourceVersion string) error {
	if h.ResourceVersion == appliedResourceVersion {
		return errors.New("HorizontalPodAutoscaler controller has not reconciled since the raise")
	}
	if g := h.Status.ObservedGeneration; g != nil && *g < h.Generation {
		return errors.New("HorizontalPodAutoscaler controller has not observed the raised maxReplicas")
	}
	for _, c := range h.Status.Conditions {
		if (c.Type == autoscalingv2.AbleToScale || c.Type == autoscalingv2.ScalingActive) && c.Status == corev1.ConditionFalse {
			return fmt.Errorf("HorizontalPodAutoscaler reports %s=False (%s)", c.Type, c.Reason)
		}
	}
	if h.Status.DesiredReplicas < h.Spec.MaxReplicas {
		return nil
	}
	targets := map[corev1.ResourceName]int32{}
	for _, m := range h.Spec.Metrics {
		if m.Type == autoscalingv2.ResourceMetricSourceType && m.Resource != nil && m.Resource.Target.AverageUtilization != nil {
			targets[m.Resource.Name] = *m.Resource.Target.AverageUtilization
		}
	}
	checked := 0
	for _, m := range h.Status.CurrentMetrics {
		if m.Type != autoscalingv2.ResourceMetricSourceType || m.Resource == nil || m.Resource.Current.AverageUtilization == nil {
			continue
		}
		target, ok := targets[m.Resource.Name]
		if !ok {
			continue
		}
		if *m.Resource.Current.AverageUtilization > target {
			return fmt.Errorf("HorizontalPodAutoscaler is still pinned at its raised maxReplicas (%d) with %s utilization above target", h.Spec.MaxReplicas, m.Resource.Name)
		}
		checked++
	}
	if checked == 0 || checked != len(targets) {
		return fmt.Errorf("HorizontalPodAutoscaler is still pinned at its raised maxReplicas (%d)", h.Spec.MaxReplicas)
	}
	return nil
}

func runHPA(ctx context.Context, plan actionplan.Plan, policy Policy, approval Approval, target Target, patch []byte, c Clients, reload func() (Policy, error), dryRunOnly bool, _ int64, result *Result, fail failFunc, state *State) (Result, error) {
	if plan.Operation != "raise-hpa-max" {
		return fail("precheck", "only raise-hpa-max is supported for a HorizontalPodAutoscaler")
	}
	hpas := c.Verifier.AutoscalingV2().HorizontalPodAutoscalers(policy.Namespace)
	before, getErr := hpas.Get(ctx, plan.Target.Name, metav1.GetOptions{})
	if getErr != nil {
		return fail("precheck", "target read failed")
	}
	// No resourceVersion pin: the controller's status writes must not
	// invalidate a plan awaiting human approval. The spec digest below and
	// the patch's own tests pin everything that matters (see hpaMaxPatch).
	if string(before.UID) != plan.Target.UID || before.DeletionTimestamp != nil {
		return fail("precheck", "target UID changed; replan required")
	}
	if HPASpecDigest(before.Spec) != target.TemplateDigest || int64(before.Spec.MaxReplicas) != plan.BeforeMaxReplicas {
		return fail("precheck", "target spec or maxReplicas changed; replan required")
	}
	if err := checkOwnershipAndGitOps(before.Labels, before.Annotations, before.OwnerReferences); err != nil {
		return fail("precheck", err.Error())
	}
	ref, baseline := before.Spec.ScaleTargetRef, plan.Baseline.Observation.HPATargetRef
	if baseline == nil || ref.APIVersion != "apps/v1" || ref.Kind != baseline.Kind || ref.Name != baseline.Name {
		return fail("precheck", "scale target changed; replan required")
	}
	workload, err := readScaleTarget(ctx, c.Verifier, policy.Namespace, ref.Kind, ref.Name)
	if err != nil {
		return fail("precheck", "scale target read failed")
	}
	if err := SafeTemplate(workload.template); err != nil {
		return fail("precheck", "scale target: "+err.Error())
	}
	if err := checkOwnershipAndGitOps(workload.labels, workload.annotations, workload.owners); err != nil {
		return fail("precheck", "scale target: "+err.Error())
	}
	afterMax, err := replicaCount(plan.AfterMaxReplicas)
	if err != nil {
		return fail("precheck", err.Error())
	}
	expected := *before.Spec.DeepCopy()
	expected.MaxReplicas = afterMax
	expectedHash := domain.Hash(expected)
	beforeSpecHash := domain.Hash(before.Spec)
	sameObject := func(h *autoscalingv2.HorizontalPodAutoscaler) bool {
		return h != nil && h.Namespace == before.Namespace && h.Name == before.Name && h.UID == before.UID && h.DeletionTimestamp == nil &&
			domain.Hash(h.Labels) == domain.Hash(before.Labels) && domain.Hash(h.Annotations) == domain.Hash(before.Annotations) && domain.Hash(h.OwnerReferences) == domain.Hash(before.OwnerReferences)
	}
	matches := func(h *autoscalingv2.HorizontalPodAutoscaler) bool {
		return sameObject(h) && domain.Hash(h.Spec) == expectedHash
	}
	beforeMatches := func(h *autoscalingv2.HorizontalPodAutoscaler) bool {
		return sameObject(h) && domain.Hash(h.Spec) == beforeSpecHash
	}
	executor := c.Executor.AutoscalingV2().HorizontalPodAutoscalers(policy.Namespace)
	simulated, patchErr := executor.Patch(ctx, plan.Target.Name, types.JSONPatchType, patch, dryRunOptions())
	if patchErr != nil || !matches(simulated) {
		return fail("dry-run", "server dry-run failed or returned an unexpected change")
	}
	result.DryRunPassed = true
	if err := checkPolicyStillValid(policy, reload); err != nil {
		return fail("revalidation", err.Error())
	}
	if err := checkHPAEnvironment(ctx, c, policy.Namespace, policy.Node, plan.Target.Name, plan.AfterMaxReplicas-plan.BeforeMaxReplicas, allContainers(workload.template)); err != nil {
		return fail("revalidation", err.Error())
	}
	current, getErr := hpas.Get(ctx, plan.Target.Name, metav1.GetOptions{})
	if getErr != nil {
		return fail("revalidation", "cannot re-read target")
	}
	if string(current.UID) != plan.Target.UID || current.ResourceVersion != before.ResourceVersion || current.DeletionTimestamp != nil {
		return fail("revalidation", "target changed; replan required")
	}
	if dryRunOnly {
		result.Status = "dry-run-passed"
		result.Stage = "complete"
		return *result, nil
	}
	if err := VerifyApproval(plan, policy, approval, time.Now().UTC()); err != nil {
		return fail("revalidation", err.Error())
	}
	result.Stage = "apply"
	result.ApplyAttempted = true
	if err := state.Audit(*result, "before-apply"); err != nil {
		result.ApplyAttempted = false
		return fail("audit", "cannot persist pre-apply audit; no live patch sent")
	}
	applied, patchErr := executor.Patch(ctx, plan.Target.Name, types.JSONPatchType, patch, applyOptions())
	if patchErr != nil || !matches(applied) {
		result.Status = "apply-outcome-unknown"
		observed, verifyErr := hpas.Get(ctx, plan.Target.Name, metav1.GetOptions{})
		if verifyErr != nil {
			return fail("recovery", "independent re-observation failed; outcome remains unknown, no new action taken")
		}
		switch {
		case matches(observed):
			result.RecoveryStatus = "confirmed-applied"
			applied = observed
		case beforeMatches(observed):
			result.RecoveryStatus = "confirmed-not-applied"
			return fail("recovery", "write never took effect; target unchanged, draft a fresh plan")
		default:
			result.RecoveryStatus = "divergent"
			return rollbackHPA(ctx, plan, policy, approval, observed, before, beforeMatches, executor, hpas, reload, result, fail)
		}
	}
	return verifyHPARaise(ctx, plan, policy, applied, matches, hpas, c.Verifier, ref, reload, result, fail)
}

// rollbackHPA restores BeforeMaxReplicas after a divergent, unconfirmed
// apply, only when the approval pre-authorized it.
func rollbackHPA(ctx context.Context, plan actionplan.Plan, policy Policy, approval Approval, observed, before *autoscalingv2.HorizontalPodAutoscaler, beforeMatches func(*autoscalingv2.HorizontalPodAutoscaler) bool, executor, hpas hpaClient, reload func() (Policy, error), result *Result, fail failFunc) (Result, error) {
	if !approval.AllowRollback {
		return fail("recovery", "target diverged from both the expected and prior state; rollback requires a pre-authorized approval")
	}
	if observed.UID != before.UID || observed.DeletionTimestamp != nil {
		return fail("recovery", "same object no longer live; rollback denied")
	}
	if err := checkOwnershipAndGitOps(observed.Labels, observed.Annotations, observed.OwnerReferences); err != nil {
		return fail("recovery", "rollback denied: "+err.Error())
	}
	rollback, err := buildRollbackPatch(plan, string(observed.UID), observed.ResourceVersion)
	if err != nil {
		return fail("recovery", err.Error())
	}
	rolledBack, rbErr := executor.Patch(ctx, plan.Target.Name, types.JSONPatchType, rollback, applyOptions())
	if rbErr != nil || !beforeMatches(rolledBack) {
		return fail("recovery", "rollback attempt failed or produced an unexpected result; do not retry automatically")
	}
	result.Stage = "rollback-verification"
	stable := 0
	for attempts := 0; attempts < hpaVerificationAttempts; attempts++ {
		if err := checkPolicyStillValid(policy, reload); err != nil {
			return fail("rollback-verification", err.Error())
		}
		rb, err := hpas.Get(ctx, plan.Target.Name, metav1.GetOptions{})
		if err != nil {
			return fail("rollback-verification", "independent read failed after rollback")
		}
		if !beforeMatches(rb) || rb.Generation != rolledBack.Generation {
			return fail("rollback-verification", "target changed externally during rollback verification")
		}
		stable++
		if stable >= 3 {
			result.RolledBack = true
			result.Status = "rolled-back"
			result.Stage = "complete"
			return *result, nil
		}
		if err := waitTick(ctx); err != nil {
			return fail("rollback-verification", err.Error())
		}
	}
	return fail("rollback-verification", "rollback verification request budget exhausted")
}

// verifyHPARaise requires three consecutive samples in which the HPA still
// carries the approved spec and hpaRaiseRelieved holds, followed by a fully
// available scale target.
func verifyHPARaise(ctx context.Context, plan actionplan.Plan, policy Policy, applied *autoscalingv2.HorizontalPodAutoscaler, matches func(*autoscalingv2.HorizontalPodAutoscaler) bool, hpas hpaClient, verifier kubernetes.Interface, ref autoscalingv2.CrossVersionObjectReference, reload func() (Policy, error), result *Result, fail failFunc) (Result, error) {
	result.Status = "verification-failed"
	result.Stage = "verification"
	reason := "verification request budget exhausted"
	stable := 0
	for attempts := 0; attempts < hpaVerificationAttempts; attempts++ {
		if err := checkPolicyStillValid(policy, reload); err != nil {
			return fail("verification", err.Error())
		}
		observed, err := hpas.Get(ctx, plan.Target.Name, metav1.GetOptions{})
		if err != nil {
			return fail("verification", "independent read failed after apply")
		}
		if !matches(observed) || observed.Generation != applied.Generation {
			return fail("verification", "target changed externally during verification")
		}
		result.VerificationSamples++
		result.ObservedReplicas = observed.Status.CurrentReplicas
		if err := hpaRaiseRelieved(observed, applied.ResourceVersion); err != nil {
			reason = err.Error()
			stable = 0
		} else {
			stable++
		}
		if stable >= 3 {
			workload, err := readScaleTarget(ctx, verifier, policy.Namespace, ref.Kind, ref.Name)
			if err != nil {
				return fail("verification", "independent read of the scale target failed")
			}
			result.AvailableReplicas = workload.available
			if workload.healthErr == nil {
				result.Verified = true
				result.Status = "verified"
				result.Stage = "complete"
				return *result, nil
			}
			reason = "scale target is not fully available: " + workload.healthErr.Error()
			stable = 0
		}
		if err := waitInterval(ctx, hpaVerificationInterval); err != nil {
			return fail("verification", reason+"; "+err.Error())
		}
	}
	return fail("verification", reason)
}
