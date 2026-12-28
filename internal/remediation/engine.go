package remediation

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"reflect"
	"strconv"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/actionplan"
	"github.com/luiscorreiaOps/K8G/internal/domain"
	appsv1 "k8s.io/api/apps/v1"
	autoscalingv2 "k8s.io/api/autoscaling/v2"
	corev1 "k8s.io/api/core/v1"
	policyv1 "k8s.io/api/policy/v1"
	apiresource "k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/types"
)

type Result struct {
	ApprovalVerified   bool `json:"approvalVerified"`
	IdentitiesVerified bool `json:"identitiesVerified"`
	// ClusterGuardVerified is true once the policy's cluster guard was
	// found applied and current (only checked when required).
	ClusterGuardVerified bool      `json:"clusterGuardVerified,omitempty"`
	ApproverKeyID        string    `json:"approverKeyID,omitempty"`
	ApprovalNonce        string    `json:"approvalNonce,omitempty"`
	VerificationSamples  int       `json:"verificationSamples"`
	Version              string    `json:"version"`
	AttemptID            string    `json:"attemptID"`
	PlanID               string    `json:"planID"`
	PolicyDigest         string    `json:"policyDigest"`
	Status               string    `json:"status"`
	Stage                string    `json:"stage"`
	StartedAt            time.Time `json:"startedAt"`
	FinishedAt           time.Time `json:"finishedAt,omitempty"`
	// RequestedBy is who asked for this attempt (see WithRequester).
	RequestedBy       string `json:"requestedBy,omitempty"`
	Executor          string `json:"executor"`
	Verifier          string `json:"verifier"`
	DryRunPassed      bool   `json:"dryRunPassed"`
	ApplyAttempted    bool   `json:"applyAttempted"`
	Verified          bool   `json:"verified"`
	ObservedReplicas  int32  `json:"observedReplicas"`
	AvailableReplicas int32  `json:"availableReplicas"`
	Detail            string `json:"detail,omitempty"`
	// PrevHash is the SHA-256 (hex) of the previous audit record's bytes,
	// empty for the first record (see State.Audit). Editing or removing a
	// record breaks the next record's PrevHash.
	PrevHash string `json:"prevHash,omitempty"`
	// BreakGlass/Reason copy the consumed Approval, so the audit trail
	// shows which attempts bypassed normal review and why.
	BreakGlass bool   `json:"breakGlass,omitempty"`
	Reason     string `json:"reason,omitempty"`
	// RecoveryStatus/RolledBack are set only when the apply response could
	// not confirm the outcome and the target was re-observed:
	// "confirmed-applied" (verification continues normally),
	// "confirmed-not-applied" (target unchanged, nothing to roll back) or
	// "divergent" (matches neither expected nor prior state; rolled back
	// only if Approval.AllowRollback was set).
	RecoveryStatus string `json:"recoveryStatus,omitempty"`
	RolledBack     bool   `json:"rolledBack,omitempty"`
	// ApproverKeyIDs lists every signer of a multi-party approval, the
	// creator (ApproverKeyID) first, then each co-signer in signing order.
	ApproverKeyIDs []string `json:"approverKeyIDs,omitempty"`
}

// SafeTemplate enforces pod-template safety properties: no host
// namespaces, no automounted ServiceAccount token, every container
// non-root, unprivileged, without privilege escalation, with all
// capabilities dropped and none added, and no hostPath volumes.
func SafeTemplate(spec corev1.PodTemplateSpec) error {
	p := spec.Spec
	if p.HostNetwork || p.HostPID || p.HostIPC {
		return errors.New("host namespace access is never permitted for a lab-managed template")
	}
	if p.AutomountServiceAccountToken == nil || *p.AutomountServiceAccountToken {
		return errors.New("pod template must explicitly set automountServiceAccountToken: false")
	}
	for _, c := range append(append([]corev1.Container{}, p.InitContainers...), p.Containers...) {
		s := c.SecurityContext
		if s == nil || s.AllowPrivilegeEscalation == nil || *s.AllowPrivilegeEscalation || s.RunAsNonRoot == nil || !*s.RunAsNonRoot || (s.Privileged != nil && *s.Privileged) || (s.RunAsUser != nil && *s.RunAsUser == 0) {
			return errors.New("every container must run non-root, non-privileged, without privilege escalation")
		}
		if s.Capabilities == nil || !reflect.DeepEqual(s.Capabilities.Drop, []corev1.Capability{"ALL"}) || len(s.Capabilities.Add) > 0 {
			return errors.New("every container must drop ALL capabilities and add none")
		}
	}
	for _, v := range p.Volumes {
		if v.HostPath != nil {
			return errors.New("hostPath volumes are never permitted for a lab-managed template")
		}
	}
	return nil
}

// CheckEnvironment first verifies that namespace is a labelled, restricted
// action-lab namespace and that nodeName is the lab node, then evaluates
// policy health signals for a plan that results in afterReplicas (0 for
// non-scale operations) and, when known, the pod labels and containers
// (init and regular) it produces:
//   - HorizontalPodAutoscaler: a scale-up must stay within the HPA's
//     [min,max].
//   - PodDisruptionBudget: see checkPDBSafety. With podLabels nil (no live
//     target read yet), any PDB denies.
//   - LimitRange: see checkLimitRangeSafety. With containers nil, any
//     LimitRange denies.
//   - ResourceQuota: a scale-up's additional per-Pod requests must fit the
//     remaining requests.cpu/requests.memory headroom.
func CheckEnvironment(ctx context.Context, c Clients, namespace string, afterReplicas int64, podLabels map[string]string, containers []corev1.Container, nodeName string) error {
	return checkEnvironment(ctx, c, namespace, afterReplicas, podLabels, containers, nodeName, nil)
}

// CheckInitEnvironment is the plan-less CheckEnvironment that
// "lab-remediate init" runs, except that a HorizontalPodAutoscaler named in
// hpaTargets (a raise-hpa-max target) does not deny. Every plan is still
// checked against the full environment at execution time.
func CheckInitEnvironment(ctx context.Context, c Clients, namespace, nodeName string, hpaTargets []string) error {
	return checkEnvironment(ctx, c, namespace, 0, nil, nil, nodeName, hpaTargets)
}

func checkEnvironment(ctx context.Context, c Clients, namespace string, afterReplicas int64, podLabels map[string]string, containers []corev1.Container, nodeName string, allowedHPAs []string) error {
	if err := checkLabScope(ctx, c, namespace, nodeName); err != nil {
		return err
	}
	// The transport guard only allows these namespace-scoped lists with
	// exactly "limit=1", so every call here must set it.
	opts := metav1.ListOptions{Limit: 1}
	pdb, err := c.Verifier.PolicyV1().PodDisruptionBudgets(namespace).List(ctx, opts)
	if err != nil || pdb.Continue != "" {
		return errors.New("PDB coverage unavailable; laboratory policy denies")
	}
	if len(pdb.Items) != 0 {
		if podLabels == nil {
			return errors.New("PDB coverage unavailable or nonempty; laboratory policy denies")
		}
		if err := checkPDBSafety(pdb.Items, podLabels, afterReplicas); err != nil {
			return err
		}
	}
	hpa, err := c.Verifier.AutoscalingV2().HorizontalPodAutoscalers(namespace).List(ctx, metav1.ListOptions{Limit: 1})
	if err != nil || hpa.Continue != "" {
		return errors.New("HPA coverage unavailable; laboratory policy denies")
	}
	if len(hpa.Items) != 0 && !(len(hpa.Items) == 1 && containsString(allowedHPAs, hpa.Items[0].Name)) {
		if afterReplicas <= 0 {
			return errors.New("an HPA governs this namespace; laboratory policy denies non-scale operations alongside it")
		}
		for _, h := range hpa.Items {
			if err := checkHPABounds(h, afterReplicas); err != nil {
				return err
			}
		}
	}
	limits, err := c.Verifier.CoreV1().LimitRanges(namespace).List(ctx, opts)
	if err != nil || limits.Continue != "" {
		return errors.New("LimitRange coverage unavailable; laboratory policy denies")
	}
	if len(limits.Items) != 0 {
		if containers == nil {
			return errors.New("LimitRange coverage unavailable or nonempty; laboratory policy denies")
		}
		if err := checkLimitRangeSafety(limits.Items, containers); err != nil {
			return err
		}
	}
	quotas, err := c.Verifier.CoreV1().ResourceQuotas(namespace).List(ctx, opts)
	if err != nil || quotas.Continue != "" {
		return errors.New("quota coverage unavailable; laboratory policy denies")
	}
	if len(quotas.Items) != 0 {
		if afterReplicas <= 0 {
			return errors.New("a ResourceQuota governs this namespace; laboratory policy denies non-scale operations alongside it")
		}
		estimatedPodCPU, estimatedPodMemory := podRequestsFootprint(containers)
		if estimatedPodCPU == "" && estimatedPodMemory == "" {
			return errors.New("ResourceQuota coverage present; laboratory policy denies without an estimated resource footprint")
		}
		if err := checkQuotaHeadroom(quotas.Items[0], estimatedPodCPU, estimatedPodMemory); err != nil {
			return err
		}
	}
	return nil
}

// checkPDBSafety denies a non-scale-up operation (which replaces pods) when
// a PodDisruptionBudget selecting the target's pods allows zero further
// disruptions. A scale-up is never denied. PDBs that do not select the
// pods are ignored; a nil selector matches nothing, and an unparsable
// selector denies.
func checkPDBSafety(pdbs []policyv1.PodDisruptionBudget, podLabels map[string]string, afterReplicas int64) error {
	if afterReplicas > 0 {
		return nil
	}
	set := labels.Set(podLabels)
	for _, p := range pdbs {
		sel, err := metav1.LabelSelectorAsSelector(p.Spec.Selector)
		if err != nil {
			return fmt.Errorf("PodDisruptionBudget %q has an unparsable selector; laboratory policy denies", p.Name)
		}
		if !sel.Matches(set) {
			continue
		}
		if p.Status.DisruptionsAllowed <= 0 {
			return fmt.Errorf("PodDisruptionBudget %q allows zero further disruptions for this target's pods", p.Name)
		}
	}
	return nil
}

// checkLimitRangeSafety denies unless every LimitRange item is a
// Container-scoped cpu/memory min/max and every container satisfies it.
// Pod-scoped items, request/limit ratios and other resources are denied:
// evaluating them would require replicating admission defaulting.
// containers should include init containers.
func checkLimitRangeSafety(limitRanges []corev1.LimitRange, containers []corev1.Container) error {
	for _, lr := range limitRanges {
		for _, item := range lr.Spec.Limits {
			if item.Type != corev1.LimitTypeContainer {
				return fmt.Errorf("LimitRange %q scopes a limit outside Container; laboratory policy denies", lr.Name)
			}
			if len(item.MaxLimitRequestRatio) != 0 {
				return fmt.Errorf("LimitRange %q sets a limit/request ratio bound; laboratory policy denies", lr.Name)
			}
			for name := range item.Min {
				if name != corev1.ResourceCPU && name != corev1.ResourceMemory {
					return fmt.Errorf("LimitRange %q bounds %s, which laboratory policy does not evaluate", lr.Name, name)
				}
			}
			for name := range item.Max {
				if name != corev1.ResourceCPU && name != corev1.ResourceMemory {
					return fmt.Errorf("LimitRange %q bounds %s, which laboratory policy does not evaluate", lr.Name, name)
				}
			}
			for _, c := range containers {
				if err := checkContainerAgainstLimitRangeItem(c, item); err != nil {
					return fmt.Errorf("LimitRange %q: %w", lr.Name, err)
				}
			}
		}
	}
	return nil
}

// checkContainerAgainstLimitRangeItem requires an explicit request/limit
// for every bound the item sets. A missing value would be filled by
// admission defaulting, which is not replicated here, so it denies.
func checkContainerAgainstLimitRangeItem(c corev1.Container, item corev1.LimitRangeItem) error {
	for _, res := range []corev1.ResourceName{corev1.ResourceCPU, corev1.ResourceMemory} {
		min, hasMin := item.Min[res]
		max, hasMax := item.Max[res]
		if !hasMin && !hasMax {
			continue
		}
		req, hasReq := c.Resources.Requests[res]
		lim, hasLim := c.Resources.Limits[res]
		if hasMin {
			if !hasReq {
				return fmt.Errorf("container %q has no explicit %s request to evaluate against a minimum", c.Name, res)
			}
			if req.Cmp(min) < 0 {
				return fmt.Errorf("container %q requests %s below minimum %s", c.Name, res, min.String())
			}
			if hasLim && lim.Cmp(min) < 0 {
				return fmt.Errorf("container %q limits %s below minimum %s", c.Name, res, min.String())
			}
		}
		if hasMax {
			if !hasLim {
				return fmt.Errorf("container %q has no explicit %s limit to evaluate against a maximum", c.Name, res)
			}
			if lim.Cmp(max) > 0 {
				return fmt.Errorf("container %q limits %s above maximum %s", c.Name, res, max.String())
			}
		}
	}
	return nil
}

// podRequestsFootprint sums the containers' requests.cpu and
// requests.memory, the per-Pod footprint of one more replica. Summing init
// and regular containers overestimates Kubernetes' formula
// (max(sum(regular), max(init))), which only makes the quota check
// stricter. A resource no container requests returns "", which
// checkQuotaHeadroom skips.
func podRequestsFootprint(containers []corev1.Container) (cpu, memory string) {
	var totalCPU, totalMemory apiresource.Quantity
	var sawCPU, sawMemory bool
	for _, c := range containers {
		if q, ok := c.Resources.Requests[corev1.ResourceCPU]; ok {
			totalCPU.Add(q)
			sawCPU = true
		}
		if q, ok := c.Resources.Requests[corev1.ResourceMemory]; ok {
			totalMemory.Add(q)
			sawMemory = true
		}
	}
	if sawCPU {
		cpu = totalCPU.String()
	}
	if sawMemory {
		memory = totalMemory.String()
	}
	return cpu, memory
}

// checkHPABounds denies a scale-up outside the HPA's min/max, which the HPA
// would otherwise fight.
func checkHPABounds(h autoscalingv2.HorizontalPodAutoscaler, afterReplicas int64) error {
	min := int64(1)
	if h.Spec.MinReplicas != nil {
		min = int64(*h.Spec.MinReplicas)
	}
	max := int64(h.Spec.MaxReplicas)
	if afterReplicas < min || afterReplicas > max {
		return fmt.Errorf("requested replicas fall outside HorizontalPodAutoscaler %q's own [%d,%d] bounds", h.Name, min, max)
	}
	return nil
}

// checkQuotaHeadroom denies a scale-up if one more Pod with the estimated
// requests would exceed the quota's requests.cpu/requests.memory hard
// limit. It conservatively ignores requests that may be released
// concurrently. Empty estimates skip that resource.
func checkQuotaHeadroom(q corev1.ResourceQuota, estimatedCPU, estimatedMemory string) error {
	for _, item := range []struct {
		name      corev1.ResourceName
		estimated string
	}{{corev1.ResourceRequestsCPU, estimatedCPU}, {corev1.ResourceRequestsMemory, estimatedMemory}} {
		if item.estimated == "" {
			continue
		}
		hard, hasHard := q.Status.Hard[item.name]
		if !hasHard {
			continue
		}
		used := q.Status.Used[item.name]
		add, err := apiresource.ParseQuantity(item.estimated)
		if err != nil {
			return errors.New("cannot evaluate quota headroom: invalid estimated resource request")
		}
		projected := used.DeepCopy()
		projected.Add(add)
		if projected.Cmp(hard) > 0 {
			return fmt.Errorf("ResourceQuota %q has no headroom left for %s (used %s + projected %s > hard %s)", q.Name, item.name, used.String(), add.String(), hard.String())
		}
	}
	return nil
}

// checkBaselineHealth denies acting on a workload that has not converged:
// verification could not then tell a failed change from a pre-existing
// failure. want is nil when there is no replica target to compare.
func checkBaselineHealth(observedGeneration, generation int64, available, ready, updated int32, want *int32) error {
	if observedGeneration < generation {
		return errors.New("baseline workload is not fully observed")
	}
	if want != nil && (available != *want || ready != *want || updated != *want) {
		return errors.New("baseline workload is not fully available")
	}
	return nil
}

// checkBaselineOrOOM is checkBaselineHealth, with one exception: a
// bump-memory-limit plan that names its Pods (plan.PodSelector) may run
// on an unavailable baseline when the OOM it fixes is what keeps it
// down. That needs a fully observed, fully rolled-out workload whose live
// selector is the plan's and a complete Pod list. Of the listed Pods
// only the workload's own count (owner): every one that is not Ready
// must be down because the planned container was OOMKilled (downByOOM),
// at least one must be, and the Ready ones and the OOM-down ones must
// add up to the replicas the workload wants, so no replica is missing
// for a reason the bump does not address (a quota, a node, a pull).
// Anything else keeps the baseline rule.
func checkBaselineOrOOM(ctx context.Context, c Clients, namespace string, plan actionplan.Plan, owner PodOwner, selector *metav1.LabelSelector, observedGeneration, generation int64, available, ready, updated int32, want *int32) error {
	healthErr := checkBaselineHealth(observedGeneration, generation, available, ready, updated, want)
	if healthErr == nil || plan.Operation != "bump-memory-limit" || plan.PodSelector == "" || observedGeneration < generation {
		return healthErr
	}
	if want == nil || updated != *want {
		return errors.New("baseline workload is not fully available and not fully rolled out")
	}
	if selector == nil || len(selector.MatchExpressions) != 0 || PodSelectorForMatchLabels(selector.MatchLabels) != plan.PodSelector {
		return errors.New("plan pod selector does not match the live workload; replan required")
	}
	pods, err := c.Verifier.CoreV1().Pods(namespace).List(ctx, metav1.ListOptions{LabelSelector: plan.PodSelector, Limit: PodListLimit})
	if err != nil {
		return errors.New("baseline workload is not fully available and its Pods cannot be read")
	}
	if pods.Continue != "" {
		return errors.New("baseline workload is not fully available and has too many Pods to confirm the cause")
	}
	now := time.Now()
	readyPods, oomDown := 0, 0
	for i := range pods.Items {
		pod := &pods.Items[i]
		if pod.DeletionTimestamp != nil || !owner.owns(pod) {
			continue
		}
		if podReady(pod) {
			readyPods++
			continue
		}
		down := false
		for _, cs := range pod.Status.ContainerStatuses {
			if cs.Name == plan.ContainerName {
				down = downByOOM(cs, now)
			}
		}
		if !down {
			return errors.New("baseline workload is not fully available for a reason other than an OOMKilled " + plan.ContainerName + " container")
		}
		oomDown++
	}
	if oomDown == 0 {
		return healthErr
	}
	if readyPods+oomDown < int(*want) {
		return fmt.Errorf("baseline workload wants %d replicas but has %d Ready and %d down by OOM; the missing ones are not explained by an OOM", *want, readyPods, oomDown)
	}
	return nil
}

func podReady(pod *corev1.Pod) bool {
	for _, cond := range pod.Status.Conditions {
		if cond.Type == corev1.PodReady {
			return cond.Status == corev1.ConditionTrue
		}
	}
	return false
}

// checkProbeFixPrecondition re-verifies against the live containers what
// BuildProbeFix required: the named container at ContainerIndex with a
// liveness probe at BeforeFailureThreshold. The TemplateDigest check
// already implies this; repeating it keeps the mutate closure free of
// index or nil-pointer panics.
func checkProbeFixPrecondition(plan actionplan.Plan, containers []corev1.Container) error {
	if plan.ContainerIndex < 0 || plan.ContainerIndex >= len(containers) {
		return errors.New("container index no longer exists; replan required")
	}
	c := containers[plan.ContainerIndex]
	if c.Name != plan.ContainerName {
		return errors.New("container at this index no longer matches; replan required")
	}
	if c.LivenessProbe == nil || c.LivenessProbe.FailureThreshold != plan.BeforeFailureThreshold {
		return errors.New("liveness probe failureThreshold changed; replan required")
	}
	return nil
}

// checkMemoryBumpPrecondition re-verifies that the named container at
// ContainerIndex still has a memory limit equal (by Cmp, so "512Mi" equals
// "536870912") to BeforeMemoryLimit. Like checkProbeFixPrecondition, it
// keeps the mutate closure panic-free.
func checkMemoryBumpPrecondition(plan actionplan.Plan, containers []corev1.Container) error {
	if plan.ContainerIndex < 0 || plan.ContainerIndex >= len(containers) {
		return errors.New("container index no longer exists; replan required")
	}
	c := containers[plan.ContainerIndex]
	if c.Name != plan.ContainerName {
		return errors.New("container at this index no longer matches; replan required")
	}
	before, err := apiresource.ParseQuantity(plan.BeforeMemoryLimit)
	if err != nil {
		return errors.New("plan has no valid prior memory limit")
	}
	live, ok := c.Resources.Limits[corev1.ResourceMemory]
	if !ok || live.Cmp(before) != 0 {
		return errors.New("memory limit changed; replan required")
	}
	return nil
}

// checkCPUBumpPrecondition re-verifies that the named container at
// ContainerIndex still has a CPU request equal (by Cmp, so "500m" equals
// "0.5") to BeforeCPURequest.
func checkCPUBumpPrecondition(plan actionplan.Plan, containers []corev1.Container) error {
	if plan.ContainerIndex < 0 || plan.ContainerIndex >= len(containers) {
		return errors.New("container index no longer exists; replan required")
	}
	c := containers[plan.ContainerIndex]
	if c.Name != plan.ContainerName {
		return errors.New("container at this index no longer matches; replan required")
	}
	before, err := apiresource.ParseQuantity(plan.BeforeCPURequest)
	if err != nil {
		return errors.New("plan has no valid prior CPU request")
	}
	live, ok := c.Resources.Requests[corev1.ResourceCPU]
	if !ok || live.Cmp(before) != 0 {
		return errors.New("CPU request changed; replan required")
	}
	return nil
}

// checkCPULimitBumpPrecondition re-verifies that the named container at
// ContainerIndex still has a CPU limit equal (by Cmp) to BeforeCPULimit,
// so a limit changed since the plan was drafted forces a replan instead of
// being overwritten.
func checkCPULimitBumpPrecondition(plan actionplan.Plan, containers []corev1.Container) error {
	if plan.ContainerIndex < 0 || plan.ContainerIndex >= len(containers) {
		return errors.New("container index no longer exists; replan required")
	}
	c := containers[plan.ContainerIndex]
	if c.Name != plan.ContainerName {
		return errors.New("container at this index no longer matches; replan required")
	}
	before, err := apiresource.ParseQuantity(plan.BeforeCPULimit)
	if err != nil {
		return errors.New("plan has no valid prior CPU limit")
	}
	live, ok := c.Resources.Limits[corev1.ResourceCPU]
	if !ok || live.Cmp(before) != 0 {
		return errors.New("CPU limit changed; replan required")
	}
	return nil
}

// checkMemoryRequestBumpPrecondition re-verifies that the named container
// at ContainerIndex still has a memory request equal (by Cmp) to
// BeforeMemoryRequest, and that a memory limit, if set, still admits
// AfterMemoryRequest (the API server rejects a request above the limit).
func checkMemoryRequestBumpPrecondition(plan actionplan.Plan, containers []corev1.Container) error {
	if plan.ContainerIndex < 0 || plan.ContainerIndex >= len(containers) {
		return errors.New("container index no longer exists; replan required")
	}
	c := containers[plan.ContainerIndex]
	if c.Name != plan.ContainerName {
		return errors.New("container at this index no longer matches; replan required")
	}
	before, err := apiresource.ParseQuantity(plan.BeforeMemoryRequest)
	if err != nil {
		return errors.New("plan has no valid prior memory request")
	}
	after, err := apiresource.ParseQuantity(plan.AfterMemoryRequest)
	if err != nil {
		return errors.New("plan has no valid new memory request")
	}
	live, ok := c.Resources.Requests[corev1.ResourceMemory]
	if !ok || live.Cmp(before) != 0 {
		return errors.New("memory request changed; replan required")
	}
	if limit, ok := c.Resources.Limits[corev1.ResourceMemory]; ok && limit.Cmp(after) < 0 {
		return errors.New("memory limit no longer admits the raised request; replan required")
	}
	return nil
}

// verifyContainerEffect is the bump-memory-request verifier, run once the
// rollout is stable: the live container must request exactly
// AfterMemoryRequest, within its memory limit if one is set. Other
// operations are fully covered by the expected-spec comparison.
func verifyContainerEffect(plan actionplan.Plan, containers []corev1.Container) error {
	if plan.Operation != "bump-memory-request" {
		return nil
	}
	if plan.ContainerIndex < 0 || plan.ContainerIndex >= len(containers) || containers[plan.ContainerIndex].Name != plan.ContainerName {
		return errors.New("verified container no longer present")
	}
	c := containers[plan.ContainerIndex]
	want, err := apiresource.ParseQuantity(plan.AfterMemoryRequest)
	if err != nil {
		return errors.New("plan has no valid new memory request")
	}
	live, ok := c.Resources.Requests[corev1.ResourceMemory]
	if !ok || live.Cmp(want) != 0 {
		return errors.New("live memory request does not equal the approved value")
	}
	if limit, ok := c.Resources.Limits[corev1.ResourceMemory]; ok && limit.Cmp(live) < 0 {
		return errors.New("live memory request exceeds the container's memory limit")
	}
	return nil
}

// withoutKey removes key from an annotations map before comparison. The
// Deployment controller (deployment.kubernetes.io/revision) and the
// DaemonSet API (deprecated.daemonset.template.generation) update these on
// every template change, so comparing them would reject every legitimate
// restart. StatefulSet keeps its revisions in status, so it needs no
// stripping.
func withoutKey(m map[string]string, key string) map[string]string {
	if m[key] == "" {
		return m
	}
	out := make(map[string]string, len(m))
	for k, v := range m {
		if k != key {
			out[k] = v
		}
	}
	return out
}

// allContainers returns a template's init and regular containers, the
// input CheckEnvironment expects.
func allContainers(t corev1.PodTemplateSpec) []corev1.Container {
	return append(append([]corev1.Container{}, t.Spec.InitContainers...), t.Spec.Containers...)
}

func checkDaemonSetHealth(s appsv1.DaemonSetStatus, generation int64) error {
	if s.ObservedGeneration < generation {
		return errors.New("baseline workload is not fully observed")
	}
	if s.NumberAvailable != s.DesiredNumberScheduled || s.NumberReady != s.DesiredNumberScheduled || s.UpdatedNumberScheduled != s.DesiredNumberScheduled {
		return errors.New("baseline workload is not fully available")
	}
	return nil
}

// checkOwnershipAndGitOps requires the lab opt-in label, no
// OwnerReferences (the executor must be the sole manager), and no known
// GitOps/Helm ownership marker on the live object.
func checkOwnershipAndGitOps(labels, annotations map[string]string, owners []metav1.OwnerReference) error {
	if labels["k8g.io/action-lab"] != "true" || len(owners) != 0 {
		return errors.New("target ownership or lab opt-in rejected")
	}
	for _, key := range domain.GitOpsLabelKeys {
		if labels[key] != "" {
			return errors.New("managed workload is outside laboratory policy")
		}
	}
	for _, key := range []string{"argocd.argoproj.io/tracking-id", "meta.helm.sh/release-name", "kustomize.toolkit.fluxcd.io/name"} {
		if annotations[key] != "" {
			return errors.New("managed workload is outside laboratory policy")
		}
	}
	return nil
}

// revalidate re-checks, between dry-run and apply, that the policy is
// unchanged and the live environment (HPA, PDB, quota, LimitRange,
// namespace, node) still passes.
func revalidate(ctx context.Context, c Clients, policy Policy, reload func() (Policy, error), afterReplicas int64, podLabels map[string]string, containers []corev1.Container) error {
	if err := checkPolicyStillValid(policy, reload); err != nil {
		return err
	}
	return CheckEnvironment(ctx, c, policy.Namespace, afterReplicas, podLabels, containers, policy.Node)
}

// checkPolicyStillValid is the API-free part of revalidate, run on every
// post-apply verification poll. After the write there is nothing left to
// deny on environment grounds, and running CheckEnvironment on each of up
// to 60 polls would exhaust the guard's per-connection call budget.
func checkPolicyStillValid(policy Policy, reload func() (Policy, error)) error {
	currentPolicy, err := reload()
	if err != nil || currentPolicy.Digest() != policy.Digest() || currentPolicy.Validate() != nil {
		return errors.New("policy changed, disabled or unreadable")
	}
	return nil
}
func waitTick(ctx context.Context) error { return waitInterval(ctx, 500*time.Millisecond) }

func waitInterval(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return errors.New("verification deadline or cancellation; no automatic recovery")
	case <-timer.C:
		return nil
	}
}

const fieldManager = "k8g-lab-executor"

func dryRunOptions() metav1.PatchOptions {
	return metav1.PatchOptions{DryRun: []string{metav1.DryRunAll}, FieldManager: fieldManager}
}
func applyOptions() metav1.PatchOptions { return metav1.PatchOptions{FieldManager: fieldManager} }

type failFunc = func(stage, detail string) (Result, error)

// Execute never retries a write. The only rollback is the recovery path
// for a divergent, unconfirmed apply, and only with Approval.AllowRollback.
// The approval is consumed after the identity and cluster-guard checks
// and before the target lock; from then on, failed or unknown attempts
// keep it consumed: investigate, then create a fresh plan and approval.
func Execute(ctx context.Context, plan actionplan.Plan, policy Policy, approval Approval, c Clients, state *State, reload func() (Policy, error), dryRunOnly bool) (result Result, err error) {
	id, idErr := randomID()
	if idErr != nil {
		return Result{}, idErr
	}
	result = Result{Version: "k8g-lab-execution-v2", AttemptID: id, PlanID: plan.ID, PolicyDigest: policy.Digest(), Status: "denied", Stage: "authorization", StartedAt: time.Now().UTC(), Executor: executorIdentity(policy.Namespace), Verifier: verifierIdentity(policy.Namespace), RequestedBy: requesterFrom(ctx)}
	if !dryRunOnly {
		if hexID(approval.ApproverKeyID, 64) {
			result.ApproverKeyID = approval.ApproverKeyID
		}
		if hexID(approval.Nonce, 32) {
			result.ApprovalNonce = approval.Nonce
		}
		if len(approval.CoSignatures) > 0 && len(approval.CoSignatures) < maxApprovers && hexID(approval.ApproverKeyID, 64) {
			result.ApproverKeyIDs = []string{approval.ApproverKeyID}
			for _, c := range approval.CoSignatures {
				if hexID(c.ApproverKeyID, 64) {
					result.ApproverKeyIDs = append(result.ApproverKeyIDs, c.ApproverKeyID)
				}
			}
		}
		if approval.BreakGlass {
			result.BreakGlass = true
			result.Reason = approval.Reason
		}
	}
	fail := func(stage, detail string) (Result, error) {
		result.Stage = stage
		result.Detail = detail
		return result, errors.New(detail)
	}
	if state == nil {
		return fail("audit", "private persistent audit state required")
	}
	if state.id != policy.StateID {
		return fail("audit", "state identity does not match policy")
	}
	if err = state.Audit(result, "intent"); err != nil {
		return fail("audit", "cannot persist intent; no request sent")
	}
	defer func() {
		result.FinishedAt = time.Now().UTC()
		if auditErr := state.Audit(result, "result"); auditErr != nil {
			result.Status = "audit-failed"
			result.Detail = "cannot persist final audit; inspect actual state before any retry"
			err = errors.New(result.Detail)
		}
	}()
	if _, ok := ctx.Deadline(); !ok {
		return fail("budget", "execution requires a finite deadline")
	}
	if err = policy.CheckPlan(plan, time.Now().UTC()); err != nil {
		return fail("authorization", err.Error())
	}
	if c.Cluster != policy.Cluster {
		return fail("authorization", "connected cluster differs from policy")
	}
	target, err := policy.find(plan.Target.Kind, plan.Target.Name)
	if err != nil {
		return fail("authorization", err.Error())
	}
	if !dryRunOnly {
		if err = VerifyApproval(plan, policy, approval, time.Now().UTC()); err != nil {
			return fail("authorization", err.Error())
		}
		result.ApprovalVerified = true
	}
	// Identities and the cluster guard are read-only checks through the
	// verifier. They run before the nonce is consumed, so a denial here
	// (for example a guard not applied yet) leaves the approval usable once
	// it is fixed, and before the dry-run and the write.
	if err = c.VerifyIdentities(ctx, policy.Namespace); err != nil {
		return fail("identity", err.Error())
	}
	result.IdentitiesVerified = true
	if err = CheckClusterGuard(ctx, c, policy); err != nil {
		return fail("cluster-guard", err.Error())
	}
	result.ClusterGuardVerified = c.RequireClusterGuard
	if !dryRunOnly {
		if err = state.Consume(approval); err != nil {
			return fail("nonce", err.Error())
		}
	}
	unlock, lockErr := state.Lock(policy.Cluster, plan.Target.Kind, policy.Namespace, plan.Target.Name)
	if lockErr != nil {
		return fail("lock", lockErr.Error())
	}
	defer unlock()
	envReplicas := plan.AfterReplicas
	if plan.Operation == "restart" {
		envReplicas = 0
	}
	// No data-less environment precheck here: without the live pod
	// template it would deny any PDB or LimitRange outright. revalidate,
	// inside each run function, performs the full check.
	patch, _ := json.Marshal(plan.Patch)
	run := executeFuncs[plan.Target.Kind]
	if run == nil {
		return fail("precheck", "unsupported target kind")
	}
	runResult, runErr := run(ctx, plan, policy, approval, target, patch, c, reload, dryRunOnly, envReplicas, &result, fail, state)
	// Rollout health does not prove the service recovered, so a verified
	// rollout is further gated on dependent Services and declared SLOs.
	if runErr == nil && !dryRunOnly && result.Status == "verified" {
		// A Service selecting the target with no ready endpoints is an
		// outage; this check cannot be disabled.
		podLabels, labelsErr := targetPodLabels(ctx, c.Verifier, policy.Namespace, target.Kind, target.Name)
		if labelsErr != nil {
			result.Verified = false
			result.Status = "dependency-unhealthy"
			return fail("impact-verification", labelsErr.Error())
		}
		if depErr := checkDependentServices(ctx, c.Verifier, policy.Namespace, podLabels); depErr != nil {
			result.Verified = false
			result.Status = "dependency-unhealthy"
			return fail("impact-verification", depErr.Error())
		}
		if sloErr := checkSLOs(ctx, c.Metrics, target.SLOs); sloErr != nil {
			result.Verified = false
			result.Status = "slo-not-met"
			return fail("slo-verification", sloErr.Error())
		}
	}
	return runResult, runErr
}

// executeFunc takes *Result so its changes are visible to the fail
// closure, which captures Execute's named result.
type executeFunc = func(ctx context.Context, plan actionplan.Plan, policy Policy, approval Approval, target Target, patch []byte, c Clients, reload func() (Policy, error), dryRunOnly bool, envReplicas int64, result *Result, fail failFunc, state *State) (Result, error)

var executeFuncs = map[string]executeFunc{
	"Deployment":  runDeployment,
	"StatefulSet": runStatefulSet,
	"DaemonSet":   runDaemonSet,
	hpaKind:       runHPA,
}

func expectedSpecHash[T any](templateAnnotations map[string]string, restartedAt string, mutate func() T) (T, error) {
	var zero T
	if restartedAt != "" {
		if templateAnnotations == nil {
			return zero, errors.New("restart requires an existing pod-template annotations map")
		}
		if templateAnnotations["kubectl.kubernetes.io/restartedAt"] == restartedAt {
			return zero, errors.New("target already restarted at this exact timestamp")
		}
	}
	return mutate(), nil
}

// rollbackOperation is a JSON Patch (RFC 6902) operation for rollbacks,
// which test the uid/resourceVersion just re-observed on the live object.
type rollbackOperation struct {
	Op    string `json:"op"`
	Path  string `json:"path"`
	Value any    `json:"value"`
}

// buildRollbackPatch inverts the plan's single bounded change using its
// recorded Before* value, touching no other field. "restart" has no
// inverse (rolled pods do not un-roll) and is never rolled back.
func buildRollbackPatch(plan actionplan.Plan, uid, resourceVersion string) ([]byte, error) {
	ops := []rollbackOperation{
		{Op: "test", Path: "/metadata/uid", Value: uid},
		{Op: "test", Path: "/metadata/resourceVersion", Value: resourceVersion},
	}
	switch plan.Operation {
	case "scale-up":
		ops = append(ops, rollbackOperation{Op: "test", Path: "/spec/replicas", Value: plan.AfterReplicas}, rollbackOperation{Op: "replace", Path: "/spec/replicas", Value: plan.BeforeReplicas})
	case "fix-probe":
		path := "/spec/template/spec/containers/" + strconv.Itoa(plan.ContainerIndex) + "/livenessProbe/failureThreshold"
		ops = append(ops, rollbackOperation{Op: "test", Path: path, Value: plan.AfterFailureThreshold}, rollbackOperation{Op: "replace", Path: path, Value: plan.BeforeFailureThreshold})
	case "bump-memory-limit":
		path := "/spec/template/spec/containers/" + strconv.Itoa(plan.ContainerIndex) + "/resources/limits/memory"
		ops = append(ops, rollbackOperation{Op: "test", Path: path, Value: plan.AfterMemoryLimit}, rollbackOperation{Op: "replace", Path: path, Value: plan.BeforeMemoryLimit})
	case "bump-cpu-request":
		path := "/spec/template/spec/containers/" + strconv.Itoa(plan.ContainerIndex) + "/resources/requests/cpu"
		ops = append(ops, rollbackOperation{Op: "test", Path: path, Value: plan.AfterCPURequest}, rollbackOperation{Op: "replace", Path: path, Value: plan.BeforeCPURequest})
	case "bump-cpu-limit":
		path := "/spec/template/spec/containers/" + strconv.Itoa(plan.ContainerIndex) + "/resources/limits/cpu"
		ops = append(ops, rollbackOperation{Op: "test", Path: path, Value: plan.AfterCPULimit}, rollbackOperation{Op: "replace", Path: path, Value: plan.BeforeCPULimit})
	case "bump-memory-request":
		path := "/spec/template/spec/containers/" + strconv.Itoa(plan.ContainerIndex) + "/resources/requests/memory"
		ops = append(ops, rollbackOperation{Op: "test", Path: path, Value: plan.AfterMemoryRequest}, rollbackOperation{Op: "replace", Path: path, Value: plan.BeforeMemoryRequest})
	case "raise-hpa-max":
		ops = append(ops, rollbackOperation{Op: "test", Path: "/spec/maxReplicas", Value: plan.AfterMaxReplicas}, rollbackOperation{Op: "replace", Path: "/spec/maxReplicas", Value: plan.BeforeMaxReplicas})
	default:
		return nil, errors.New("operation " + plan.Operation + " has no supported rollback")
	}
	return json.Marshal(ops)
}

func runDeployment(ctx context.Context, plan actionplan.Plan, policy Policy, approval Approval, target Target, patch []byte, c Clients, reload func() (Policy, error), dryRunOnly bool, envReplicas int64, result *Result, fail failFunc, state *State) (Result, error) {
	before, getErr := c.Verifier.AppsV1().Deployments(policy.Namespace).Get(ctx, plan.Target.Name, metav1.GetOptions{})
	if getErr != nil {
		return fail("precheck", "target read failed")
	}
	if err := SafeTemplate(before.Spec.Template); err != nil {
		return fail("precheck", err.Error())
	}
	if string(before.UID) != plan.Target.UID || before.ResourceVersion != plan.Target.ResourceVersion || before.DeletionTimestamp != nil {
		return fail("precheck", "target UID or version changed; replan required")
	}
	if plan.BeforeReplicas > 0 && (before.Spec.Replicas == nil || int64(*before.Spec.Replicas) != plan.BeforeReplicas) {
		return fail("precheck", "target replicas changed; replan required")
	}
	if before.Spec.Paused || domain.Hash(before.Spec.Template) != target.TemplateDigest {
		return fail("precheck", "target paused or template changed; replan required")
	}
	if err := checkOwnershipAndGitOps(before.Labels, before.Annotations, before.OwnerReferences); err != nil {
		return fail("precheck", err.Error())
	}
	if err := checkBaselineOrOOM(ctx, c, policy.Namespace, plan, PodOwner{Kind: "Deployment", Name: before.Name, UID: before.UID}, before.Spec.Selector, before.Status.ObservedGeneration, before.Generation, before.Status.AvailableReplicas, before.Status.ReadyReplicas, before.Status.UpdatedReplicas, before.Spec.Replicas); err != nil {
		return fail("precheck", err.Error())
	}
	if plan.Operation == "fix-probe" {
		if err := checkProbeFixPrecondition(plan, before.Spec.Template.Spec.Containers); err != nil {
			return fail("precheck", err.Error())
		}
	}
	if plan.Operation == "bump-memory-limit" {
		if err := checkMemoryBumpPrecondition(plan, before.Spec.Template.Spec.Containers); err != nil {
			return fail("precheck", err.Error())
		}
	}
	if plan.Operation == "bump-cpu-request" {
		if err := checkCPUBumpPrecondition(plan, before.Spec.Template.Spec.Containers); err != nil {
			return fail("precheck", err.Error())
		}
	}
	if plan.Operation == "bump-cpu-limit" {
		if err := checkCPULimitBumpPrecondition(plan, before.Spec.Template.Spec.Containers); err != nil {
			return fail("precheck", err.Error())
		}
	}
	if plan.Operation == "bump-memory-request" {
		if err := checkMemoryRequestBumpPrecondition(plan, before.Spec.Template.Spec.Containers); err != nil {
			return fail("precheck", err.Error())
		}
	}
	afterReplicas, err := replicaCount(plan.AfterReplicas)
	if err != nil {
		return fail("precheck", err.Error())
	}
	expected, err := expectedSpecHash(before.Spec.Template.Annotations, plan.RestartedAt, func() appsv1.DeploymentSpec {
		e := *before.Spec.DeepCopy()
		switch plan.Operation {
		case "scale-up":
			replicas := afterReplicas
			e.Replicas = &replicas
		case "fix-probe":
			e.Template.Spec.Containers[plan.ContainerIndex].LivenessProbe.FailureThreshold = plan.AfterFailureThreshold
		case "bump-memory-limit":
			e.Template.Spec.Containers[plan.ContainerIndex].Resources.Limits[corev1.ResourceMemory] = apiresource.MustParse(plan.AfterMemoryLimit)
		case "bump-cpu-request":
			e.Template.Spec.Containers[plan.ContainerIndex].Resources.Requests[corev1.ResourceCPU] = apiresource.MustParse(plan.AfterCPURequest)
		case "bump-cpu-limit":
			e.Template.Spec.Containers[plan.ContainerIndex].Resources.Limits[corev1.ResourceCPU] = apiresource.MustParse(plan.AfterCPULimit)
		case "bump-memory-request":
			e.Template.Spec.Containers[plan.ContainerIndex].Resources.Requests[corev1.ResourceMemory] = apiresource.MustParse(plan.AfterMemoryRequest)
		default:
			e.Template.Annotations = map[string]string{}
			for k, v := range before.Spec.Template.Annotations {
				e.Template.Annotations[k] = v
			}
			e.Template.Annotations["kubectl.kubernetes.io/restartedAt"] = plan.RestartedAt
		}
		return e
	})
	if err != nil {
		return fail("precheck", err.Error())
	}
	expectedHash := domain.Hash(expected)
	beforeAnnotations := domain.Hash(withoutKey(before.Annotations, "deployment.kubernetes.io/revision"))
	matches := func(after *appsv1.Deployment) bool {
		return after != nil && after.Namespace == before.Namespace && after.Name == before.Name && after.UID == before.UID && after.DeletionTimestamp == nil &&
			domain.Hash(after.Spec) == expectedHash && domain.Hash(after.Labels) == domain.Hash(before.Labels) &&
			domain.Hash(withoutKey(after.Annotations, "deployment.kubernetes.io/revision")) == beforeAnnotations && domain.Hash(after.OwnerReferences) == domain.Hash(before.OwnerReferences)
	}
	beforeSpecHash := domain.Hash(before.Spec)
	beforeMatches := func(after *appsv1.Deployment) bool {
		return after != nil && after.Namespace == before.Namespace && after.Name == before.Name && after.UID == before.UID && after.DeletionTimestamp == nil &&
			domain.Hash(after.Spec) == beforeSpecHash && domain.Hash(after.Labels) == domain.Hash(before.Labels) &&
			domain.Hash(withoutKey(after.Annotations, "deployment.kubernetes.io/revision")) == beforeAnnotations && domain.Hash(after.OwnerReferences) == domain.Hash(before.OwnerReferences)
	}
	simulated, patchErr := c.Executor.AppsV1().Deployments(policy.Namespace).Patch(ctx, plan.Target.Name, types.JSONPatchType, patch, dryRunOptions())
	if patchErr != nil || !matches(simulated) {
		return fail("dry-run", dryRunFailure(patchErr))
	}
	result.DryRunPassed = true
	if err := revalidate(ctx, c, policy, reload, envReplicas, expected.Template.Labels, allContainers(expected.Template)); err != nil {
		return fail("revalidation", err.Error())
	}
	current, getErr := c.Verifier.AppsV1().Deployments(policy.Namespace).Get(ctx, plan.Target.Name, metav1.GetOptions{})
	if getErr != nil {
		return fail("revalidation", "cannot re-read target")
	}
	if string(current.UID) != plan.Target.UID || current.ResourceVersion != before.ResourceVersion || current.DeletionTimestamp != nil {
		// Any change to the object bumps ResourceVersion, which
		// invalidates the dry-run result.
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
	applied, patchErr := c.Executor.AppsV1().Deployments(policy.Namespace).Patch(ctx, plan.Target.Name, types.JSONPatchType, patch, applyOptions())
	if patchErr != nil || !matches(applied) {
		result.Status = "apply-outcome-unknown"
		observed, verifyErr := c.Verifier.AppsV1().Deployments(policy.Namespace).Get(ctx, plan.Target.Name, metav1.GetOptions{})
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
			if !approval.AllowRollback {
				return fail("recovery", "target diverged from both the expected and prior state; rollback requires a pre-authorized approval")
			}
			if observed.UID != before.UID || observed.DeletionTimestamp != nil {
				return fail("recovery", "same object no longer live; rollback denied")
			}
			if err := checkOwnershipAndGitOps(observed.Labels, observed.Annotations, observed.OwnerReferences); err != nil {
				return fail("recovery", "rollback denied: "+err.Error())
			}
			rollback, rollbackErr := buildRollbackPatch(plan, string(observed.UID), observed.ResourceVersion)
			if rollbackErr != nil {
				return fail("recovery", rollbackErr.Error())
			}
			rolledBack, rbErr := c.Executor.AppsV1().Deployments(policy.Namespace).Patch(ctx, plan.Target.Name, types.JSONPatchType, rollback, applyOptions())
			if rbErr != nil || !beforeMatches(rolledBack) {
				return fail("recovery", "rollback attempt failed or produced an unexpected result; do not retry automatically")
			}
			result.Stage = "rollback-verification"
			rbStable := 0
			for attempts := 0; attempts < 60; attempts++ {
				if err := checkPolicyStillValid(policy, reload); err != nil {
					return fail("rollback-verification", err.Error())
				}
				rb, rbVerifyErr := c.Verifier.AppsV1().Deployments(policy.Namespace).Get(ctx, plan.Target.Name, metav1.GetOptions{})
				if rbVerifyErr != nil {
					return fail("rollback-verification", "independent read failed after rollback")
				}
				if !beforeMatches(rb) || rb.Generation != rolledBack.Generation {
					return fail("rollback-verification", "target changed externally during rollback verification")
				}
				want := rb.Spec.Replicas
				if rb.Status.ObservedGeneration >= rolledBack.Generation && want != nil && rb.Status.Replicas == *want && rb.Status.UpdatedReplicas == *want && rb.Status.ReadyReplicas == *want && rb.Status.AvailableReplicas == *want && rb.DeletionTimestamp == nil {
					rbStable++
					if rbStable >= 3 {
						result.RolledBack = true
						result.Status = "rolled-back"
						result.Stage = "complete"
						return *result, nil
					}
				} else {
					rbStable = 0
				}
				if err := waitTick(ctx); err != nil {
					return fail("rollback-verification", err.Error())
				}
			}
			return fail("rollback-verification", "rollback verification request budget exhausted after 60 observations")
		}
	}
	result.Status = "verification-failed"
	result.Stage = "verification"
	stable := 0
	for attempts := 0; attempts < 60; attempts++ {
		if err := checkPolicyStillValid(policy, reload); err != nil {
			return fail("verification", err.Error())
		}
		observed, verifyErr := c.Verifier.AppsV1().Deployments(policy.Namespace).Get(ctx, plan.Target.Name, metav1.GetOptions{})
		if verifyErr != nil {
			return fail("verification", "independent read failed after apply")
		}
		if !matches(observed) || observed.Generation != applied.Generation {
			return fail("verification", "target changed externally during verification")
		}
		result.ObservedReplicas = observed.Status.Replicas
		result.VerificationSamples++
		result.AvailableReplicas = observed.Status.AvailableReplicas
		want := observed.Spec.Replicas
		if observed.Status.ObservedGeneration >= applied.Generation && want != nil && observed.Status.Replicas == *want && observed.Status.UpdatedReplicas == *want && observed.Status.ReadyReplicas == *want && observed.Status.AvailableReplicas == *want && observed.DeletionTimestamp == nil {
			stable++
			if stable >= 3 {
				if err := verifyContainerEffect(plan, observed.Spec.Template.Spec.Containers); err != nil {
					return fail("verification", err.Error())
				}
				result.Verified = true
				result.Status = "verified"
				result.Stage = "complete"
				return *result, nil
			}
		} else {
			stable = 0
		}
		if err := waitTick(ctx); err != nil {
			return fail("verification", err.Error())
		}
	}
	return fail("verification", "verification request budget exhausted after 60 observations")
}

func runStatefulSet(ctx context.Context, plan actionplan.Plan, policy Policy, approval Approval, target Target, patch []byte, c Clients, reload func() (Policy, error), dryRunOnly bool, envReplicas int64, result *Result, fail failFunc, state *State) (Result, error) {
	before, getErr := c.Verifier.AppsV1().StatefulSets(policy.Namespace).Get(ctx, plan.Target.Name, metav1.GetOptions{})
	if getErr != nil {
		return fail("precheck", "target read failed")
	}
	if err := SafeTemplate(before.Spec.Template); err != nil {
		return fail("precheck", err.Error())
	}
	if string(before.UID) != plan.Target.UID || before.ResourceVersion != plan.Target.ResourceVersion || before.DeletionTimestamp != nil {
		return fail("precheck", "target UID or version changed; replan required")
	}
	if plan.BeforeReplicas > 0 && (before.Spec.Replicas == nil || int64(*before.Spec.Replicas) != plan.BeforeReplicas) {
		return fail("precheck", "target replicas changed; replan required")
	}
	if domain.Hash(before.Spec.Template) != target.TemplateDigest {
		return fail("precheck", "target template changed; replan required")
	}
	if err := checkOwnershipAndGitOps(before.Labels, before.Annotations, before.OwnerReferences); err != nil {
		return fail("precheck", err.Error())
	}
	if err := checkBaselineOrOOM(ctx, c, policy.Namespace, plan, PodOwner{Kind: "StatefulSet", Name: before.Name, UID: before.UID}, before.Spec.Selector, before.Status.ObservedGeneration, before.Generation, before.Status.AvailableReplicas, before.Status.ReadyReplicas, before.Status.UpdatedReplicas, before.Spec.Replicas); err != nil {
		return fail("precheck", err.Error())
	}
	if plan.Operation == "fix-probe" {
		if err := checkProbeFixPrecondition(plan, before.Spec.Template.Spec.Containers); err != nil {
			return fail("precheck", err.Error())
		}
	}
	if plan.Operation == "bump-memory-limit" {
		if err := checkMemoryBumpPrecondition(plan, before.Spec.Template.Spec.Containers); err != nil {
			return fail("precheck", err.Error())
		}
	}
	if plan.Operation == "bump-cpu-request" {
		if err := checkCPUBumpPrecondition(plan, before.Spec.Template.Spec.Containers); err != nil {
			return fail("precheck", err.Error())
		}
	}
	if plan.Operation == "bump-cpu-limit" {
		if err := checkCPULimitBumpPrecondition(plan, before.Spec.Template.Spec.Containers); err != nil {
			return fail("precheck", err.Error())
		}
	}
	if plan.Operation == "bump-memory-request" {
		if err := checkMemoryRequestBumpPrecondition(plan, before.Spec.Template.Spec.Containers); err != nil {
			return fail("precheck", err.Error())
		}
	}
	afterReplicas, err := replicaCount(plan.AfterReplicas)
	if err != nil {
		return fail("precheck", err.Error())
	}
	expected, err := expectedSpecHash(before.Spec.Template.Annotations, plan.RestartedAt, func() appsv1.StatefulSetSpec {
		e := *before.Spec.DeepCopy()
		switch plan.Operation {
		case "scale-up":
			replicas := afterReplicas
			e.Replicas = &replicas
		case "fix-probe":
			e.Template.Spec.Containers[plan.ContainerIndex].LivenessProbe.FailureThreshold = plan.AfterFailureThreshold
		case "bump-memory-limit":
			e.Template.Spec.Containers[plan.ContainerIndex].Resources.Limits[corev1.ResourceMemory] = apiresource.MustParse(plan.AfterMemoryLimit)
		case "bump-cpu-request":
			e.Template.Spec.Containers[plan.ContainerIndex].Resources.Requests[corev1.ResourceCPU] = apiresource.MustParse(plan.AfterCPURequest)
		case "bump-cpu-limit":
			e.Template.Spec.Containers[plan.ContainerIndex].Resources.Limits[corev1.ResourceCPU] = apiresource.MustParse(plan.AfterCPULimit)
		case "bump-memory-request":
			e.Template.Spec.Containers[plan.ContainerIndex].Resources.Requests[corev1.ResourceMemory] = apiresource.MustParse(plan.AfterMemoryRequest)
		default:
			e.Template.Annotations = map[string]string{}
			for k, v := range before.Spec.Template.Annotations {
				e.Template.Annotations[k] = v
			}
			e.Template.Annotations["kubectl.kubernetes.io/restartedAt"] = plan.RestartedAt
		}
		return e
	})
	if err != nil {
		return fail("precheck", err.Error())
	}
	expectedHash := domain.Hash(expected)
	matches := func(after *appsv1.StatefulSet) bool {
		return after != nil && after.Namespace == before.Namespace && after.Name == before.Name && after.UID == before.UID && after.DeletionTimestamp == nil &&
			domain.Hash(after.Spec) == expectedHash && domain.Hash(after.Labels) == domain.Hash(before.Labels) &&
			domain.Hash(after.Annotations) == domain.Hash(before.Annotations) && domain.Hash(after.OwnerReferences) == domain.Hash(before.OwnerReferences)
	}
	beforeSpecHash := domain.Hash(before.Spec)
	beforeMatches := func(after *appsv1.StatefulSet) bool {
		return after != nil && after.Namespace == before.Namespace && after.Name == before.Name && after.UID == before.UID && after.DeletionTimestamp == nil &&
			domain.Hash(after.Spec) == beforeSpecHash && domain.Hash(after.Labels) == domain.Hash(before.Labels) &&
			domain.Hash(after.Annotations) == domain.Hash(before.Annotations) && domain.Hash(after.OwnerReferences) == domain.Hash(before.OwnerReferences)
	}
	simulated, patchErr := c.Executor.AppsV1().StatefulSets(policy.Namespace).Patch(ctx, plan.Target.Name, types.JSONPatchType, patch, dryRunOptions())
	if patchErr != nil || !matches(simulated) {
		return fail("dry-run", dryRunFailure(patchErr))
	}
	result.DryRunPassed = true
	if err := revalidate(ctx, c, policy, reload, envReplicas, expected.Template.Labels, allContainers(expected.Template)); err != nil {
		return fail("revalidation", err.Error())
	}
	current, getErr := c.Verifier.AppsV1().StatefulSets(policy.Namespace).Get(ctx, plan.Target.Name, metav1.GetOptions{})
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
	applied, patchErr := c.Executor.AppsV1().StatefulSets(policy.Namespace).Patch(ctx, plan.Target.Name, types.JSONPatchType, patch, applyOptions())
	if patchErr != nil || !matches(applied) {
		result.Status = "apply-outcome-unknown"
		observed, verifyErr := c.Verifier.AppsV1().StatefulSets(policy.Namespace).Get(ctx, plan.Target.Name, metav1.GetOptions{})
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
			if !approval.AllowRollback {
				return fail("recovery", "target diverged from both the expected and prior state; rollback requires a pre-authorized approval")
			}
			if observed.UID != before.UID || observed.DeletionTimestamp != nil {
				return fail("recovery", "same object no longer live; rollback denied")
			}
			if err := checkOwnershipAndGitOps(observed.Labels, observed.Annotations, observed.OwnerReferences); err != nil {
				return fail("recovery", "rollback denied: "+err.Error())
			}
			rollback, rollbackErr := buildRollbackPatch(plan, string(observed.UID), observed.ResourceVersion)
			if rollbackErr != nil {
				return fail("recovery", rollbackErr.Error())
			}
			rolledBack, rbErr := c.Executor.AppsV1().StatefulSets(policy.Namespace).Patch(ctx, plan.Target.Name, types.JSONPatchType, rollback, applyOptions())
			if rbErr != nil || !beforeMatches(rolledBack) {
				return fail("recovery", "rollback attempt failed or produced an unexpected result; do not retry automatically")
			}
			result.Stage = "rollback-verification"
			rbStable := 0
			for attempts := 0; attempts < 60; attempts++ {
				if err := checkPolicyStillValid(policy, reload); err != nil {
					return fail("rollback-verification", err.Error())
				}
				rb, rbVerifyErr := c.Verifier.AppsV1().StatefulSets(policy.Namespace).Get(ctx, plan.Target.Name, metav1.GetOptions{})
				if rbVerifyErr != nil {
					return fail("rollback-verification", "independent read failed after rollback")
				}
				if !beforeMatches(rb) || rb.Generation != rolledBack.Generation {
					return fail("rollback-verification", "target changed externally during rollback verification")
				}
				want := rb.Spec.Replicas
				if rb.Status.ObservedGeneration >= rolledBack.Generation && want != nil && rb.Status.Replicas == *want && rb.Status.UpdatedReplicas == *want && rb.Status.ReadyReplicas == *want && rb.Status.AvailableReplicas == *want && rb.DeletionTimestamp == nil {
					rbStable++
					if rbStable >= 3 {
						result.RolledBack = true
						result.Status = "rolled-back"
						result.Stage = "complete"
						return *result, nil
					}
				} else {
					rbStable = 0
				}
				if err := waitTick(ctx); err != nil {
					return fail("rollback-verification", err.Error())
				}
			}
			return fail("rollback-verification", "rollback verification request budget exhausted after 60 observations")
		}
	}
	result.Status = "verification-failed"
	result.Stage = "verification"
	stable := 0
	for attempts := 0; attempts < 60; attempts++ {
		if err := checkPolicyStillValid(policy, reload); err != nil {
			return fail("verification", err.Error())
		}
		observed, verifyErr := c.Verifier.AppsV1().StatefulSets(policy.Namespace).Get(ctx, plan.Target.Name, metav1.GetOptions{})
		if verifyErr != nil {
			return fail("verification", "independent read failed after apply")
		}
		if !matches(observed) || observed.Generation != applied.Generation {
			return fail("verification", "target changed externally during verification")
		}
		result.ObservedReplicas = observed.Status.Replicas
		result.VerificationSamples++
		result.AvailableReplicas = observed.Status.AvailableReplicas
		want := observed.Spec.Replicas
		if observed.Status.ObservedGeneration >= applied.Generation && want != nil && observed.Status.Replicas == *want && observed.Status.UpdatedReplicas == *want && observed.Status.ReadyReplicas == *want && observed.Status.AvailableReplicas == *want && observed.DeletionTimestamp == nil {
			stable++
			if stable >= 3 {
				if err := verifyContainerEffect(plan, observed.Spec.Template.Spec.Containers); err != nil {
					return fail("verification", err.Error())
				}
				result.Verified = true
				result.Status = "verified"
				result.Stage = "complete"
				return *result, nil
			}
		} else {
			stable = 0
		}
		if err := waitTick(ctx); err != nil {
			return fail("verification", err.Error())
		}
	}
	return fail("verification", "verification request budget exhausted after 60 observations")
}

func runDaemonSet(ctx context.Context, plan actionplan.Plan, policy Policy, approval Approval, target Target, patch []byte, c Clients, reload func() (Policy, error), dryRunOnly bool, envReplicas int64, result *Result, fail failFunc, state *State) (Result, error) {
	if plan.Operation != "restart" && plan.Operation != "fix-probe" && plan.Operation != "bump-memory-limit" && plan.Operation != "bump-cpu-limit" && plan.Operation != "bump-cpu-request" && plan.Operation != "bump-memory-request" {
		return fail("precheck", "only restart, fix-probe, bump-memory-limit, bump-cpu-limit, bump-cpu-request or bump-memory-request is supported for a DaemonSet")
	}
	before, getErr := c.Verifier.AppsV1().DaemonSets(policy.Namespace).Get(ctx, plan.Target.Name, metav1.GetOptions{})
	if getErr != nil {
		return fail("precheck", "target read failed")
	}
	if err := SafeTemplate(before.Spec.Template); err != nil {
		return fail("precheck", err.Error())
	}
	if string(before.UID) != plan.Target.UID || before.ResourceVersion != plan.Target.ResourceVersion || before.DeletionTimestamp != nil {
		return fail("precheck", "target UID or version changed; replan required")
	}
	if domain.Hash(before.Spec.Template) != target.TemplateDigest {
		return fail("precheck", "target template changed; replan required")
	}
	if err := checkOwnershipAndGitOps(before.Labels, before.Annotations, before.OwnerReferences); err != nil {
		return fail("precheck", err.Error())
	}
	if err := checkDaemonSetHealth(before.Status, before.Generation); err != nil {
		return fail("precheck", err.Error())
	}
	if plan.Operation == "fix-probe" {
		if err := checkProbeFixPrecondition(plan, before.Spec.Template.Spec.Containers); err != nil {
			return fail("precheck", err.Error())
		}
	}
	if plan.Operation == "bump-memory-limit" {
		if err := checkMemoryBumpPrecondition(plan, before.Spec.Template.Spec.Containers); err != nil {
			return fail("precheck", err.Error())
		}
	}
	if plan.Operation == "bump-cpu-request" {
		if err := checkCPUBumpPrecondition(plan, before.Spec.Template.Spec.Containers); err != nil {
			return fail("precheck", err.Error())
		}
	}
	if plan.Operation == "bump-cpu-limit" {
		if err := checkCPULimitBumpPrecondition(plan, before.Spec.Template.Spec.Containers); err != nil {
			return fail("precheck", err.Error())
		}
	}
	if plan.Operation == "bump-memory-request" {
		if err := checkMemoryRequestBumpPrecondition(plan, before.Spec.Template.Spec.Containers); err != nil {
			return fail("precheck", err.Error())
		}
	}
	expected, err := expectedSpecHash(before.Spec.Template.Annotations, plan.RestartedAt, func() appsv1.DaemonSetSpec {
		e := *before.Spec.DeepCopy()
		if plan.Operation == "fix-probe" {
			e.Template.Spec.Containers[plan.ContainerIndex].LivenessProbe.FailureThreshold = plan.AfterFailureThreshold
			return e
		}
		if plan.Operation == "bump-memory-limit" {
			e.Template.Spec.Containers[plan.ContainerIndex].Resources.Limits[corev1.ResourceMemory] = apiresource.MustParse(plan.AfterMemoryLimit)
			return e
		}
		if plan.Operation == "bump-cpu-request" {
			e.Template.Spec.Containers[plan.ContainerIndex].Resources.Requests[corev1.ResourceCPU] = apiresource.MustParse(plan.AfterCPURequest)
			return e
		}
		if plan.Operation == "bump-cpu-limit" {
			e.Template.Spec.Containers[plan.ContainerIndex].Resources.Limits[corev1.ResourceCPU] = apiresource.MustParse(plan.AfterCPULimit)
			return e
		}
		if plan.Operation == "bump-memory-request" {
			e.Template.Spec.Containers[plan.ContainerIndex].Resources.Requests[corev1.ResourceMemory] = apiresource.MustParse(plan.AfterMemoryRequest)
			return e
		}
		e.Template.Annotations = map[string]string{}
		for k, v := range before.Spec.Template.Annotations {
			e.Template.Annotations[k] = v
		}
		e.Template.Annotations["kubectl.kubernetes.io/restartedAt"] = plan.RestartedAt
		return e
	})
	if err != nil {
		return fail("precheck", err.Error())
	}
	expectedHash := domain.Hash(expected)
	beforeAnnotations := domain.Hash(withoutKey(before.Annotations, "deprecated.daemonset.template.generation"))
	matches := func(after *appsv1.DaemonSet) bool {
		return after != nil && after.Namespace == before.Namespace && after.Name == before.Name && after.UID == before.UID && after.DeletionTimestamp == nil &&
			domain.Hash(after.Spec) == expectedHash && domain.Hash(after.Labels) == domain.Hash(before.Labels) &&
			domain.Hash(withoutKey(after.Annotations, "deprecated.daemonset.template.generation")) == beforeAnnotations && domain.Hash(after.OwnerReferences) == domain.Hash(before.OwnerReferences)
	}
	beforeSpecHash := domain.Hash(before.Spec)
	beforeMatches := func(after *appsv1.DaemonSet) bool {
		return after != nil && after.Namespace == before.Namespace && after.Name == before.Name && after.UID == before.UID && after.DeletionTimestamp == nil &&
			domain.Hash(after.Spec) == beforeSpecHash && domain.Hash(after.Labels) == domain.Hash(before.Labels) &&
			domain.Hash(withoutKey(after.Annotations, "deprecated.daemonset.template.generation")) == beforeAnnotations && domain.Hash(after.OwnerReferences) == domain.Hash(before.OwnerReferences)
	}
	simulated, patchErr := c.Executor.AppsV1().DaemonSets(policy.Namespace).Patch(ctx, plan.Target.Name, types.JSONPatchType, patch, dryRunOptions())
	if patchErr != nil || !matches(simulated) {
		return fail("dry-run", dryRunFailure(patchErr))
	}
	result.DryRunPassed = true
	if err := revalidate(ctx, c, policy, reload, envReplicas, expected.Template.Labels, allContainers(expected.Template)); err != nil {
		return fail("revalidation", err.Error())
	}
	current, getErr := c.Verifier.AppsV1().DaemonSets(policy.Namespace).Get(ctx, plan.Target.Name, metav1.GetOptions{})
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
	applied, patchErr := c.Executor.AppsV1().DaemonSets(policy.Namespace).Patch(ctx, plan.Target.Name, types.JSONPatchType, patch, applyOptions())
	if patchErr != nil || !matches(applied) {
		result.Status = "apply-outcome-unknown"
		observed, verifyErr := c.Verifier.AppsV1().DaemonSets(policy.Namespace).Get(ctx, plan.Target.Name, metav1.GetOptions{})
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
			if !approval.AllowRollback {
				return fail("recovery", "target diverged from both the expected and prior state; rollback requires a pre-authorized approval")
			}
			if observed.UID != before.UID || observed.DeletionTimestamp != nil {
				return fail("recovery", "same object no longer live; rollback denied")
			}
			if err := checkOwnershipAndGitOps(observed.Labels, observed.Annotations, observed.OwnerReferences); err != nil {
				return fail("recovery", "rollback denied: "+err.Error())
			}
			rollback, rollbackErr := buildRollbackPatch(plan, string(observed.UID), observed.ResourceVersion)
			if rollbackErr != nil {
				return fail("recovery", rollbackErr.Error())
			}
			rolledBack, rbErr := c.Executor.AppsV1().DaemonSets(policy.Namespace).Patch(ctx, plan.Target.Name, types.JSONPatchType, rollback, applyOptions())
			if rbErr != nil || !beforeMatches(rolledBack) {
				return fail("recovery", "rollback attempt failed or produced an unexpected result; do not retry automatically")
			}
			result.Stage = "rollback-verification"
			rbStable := 0
			for attempts := 0; attempts < 60; attempts++ {
				if err := checkPolicyStillValid(policy, reload); err != nil {
					return fail("rollback-verification", err.Error())
				}
				rb, rbVerifyErr := c.Verifier.AppsV1().DaemonSets(policy.Namespace).Get(ctx, plan.Target.Name, metav1.GetOptions{})
				if rbVerifyErr != nil {
					return fail("rollback-verification", "independent read failed after rollback")
				}
				if !beforeMatches(rb) || rb.Generation != rolledBack.Generation {
					return fail("rollback-verification", "target changed externally during rollback verification")
				}
				if rb.Status.ObservedGeneration >= rolledBack.Generation && rb.Status.UpdatedNumberScheduled == rb.Status.DesiredNumberScheduled && rb.Status.NumberReady == rb.Status.DesiredNumberScheduled && rb.Status.NumberAvailable == rb.Status.DesiredNumberScheduled && rb.DeletionTimestamp == nil {
					rbStable++
					if rbStable >= 3 {
						result.RolledBack = true
						result.Status = "rolled-back"
						result.Stage = "complete"
						return *result, nil
					}
				} else {
					rbStable = 0
				}
				if err := waitTick(ctx); err != nil {
					return fail("rollback-verification", err.Error())
				}
			}
			return fail("rollback-verification", "rollback verification request budget exhausted after 60 observations")
		}
	}
	result.Status = "verification-failed"
	result.Stage = "verification"
	stable := 0
	for attempts := 0; attempts < 60; attempts++ {
		if err := checkPolicyStillValid(policy, reload); err != nil {
			return fail("verification", err.Error())
		}
		observed, verifyErr := c.Verifier.AppsV1().DaemonSets(policy.Namespace).Get(ctx, plan.Target.Name, metav1.GetOptions{})
		if verifyErr != nil {
			return fail("verification", "independent read failed after apply")
		}
		if !matches(observed) || observed.Generation != applied.Generation {
			return fail("verification", "target changed externally during verification")
		}
		result.ObservedReplicas = observed.Status.DesiredNumberScheduled
		result.VerificationSamples++
		result.AvailableReplicas = observed.Status.NumberAvailable
		if observed.Status.ObservedGeneration >= applied.Generation && observed.Status.UpdatedNumberScheduled == observed.Status.DesiredNumberScheduled && observed.Status.NumberReady == observed.Status.DesiredNumberScheduled && observed.Status.NumberAvailable == observed.Status.DesiredNumberScheduled && observed.DeletionTimestamp == nil {
			stable++
			if stable >= 3 {
				if err := verifyContainerEffect(plan, observed.Spec.Template.Spec.Containers); err != nil {
					return fail("verification", err.Error())
				}
				result.Verified = true
				result.Status = "verified"
				result.Stage = "complete"
				return *result, nil
			}
		} else {
			stable = 0
		}
		if err := waitTick(ctx); err != nil {
			return fail("verification", err.Error())
		}
	}
	return fail("verification", "verification request budget exhausted after 60 observations")
}

// replicaCount converts a plan's replica count to the int32 the apps/v1 API
// uses, refusing values it cannot represent.
func replicaCount(n int64) (int32, error) {
	if n < 0 || n > math.MaxInt32 {
		return 0, fmt.Errorf("replica count %d is out of range", n)
	}
	return int32(n), nil
}
