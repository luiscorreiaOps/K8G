package kubernetes

import (
	"context"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
	corev1helpers "k8s.io/component-helpers/scheduling/corev1"
	"k8s.io/component-helpers/scheduling/corev1/nodeaffinity"
	"k8s.io/klog/v2"
)

var podsGVRForScheduling = schema.GroupVersionResource{Version: "v1", Resource: "pods"}
var nodesGVRForScheduling = schema.GroupVersionResource{Version: "v1", Resource: "nodes"}
var namespacesGVRForScheduling = schema.GroupVersionResource{Version: "v1", Resource: "namespaces"}

// simulateScheduling runs a real, per-candidate-Node predicate simulation
// for every currently-Pending, not-yet-placed Pod in the entire cluster,
// writing only a privacy-safe verdict (plain Node name plus a closed-set
// predicate category -- see domain.SchedulingPredicate* and
// domain.SchedulingNodeVerdict) back onto the matching Evidence entries'
// Observation.SchedulingCandidates. It is only ever called when
// Options.SchedulingSimulation is set (see that field's own doc comment for
// why this needs its own cluster-wide Pod/Namespace listing, separate from
// Collect's own namespace-scoped collectResource passes).
//
// This function lists Pods, Nodes and Namespaces independently of
// collectResource/Normalize on purpose: predicate matching needs the real
// (never-hashed) typed objects, which Normalize's own hashedMap conversion
// deliberately discards forever (see domain.Observation.SchedulingCandidates's
// own doc comment). None of the objects listed here are ever themselves
// emitted as Evidence or Coverage -- they are ephemeral working state for
// this one calculation, so this function does not share collectResource's
// Coverage/evidence-byte-budget bookkeeping, but it still respects
// o.MaxObjects/o.PageSize and ctx's deadline to bound memory/time on a huge
// cluster, via the same simple paginated-list-to-completion shape.
func simulateScheduling(ctx context.Context, client dynamic.Interface, o Options, evs []domain.Evidence) {
	pods, ok := listTyped[corev1.Pod](ctx, client, podsGVRForScheduling, o)
	if !ok || len(pods) == 0 {
		return
	}
	nodes, ok := listTyped[corev1.Node](ctx, client, nodesGVRForScheduling, o)
	if !ok {
		return
	}
	namespaces, ok := listTyped[corev1.Namespace](ctx, client, namespacesGVRForScheduling, o)
	if !ok {
		return
	}
	namespaceLabels := map[string]labels.Set{}
	for i := range namespaces {
		namespaceLabels[namespaces[i].Name] = namespaces[i].Labels
	}
	for i := range evs {
		ev := &evs[i]
		if ev.Observation.Ref.Kind != "Pod" {
			continue
		}
		pod := findPendingPod(pods, ev.Observation.Ref.Namespace, ev.Observation.Ref.Name)
		if pod == nil {
			continue
		}
		var verdicts []domain.SchedulingNodeVerdict
		for ni := range nodes {
			node := &nodes[ni]
			verdicts = append(verdicts, evaluateNodeCandidate(pod, node, nodes, pods, namespaceLabels))
		}
		ev.Observation.SchedulingCandidates = verdicts
	}
}

// findPendingPod locates the one typed Pod this Observation refers to, but
// only when it is still genuinely a placement candidate: Phase Pending and
// no Node assigned yet (see domain.Observation.SchedulingCandidates's own
// doc comment -- simulating candidates for a Pod the real scheduler has
// already placed would be stale, misleading information).
func findPendingPod(pods []corev1.Pod, namespace, name string) *corev1.Pod {
	for i := range pods {
		p := &pods[i]
		if p.Namespace == namespace && p.Name == name {
			if p.Status.Phase == corev1.PodPending && p.Spec.NodeName == "" {
				return p
			}
			return nil
		}
	}
	return nil
}

// listTyped lists every object of one GVR cluster-wide and converts each to
// its typed form via the same official unstructured<->typed conversion the
// rest of client-go relies on (runtime.DefaultUnstructuredConverter) --
// never a hand-rolled field-by-field decode. ok is false only when listing
// itself failed (RBAC denied, resource not installed, context expired
// before a single page completed); a true empty result (zero objects, nil
// error) returns ok=true with a nil slice, since that is a legitimate
// cluster state (e.g. zero Namespaces is impossible, but zero candidate
// Nodes genuinely happens on a brand-new or fully-cordoned cluster).
func listTyped[T any](ctx context.Context, client dynamic.Interface, gvr schema.GroupVersionResource, o Options) ([]T, bool) {
	var out []T
	continuation := ""
	seenTokens := map[string]bool{}
	for {
		if ctx.Err() != nil || len(out) >= o.MaxObjects {
			break
		}
		page, err := client.Resource(gvr).List(ctx, metav1.ListOptions{Limit: o.PageSize, Continue: continuation})
		if err != nil {
			if len(out) == 0 {
				return nil, false
			}
			break
		}
		for i := range page.Items {
			if len(out) >= o.MaxObjects {
				break
			}
			var typed T
			if err := runtime.DefaultUnstructuredConverter.FromUnstructured(page.Items[i].Object, &typed); err != nil {
				continue
			}
			out = append(out, typed)
		}
		continuation = page.GetContinue()
		if continuation == "" || seenTokens[continuation] {
			break
		}
		seenTokens[continuation] = true
	}
	return out, true
}

var schedulingLogger = klog.Background()

// evaluateNodeCandidate is the per-(Pod,Node) predicate simulation itself
// (see domain.Observation.SchedulingCandidates's own doc comment for the
// full scope/methodology and what is deliberately excluded). Every check
// below is independent and additive: a Node accumulates one
// domain.SchedulingPredicate* entry in FailedPredicates per failing
// predicate category, never short-circuiting on the first failure, so a
// user can see every real reason a given Node does not currently qualify.
func evaluateNodeCandidate(pod *corev1.Pod, node *corev1.Node, allNodes []corev1.Node, allPods []corev1.Pod, namespaceLabels map[string]labels.Set) domain.SchedulingNodeVerdict {
	v := domain.SchedulingNodeVerdict{Node: node.Name}
	if node.Spec.Unschedulable {
		v.FailedPredicates = append(v.FailedPredicates, domain.SchedulingPredicateNodeCordoned)
	}
	if ok, err := nodeaffinity.GetRequiredNodeAffinity(pod).Match(node); err != nil || !ok {
		v.FailedPredicates = append(v.FailedPredicates, domain.SchedulingPredicateNodeAffinity)
	}
	if !nodeTolerable(pod, node) {
		v.FailedPredicates = append(v.FailedPredicates, domain.SchedulingPredicateTaintToleration)
	}
	if !podAffinitySatisfied(pod, node, allNodes, allPods, namespaceLabels, false) {
		v.FailedPredicates = append(v.FailedPredicates, domain.SchedulingPredicatePodAffinity)
	}
	if !podAffinitySatisfied(pod, node, allNodes, allPods, namespaceLabels, true) {
		v.FailedPredicates = append(v.FailedPredicates, domain.SchedulingPredicatePodAntiAffinity)
	}
	if !topologySpreadSatisfied(pod, node, allNodes, allPods, namespaceLabels) {
		v.FailedPredicates = append(v.FailedPredicates, domain.SchedulingPredicateTopologySpread)
	}
	return v
}

// nodeTolerable checks every one of a Node's hard (NoSchedule/NoExecute)
// taints against the Pod's own tolerations via the official
// corev1helpers.TolerationsTolerateTaint -- PreferNoSchedule is a soft,
// scoring-only signal that never blocks scheduling (see TaintEffect's own
// doc comment in k8s.io/api/core/v1), so it is skipped here entirely.
// enableComparisonOperators is always false: the Lt/Gt toleration operators
// are not a standard, GA-stable part of real cluster behavior (see this
// project's own research notes), so simulating them would itself be a
// guess this project does not make.
func nodeTolerable(pod *corev1.Pod, node *corev1.Node) bool {
	for i := range node.Spec.Taints {
		t := &node.Spec.Taints[i]
		if t.Effect != corev1.TaintEffectNoSchedule && t.Effect != corev1.TaintEffectNoExecute {
			continue
		}
		if !corev1helpers.TolerationsTolerateTaint(schedulingLogger, pod.Spec.Tolerations, t, false) {
			return false
		}
	}
	return true
}

// resolveTermNamespaces returns the set of namespace names one
// PodAffinityTerm applies to, per its own doc comment (read in full from
// k8s.io/api/core/v1's own source): "null or empty namespaces list and null
// namespaceSelector means 'this pod's namespace'" -- note this is a
// different null-handling rule than LabelSelector's own ("null selector
// matches no Pods"), since NamespaceSelector's zero value means "defer to
// Namespaces/own-namespace," not "select nothing."
func resolveTermNamespaces(podNamespace string, term *corev1.PodAffinityTerm, namespaceLabels map[string]labels.Set) map[string]bool {
	out := map[string]bool{}
	for _, n := range term.Namespaces {
		out[n] = true
	}
	if term.NamespaceSelector != nil {
		sel, err := metav1.LabelSelectorAsSelector(term.NamespaceSelector)
		if err == nil {
			for name, set := range namespaceLabels {
				if sel.Matches(set) {
					out[name] = true
				}
			}
		}
	} else if len(term.Namespaces) == 0 {
		out[podNamespace] = true
	}
	return out
}

// termSelector builds the effective label selector for one PodAffinityTerm
// or TopologySpreadConstraint's LabelSelector, folding in MatchLabelKeys
// (ANDed as an In-operator sourced from the INCOMING pod's own label value,
// skipped when the incoming pod lacks that key) and MismatchLabelKeys
// (ANDed as a NotIn-operator), exactly as both fields' own doc comments
// describe. A nil selector returns labels.Nothing() (matches no Pods,
// per PodAffinityTerm.LabelSelector's own doc comment) via
// metav1.LabelSelectorAsSelector's own documented nil behavior -- not a
// special case added here.
func termSelector(pod *corev1.Pod, sel *metav1.LabelSelector, matchLabelKeys, mismatchLabelKeys []string) labels.Selector {
	effective := sel
	if len(matchLabelKeys) > 0 || len(mismatchLabelKeys) > 0 {
		copied := effective.DeepCopy()
		if copied == nil {
			copied = &metav1.LabelSelector{}
		}
		for _, k := range matchLabelKeys {
			if v, ok := pod.Labels[k]; ok {
				copied.MatchExpressions = append(copied.MatchExpressions, metav1.LabelSelectorRequirement{Key: k, Operator: metav1.LabelSelectorOpIn, Values: []string{v}})
			}
		}
		for _, k := range mismatchLabelKeys {
			if v, ok := pod.Labels[k]; ok {
				copied.MatchExpressions = append(copied.MatchExpressions, metav1.LabelSelectorRequirement{Key: k, Operator: metav1.LabelSelectorOpNotIn, Values: []string{v}})
			}
		}
		effective = copied
	}
	s, err := metav1.LabelSelectorAsSelector(effective)
	if err != nil {
		return labels.Nothing()
	}
	return s
}

// podAffinitySatisfied evaluates every RequiredDuringSchedulingIgnoredDuring
// Execution term of either PodAffinity (anti=false) or PodAntiAffinity
// (anti=true) against one candidate Node. RequiredDuringSchedulingRequired
// DuringExecution is never considered for either: upstream Kubernetes itself
// has never implemented it (see domain.Observation.SchedulingCandidates's
// own doc comment). A Pod with no Affinity set at all trivially satisfies
// both (zero terms to check).
func podAffinitySatisfied(pod *corev1.Pod, node *corev1.Node, allNodes []corev1.Node, allPods []corev1.Pod, namespaceLabels map[string]labels.Set, anti bool) bool {
	if pod.Spec.Affinity == nil {
		return true
	}
	var terms []corev1.PodAffinityTerm
	if anti {
		if pod.Spec.Affinity.PodAntiAffinity == nil {
			return true
		}
		terms = pod.Spec.Affinity.PodAntiAffinity.RequiredDuringSchedulingIgnoredDuringExecution
	} else {
		if pod.Spec.Affinity.PodAffinity == nil {
			return true
		}
		terms = pod.Spec.Affinity.PodAffinity.RequiredDuringSchedulingIgnoredDuringExecution
	}
	for i := range terms {
		term := &terms[i]
		if term.TopologyKey == "" {
			return false
		}
		nodeDomain, hasDomain := nodeTopologyDomain(node, term.TopologyKey)
		if !hasDomain {
			return false
		}
		allowedNamespaces := resolveTermNamespaces(pod.Namespace, term, namespaceLabels)
		sel := termSelector(pod, term.LabelSelector, term.MatchLabelKeys, term.MismatchLabelKeys)
		matchingDomains := map[string]bool{}
		for pi := range allPods {
			other := &allPods[pi]
			if other.UID == pod.UID || other.Spec.NodeName == "" || !allowedNamespaces[other.Namespace] {
				continue
			}
			if !sel.Matches(labels.Set(other.Labels)) {
				continue
			}
			otherNode := findNode(allNodes, other.Spec.NodeName)
			if otherNode == nil {
				continue
			}
			if d, ok := nodeTopologyDomain(otherNode, term.TopologyKey); ok {
				matchingDomains[d] = true
			}
		}
		satisfiesTerm := matchingDomains[nodeDomain]
		if anti {
			satisfiesTerm = !satisfiesTerm
		}
		if !satisfiesTerm {
			return false
		}
	}
	return true
}

func nodeTopologyDomain(node *corev1.Node, key string) (string, bool) {
	v, ok := node.Labels[key]
	if !ok {
		return "", false
	}
	return v, true
}

func findNode(nodes []corev1.Node, name string) *corev1.Node {
	for i := range nodes {
		if nodes[i].Name == name {
			return &nodes[i]
		}
	}
	return nil
}

// topologySpreadSatisfied evaluates every TopologySpreadConstraint whose
// WhenUnsatisfiable is DoNotSchedule (ScheduleAnyway is scoring-only -- see
// WhenUnsatisfiable's own doc comment -- and never blocks placement, so it
// is skipped here) against one candidate Node, using exactly the skew
// arithmetic TopologySpreadConstraint's own doc comment spells out
// (including its own worked examples, independently re-derived and
// confirmed against this implementation): skew = (this domain's matching-
// Pod count, including the incoming Pod) - (the minimum matching-Pod count
// across every eligible domain); the predicate fails when skew > MaxSkew.
func topologySpreadSatisfied(pod *corev1.Pod, node *corev1.Node, allNodes []corev1.Node, allPods []corev1.Pod, namespaceLabels map[string]labels.Set) bool {
	for i := range pod.Spec.TopologySpreadConstraints {
		tsc := &pod.Spec.TopologySpreadConstraints[i]
		if tsc.WhenUnsatisfiable != corev1.DoNotSchedule {
			continue
		}
		honorNodeAffinity := tsc.NodeAffinityPolicy == nil || *tsc.NodeAffinityPolicy == corev1.NodeInclusionPolicyHonor
		honorNodeTaints := tsc.NodeTaintsPolicy != nil && *tsc.NodeTaintsPolicy == corev1.NodeInclusionPolicyHonor
		eligible := func(n *corev1.Node) bool {
			if honorNodeAffinity {
				if ok, err := nodeaffinity.GetRequiredNodeAffinity(pod).Match(n); err != nil || !ok {
					return false
				}
			}
			if honorNodeTaints && !nodeTolerable(pod, n) {
				return false
			}
			return true
		}
		nodeDomain, hasDomain := nodeTopologyDomain(node, tsc.TopologyKey)
		if !hasDomain || !eligible(node) {
			return false
		}
		sel := termSelector(pod, tsc.LabelSelector, tsc.MatchLabelKeys, nil)
		counts := map[string]int{}
		domains := map[string]bool{}
		for ni := range allNodes {
			n := &allNodes[ni]
			d, ok := nodeTopologyDomain(n, tsc.TopologyKey)
			if !ok || !eligible(n) {
				continue
			}
			domains[d] = true
			if _, seen := counts[d]; !seen {
				counts[d] = 0
			}
		}
		for pi := range allPods {
			other := &allPods[pi]
			if other.UID == pod.UID || other.Spec.NodeName == "" {
				continue
			}
			if !sel.Matches(labels.Set(other.Labels)) {
				continue
			}
			otherNode := findNode(allNodes, other.Spec.NodeName)
			if otherNode == nil {
				continue
			}
			d, ok := nodeTopologyDomain(otherNode, tsc.TopologyKey)
			if !ok || !domains[d] {
				continue
			}
			counts[d]++
		}
		domainCount := len(domains)
		minDomains := int32(1)
		if tsc.MinDomains != nil {
			minDomains = *tsc.MinDomains
		}
		globalMin := 0
		if int32(domainCount) >= minDomains {
			globalMin = minInt(counts)
		}
		newCount := counts[nodeDomain] + 1
		if int32(newCount-globalMin) > tsc.MaxSkew {
			return false
		}
	}
	return true
}

func minInt(counts map[string]int) int {
	first := true
	m := 0
	for _, v := range counts {
		if first || v < m {
			m = v
			first = false
		}
	}
	return m
}
