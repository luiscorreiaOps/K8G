package kubernetes

import (
	"context"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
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

// simulateScheduling evaluates every Node as a placement candidate for each
// collected Pod that is still Pending and unassigned, and stores per-Node
// verdicts (see domain.SchedulingNodeVerdict) in
// Observation.SchedulingCandidates. It runs only with
// Options.SchedulingSimulation.
//
// It lists Pods, Nodes and Namespaces cluster-wide on its own because the
// predicates need unhashed typed objects, which Normalize does not keep.
// These objects are working state only, never emitted as evidence, so only
// o.MaxObjects, o.PageSize and the ctx deadline bound them.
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
		// The Evidence ID is the digest of the record, so changing an
		// Observation after evidence.New invalidates it: every bundle check
		// (export, the Evidence Vault, replay) would reject the whole
		// bundle. Re-digest the record it just changed.
		ev.ID = evidence.Digest(*ev)
	}
}

// findPendingPod returns the typed Pod for an Observation only while it is
// Pending with no Node assigned; verdicts for an already placed Pod would be
// stale.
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

// listTyped lists one GVR cluster-wide and converts each item with
// runtime.DefaultUnstructuredConverter. ok is false only when listing failed;
// an empty result is ok (for example, a cluster with no schedulable Nodes).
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

// evaluateNodeCandidate checks one (Pod, Node) pair. Checks do not
// short-circuit, so the verdict lists every failing predicate category.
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

// nodeTolerable checks the Node's NoSchedule and NoExecute taints against the
// Pod's tolerations; PreferNoSchedule only affects scoring. Comparison
// operators (Lt/Gt) are disabled because they are not GA.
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

// resolveTermNamespaces returns the namespaces a PodAffinityTerm applies to.
// Per the API docs, empty Namespaces with a nil NamespaceSelector means the
// Pod's own namespace; unlike LabelSelector, a nil NamespaceSelector does not
// mean "match nothing".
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

// termSelector builds the effective selector of a PodAffinityTerm or
// TopologySpreadConstraint, adding MatchLabelKeys as In and MismatchLabelKeys
// as NotIn requirements on the incoming Pod's values (keys it lacks are
// skipped). A nil selector matches no Pods.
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

// podAffinitySatisfied evaluates the required (IgnoredDuringExecution) terms
// of PodAffinity (anti=false) or PodAntiAffinity (anti=true) against one Node.
// A Pod without Affinity satisfies both.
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

// topologySpreadSatisfied evaluates each DoNotSchedule
// TopologySpreadConstraint (ScheduleAnyway only affects scoring) against one
// Node. Per the API docs, skew is the matching Pod count in the Node's domain,
// including the incoming Pod, minus the minimum across eligible domains; the
// predicate fails when skew > MaxSkew.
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
		if domainCount >= int(minDomains) {
			globalMin = minInt(counts)
		}
		newCount := counts[nodeDomain] + 1
		if newCount-globalMin > int(tsc.MaxSkew) {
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
