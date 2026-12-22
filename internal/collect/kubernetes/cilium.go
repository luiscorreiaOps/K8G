package kubernetes

import (
	"context"
	"strings"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
)

// Cilium policy resources, collected with --include-cilium-policies.
var (
	CiliumNetworkPoliciesGVR            = schema.GroupVersionResource{Group: "cilium.io", Version: "v2", Resource: "ciliumnetworkpolicies"}
	CiliumClusterwideNetworkPoliciesGVR = schema.GroupVersionResource{Group: "cilium.io", Version: "v2", Resource: "ciliumclusterwidenetworkpolicies"}
)

// CiliumNamespaceLabel is the label Cilium attaches to every endpoint with
// its namespace. Selectors keep it (hashed) and the reachability evaluator
// adds it to each Pod's labels, as Cilium does.
const CiliumNamespaceLabel = "io.kubernetes.pod.namespace"

// HostOnlyPolicyType marks a Cilium host policy (spec.nodeSelector), which
// selects Nodes rather than Pods.
const HostOnlyPolicyType = "HostOnly"

const ciliumNamespaceLabelsPrefix = "io.cilium.k8s.namespace.labels."

// ciliumSelector converts a Cilium label selector into hashed matchLabels.
// Source prefixes (k8s:, any:) are dropped. A namespace-label selector on
// kubernetes.io/metadata.name becomes the namespace label; other reserved
// Cilium or Kubernetes labels, matchExpressions and other namespace labels
// cannot be evaluated from Pod evidence and are reported as unsupported.
func ciliumSelector(sel map[string]any) (labels map[string]string, namespaced, unsupported bool) {
	if expr, _, _ := unstructured.NestedSlice(sel, "matchExpressions"); len(expr) > 0 {
		unsupported = true
	}
	raw, _, _ := unstructured.NestedStringMap(sel, "matchLabels")
	plain := map[string]string{}
	for k, v := range raw {
		key := k
		for _, prefix := range []string{"k8s:", "any:"} {
			key = strings.TrimPrefix(key, prefix)
		}
		switch {
		case key == CiliumNamespaceLabel:
			namespaced = true
		case key == ciliumNamespaceLabelsPrefix+"kubernetes.io/metadata.name":
			key = CiliumNamespaceLabel
			namespaced = true
		case strings.HasPrefix(key, "io.cilium.") || strings.HasPrefix(key, "io.kubernetes.") || strings.HasPrefix(key, "reserved:"):
			unsupported = true
			continue
		}
		plain[key] = v
	}
	return hashedMap(plain), namespaced, unsupported
}

var ciliumIngressPeers = []string{"fromEndpoints", "fromEntities", "fromCIDR", "fromCIDRSet", "fromRequires", "fromGroups", "fromNodes"}
var ciliumEgressPeers = []string{"toEndpoints", "toEntities", "toCIDR", "toCIDRSet", "toRequires", "toGroups", "toNodes", "toFQDNs", "toServices"}

// ciliumRule converts one Cilium rule. ok is false for a rule that can never
// match Pod-to-Pod traffic: an empty rule ({}), or one whose only peers are
// non-Pod entities or Nodes.
func ciliumRule(raw map[string]any, clusterwide bool, peerFields []string) (domain.NetPolRule, bool) {
	rule := domain.NetPolRule{}
	hasPeerField := false
	for _, field := range peerFields {
		values, found, _ := unstructured.NestedFieldNoCopy(raw, field)
		if !found || values == nil {
			continue
		}
		hasPeerField = true
		list, _ := values.([]any)
		switch field {
		case "fromEndpoints", "toEndpoints":
			for _, v := range list {
				labels, namespaced, unsupported := ciliumSelector(asMap(v))
				peer := domain.NetPolPeer{HasPodSelector: true, PodSelector: labels, Unsupported: unsupported}
				if namespaced || clusterwide {
					// The namespace, if any, is part of the selector itself.
					peer.HasNamespaceSelector = true
					peer.NamespaceSelector = map[string]string{}
				}
				rule.Peers = append(rule.Peers, peer)
			}
		case "fromEntities", "toEntities":
			for _, v := range list {
				if e, _ := v.(string); e == "all" || e == "cluster" {
					rule.Peers = append(rule.Peers, domain.NetPolPeer{HasPodSelector: true, PodSelector: map[string]string{}, HasNamespaceSelector: true, NamespaceSelector: map[string]string{}})
				}
			}
		case "fromNodes", "toNodes":
			// Nodes are not Pods.
		default:
			// CIDRs, FQDNs, Services, cloud groups and requirements cannot be
			// matched against Pod evidence.
			if len(list) > 0 || field == "toFQDNs" {
				rule.Peers = append(rule.Peers, domain.NetPolPeer{IPBlock: true})
			}
		}
	}
	for _, tp := range objects(raw, "toPorts") {
		for _, pv := range objects(asMap(tp), "ports") {
			p := asMap(pv)
			port := domain.NetPolPort{Protocol: strings.ToUpper(str(p, "protocol"))}
			if port.Protocol == "" {
				port.Protocol = "ANY"
			}
			if v := str(p, "port"); v != "" && v != "0" {
				port.Port = evidence.Safe(v)
			}
			if end := integer(p, "endPort"); end > 0 {
				port.EndPort = end
			} else if v, ok := p["endPort"].(float64); ok {
				port.EndPort = int64(v)
			}
			rule.Ports = append(rule.Ports, port)
		}
	}
	if hasPeerField && len(rule.Peers) == 0 {
		return rule, false
	}
	if !hasPeerField && len(rule.Ports) == 0 {
		return rule, false
	}
	return rule, true
}

func ciliumRules(spec map[string]any, section string, clusterwide bool, peerFields []string) (rules []domain.NetPolRule, present bool) {
	values, found, _ := unstructured.NestedFieldNoCopy(spec, section)
	if !found {
		return nil, false
	}
	list, _ := values.([]any)
	for _, v := range list {
		if rule, ok := ciliumRule(asMap(v), clusterwide, peerFields); ok {
			rules = append(rules, rule)
		}
	}
	return rules, true
}

// normalizeCiliumPolicy maps a CiliumNetworkPolicy or
// CiliumClusterwideNetworkPolicy onto the NetworkPolicy rule model.
func normalizeCiliumPolicy(o *domain.Observation, m map[string]any, clusterwide bool) {
	spec, hasSpec, _ := unstructured.NestedMap(m, "spec")
	if !hasSpec {
		specs, _, _ := unstructured.NestedSlice(m, "specs")
		if len(specs) != 1 {
			// Several rule sets with different selectors are not modeled.
			o.NetPolSelectorUnsupported = true
			return
		}
		spec = asMap(specs[0])
	}
	if _, ok := spec["nodeSelector"]; ok {
		o.NetPolPolicyTypes = []string{HostOnlyPolicyType}
		return
	}
	selector, _ := spec["endpointSelector"].(map[string]any)
	labels, _, unsupported := ciliumSelector(selector)
	o.Selector = labels
	o.NetPolSelectorUnsupported = unsupported
	var ingressPresent, egressPresent, ingressDenyPresent, egressDenyPresent bool
	o.NetPolIngress, ingressPresent = ciliumRules(spec, "ingress", clusterwide, ciliumIngressPeers)
	o.NetPolEgress, egressPresent = ciliumRules(spec, "egress", clusterwide, ciliumEgressPeers)
	o.NetPolIngressDeny, ingressDenyPresent = ciliumRules(spec, "ingressDeny", clusterwide, ciliumIngressPeers)
	o.NetPolEgressDeny, egressDenyPresent = ciliumRules(spec, "egressDeny", clusterwide, ciliumEgressPeers)
	if ingressPresent || ingressDenyPresent {
		o.NetPolPolicyTypes = append(o.NetPolPolicyTypes, "Ingress")
	}
	if egressPresent || egressDenyPresent {
		o.NetPolPolicyTypes = append(o.NetPolPolicyTypes, "Egress")
	}
	if len(o.NetPolPolicyTypes) == 0 {
		// Selects endpoints without restricting either direction.
		o.NetPolPolicyTypes = []string{HostOnlyPolicyType}
	}
	for _, direction := range []string{"ingress", "egress"} {
		if v, found, _ := unstructured.NestedBool(spec, "enableDefaultDeny", direction); found && !v {
			o.NetPolNoDefaultDeny = append(o.NetPolNoDefaultDeny, strings.ToUpper(direction[:1])+direction[1:])
		}
	}
}

var daemonSetsGVR = schema.GroupVersionResource{Group: "apps", Version: "v1", Resource: "daemonsets"}

// policyEngines are kube-system DaemonSets of network plugins that enforce
// NetworkPolicy. aws-node (EKS VPC CNI) enforces only when its node agent
// runs with --enable-network-policy=true.
var policyEngines = []string{"calico-node", "cilium", "antrea-agent", "kube-router", "weave-net", "canal"}

// PolicyEngineDaemonSets lists every DaemonSet name the detection reads.
func PolicyEngineDaemonSets() []string {
	return append([]string{"aws-node", "kindnet"}, policyEngines...)
}

// kindnetPolicySince is the first kindnetd image tag (kind v0.24) that
// enforces NetworkPolicy; tags are vYYYYMMDD-<commit>.
const kindnetPolicySince = "20240813"

// ClassifyEnforcement decides enforcement from the container args and
// "image=<ref>" entries of the kube-system DaemonSets found. readable is
// false when no DaemonSet lookup succeeded.
func ClassifyEnforcement(present map[string][]string, readable bool) domain.NetworkPolicyEnforcement {
	if !readable {
		return domain.NetworkPolicyEnforcement{Status: "unknown", Source: "kube-system DaemonSets could not be read"}
	}
	for _, name := range policyEngines {
		if _, ok := present[name]; ok {
			return domain.NetworkPolicyEnforcement{Status: "enforced", Source: "kube-system/" + name}
		}
	}
	if values, ok := present["kindnet"]; ok {
		for _, v := range values {
			image, found := strings.CutPrefix(v, "image=")
			if !found || !strings.Contains(image, "kindnetd:v") {
				continue
			}
			tag := image[strings.LastIndex(image, ":v")+2:]
			if len(tag) >= 8 && tag[:8] >= kindnetPolicySince {
				return domain.NetworkPolicyEnforcement{Status: "enforced", Source: "kube-system/kindnet"}
			}
			if len(tag) >= 8 {
				return domain.NetworkPolicyEnforcement{Status: "not-enforced", Source: "kube-system/kindnet " + tag[:8] + " predates NetworkPolicy support (kind v0.24)"}
			}
		}
		return domain.NetworkPolicyEnforcement{Status: "unknown", Source: "kube-system/kindnet version could not be determined"}
	}
	if args, ok := present["aws-node"]; ok {
		for _, a := range args {
			if a == "--enable-network-policy=true" {
				return domain.NetworkPolicyEnforcement{Status: "enforced", Source: "kube-system/aws-node network policy agent"}
			}
		}
		return domain.NetworkPolicyEnforcement{Status: "not-enforced", Source: "kube-system/aws-node runs with --enable-network-policy=false"}
	}
	return domain.NetworkPolicyEnforcement{Status: "unknown", Source: "no known NetworkPolicy engine found in kube-system"}
}

// DetectNetworkPolicyEnforcement Gets each known DaemonSet and reads only its
// container args and images.
func DetectNetworkPolicyEnforcement(ctx context.Context, client dynamic.Interface) domain.NetworkPolicyEnforcement {
	present := map[string][]string{}
	readable := false
	for _, name := range PolicyEngineDaemonSets() {
		ds, err := client.Resource(daemonSetsGVR).Namespace("kube-system").Get(ctx, name, metav1.GetOptions{})
		if apierrors.IsNotFound(err) {
			readable = true
			continue
		}
		if err != nil {
			continue
		}
		readable = true
		var args []string
		containers, _, _ := unstructured.NestedSlice(ds.Object, "spec", "template", "spec", "containers")
		for _, c := range containers {
			a, _, _ := unstructured.NestedStringSlice(asMap(c), "args")
			args = append(args, a...)
			if image, _, _ := unstructured.NestedString(asMap(c), "image"); image != "" {
				args = append(args, "image="+image)
			}
		}
		present[name] = args
	}
	return ClassifyEnforcement(present, readable)
}
