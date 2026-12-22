package kubernetes

import (
	"strconv"
	"strings"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
	"github.com/luiscorreiaOps/K8G/internal/netreach/selector"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

// Antrea-native policy resources, collected with --include-antrea-policies.
var (
	AntreaNetworkPoliciesGVR        = schema.GroupVersionResource{Group: "crd.antrea.io", Version: "v1beta1", Resource: "networkpolicies"}
	AntreaClusterNetworkPoliciesGVR = schema.GroupVersionResource{Group: "crd.antrea.io", Version: "v1beta1", Resource: "clusternetworkpolicies"}
	AntreaTiersGVR                  = schema.GroupVersionResource{Group: "crd.antrea.io", Version: "v1beta1", Resource: "tiers"}
)

// PolicyEngineGVRs lists the Calico and Antrea resources Complete answers
// for by group-qualified resource name.
func PolicyEngineGVRs() []schema.GroupVersionResource {
	return []schema.GroupVersionResource{CalicoNetworkPoliciesGVR, CalicoGlobalNetworkPoliciesGVR, CalicoTiersGVR, AntreaNetworkPoliciesGVR, AntreaClusterNetworkPoliciesGVR, AntreaTiersGVR}
}

// labelSelector converts a Kubernetes LabelSelector into a hashed selector
// expression.
func labelSelector(field string, m map[string]any) (string, string) {
	labels, _, _ := unstructured.NestedStringMap(m, "matchLabels")
	var reqs []selector.Requirement
	for _, v := range objects(m, "matchExpressions") {
		r := asMap(v)
		reqs = append(reqs, selector.Requirement{Key: str(r, "key"), Operator: str(r, "operator"), Values: stringSlice(r, "values")})
	}
	e, err := selector.FromLabelSelector(labels, reqs)
	if err != nil {
		return "", field + ": " + err.Error()
	}
	h, err := e.Hashed(hashString)
	if err != nil {
		return "", field + ": " + err.Error()
	}
	return h.String(), ""
}

func namespaceNameSelector(namespace string) string {
	e := &selector.Expr{Op: "==", Key: domain.Hash("kubernetes.io/metadata.name"), Values: []string{domain.Hash(namespace)}}
	return e.String()
}

// antreaEntity converts an appliedTo or peer entry. namespaced is true for
// an Antrea NetworkPolicy, whose bare podSelector means its own namespace;
// a ClusterNetworkPolicy's means every namespace.
func antreaEntity(m map[string]any, namespaced bool) domain.PolicyEntity {
	e := domain.PolicyEntity{}
	note := func(reason string) {
		if reason != "" {
			e.Unsupported = append(e.Unsupported, reason)
		}
	}
	_, hasPods := m["podSelector"]
	_, hasNamespaces := m["namespaceSelector"]
	if hasPods || hasNamespaces {
		e.Selector = selector.All.String()
	}
	if ps, ok := m["podSelector"].(map[string]any); ok {
		var reason string
		e.Selector, reason = labelSelector("podSelector", ps)
		note(reason)
	}
	if ns, ok := m["namespaceSelector"].(map[string]any); ok {
		var reason string
		e.NamespaceSelector, reason = labelSelector("namespaceSelector", ns)
		note(reason)
	}
	if ns, ok := m["namespaces"].(map[string]any); ok {
		if strings.EqualFold(str(ns, "match"), "Self") {
			e.SelfNamespace = true
			if e.Selector == "" {
				e.Selector = selector.All.String()
			}
		} else {
			note("namespaces other than match: Self are not evaluated")
		}
	}
	if ip, ok := m["ipBlock"].(map[string]any); ok {
		nets, reason := validNets([]string{str(ip, "cidr")})
		e.Nets = nets
		if reason != "" {
			note("ipBlock: " + reason)
		}
		except, reason := validNets(stringSlice(ip, "except"))
		e.NotNets = except
		if reason != "" {
			note("ipBlock.except: " + reason)
		}
	}
	if sa, ok := m["serviceAccount"].(map[string]any); ok {
		e.ServiceAccounts = []string{evidence.Safe(str(sa, "name"))}
		e.NamespaceSelector = namespaceNameSelector(str(sa, "namespace"))
	}
	if _, ok := m["nodeSelector"]; ok {
		e.NonPod = true
	}
	for _, f := range [][2]string{
		{"group", "Group and ClusterGroup references are not collected"},
		{"fqdn", "FQDN peers are not evaluated"},
		{"service", "a Service appliedTo is not evaluated"},
		{"scope", "multi-cluster scope is not evaluated"},
	} {
		if _, ok := m[f[0]]; ok {
			note(f[1])
		}
	}
	if namespaced && e.NamespaceSelector == "" && !e.SelfNamespace && (e.Selector != "" || len(e.ServiceAccounts) > 0) {
		e.SameNamespace = true
	}
	if e.Selector == "" && e.NamespaceSelector == "" && len(e.Nets) == 0 && len(e.ServiceAccounts) == 0 && !e.NonPod && len(e.Unsupported) == 0 {
		note("an empty peer is not evaluated")
	}
	return e
}

func antreaRule(m map[string]any, ingress, namespaced bool) domain.OrderedRule {
	r := domain.OrderedRule{}
	switch a := strings.ToLower(str(m, "action")); a {
	case "allow", "drop", "reject", "pass":
		r.Action = strings.ToUpper(a[:1]) + a[1:]
	default:
		r.Action = "Unknown"
		r.Unsupported = append(r.Unsupported, "the rule action is not Allow, Drop, Reject or Pass")
	}
	peerField := "from"
	if !ingress {
		peerField = "to"
	}
	for _, v := range objects(m, peerField) {
		r.Peers = append(r.Peers, antreaEntity(asMap(v), namespaced))
	}
	if _, ok := m[peerField]; ok && len(r.Peers) == 0 {
		// An explicit empty list matches nothing.
		r.Peers = []domain.PolicyEntity{{NonPod: true}}
	}
	for _, v := range objects(m, "appliedTo") {
		r.AppliedTo = append(r.AppliedTo, antreaEntity(asMap(v), namespaced))
	}
	for _, v := range objects(m, "ports") {
		p := asMap(v)
		port := domain.NetPolPort{Protocol: protocolName(p["protocol"])}
		if port.Protocol == "" {
			port.Protocol = "TCP"
		}
		switch n := p["port"].(type) {
		case int64:
			port.Port = strconv.FormatInt(n, 10)
		case float64:
			port.Port = strconv.FormatInt(int64(n), 10)
		case string:
			port.Port = evidence.Safe(n)
		}
		if end := integer(p, "endPort"); end > 0 {
			port.EndPort = end
		}
		if _, ok := p["sourcePort"]; ok {
			r.Unsupported = append(r.Unsupported, "source ports are ephemeral and not evaluated")
		}
		r.Ports = append(r.Ports, port)
	}
	if protocols := objects(m, "protocols"); len(protocols) > 0 {
		if len(r.Ports) > 0 {
			r.Unsupported = append(r.Unsupported, "ports combined with protocols are not evaluated")
		}
		// Only ICMP and IGMP are expressed here; neither is TCP, UDP or SCTP.
		r.Protocol = "ICMP"
		if _, ok := asMap(protocols[0])["igmp"]; ok {
			r.Protocol = "IGMP"
		}
	}
	if _, ok := m["toServices"]; ok {
		r.Unsupported = append(r.Unsupported, "toServices peers are not evaluated")
	}
	for _, v := range objects(m, "l7Protocols") {
		r.L7 = append(r.L7, antreaL7(asMap(v))...)
	}
	return r
}

func antreaL7(m map[string]any) []string {
	var out []string
	if h, ok := m["http"].(map[string]any); ok {
		parts := []string{"HTTP"}
		for _, f := range []string{"method", "host", "path"} {
			if v := str(h, f); v != "" {
				parts = append(parts, f+"="+l7Value(v))
			}
		}
		if len(parts) == 1 {
			parts = append(parts, "any request")
		}
		out = append(out, strings.Join(parts, " "))
	}
	if t, ok := m["tls"].(map[string]any); ok {
		out = append(out, "TLS SNI "+l7Value(str(t, "sni")))
	}
	if len(out) == 0 {
		out = append(out, "an L7 protocol rule")
	}
	return out
}

// normalizeAntreaPolicy maps an Antrea NetworkPolicy or ClusterNetworkPolicy.
func normalizeAntreaPolicy(o *domain.Observation, m map[string]any, cluster bool) {
	p := &domain.OrderedPolicy{Engine: "antrea", Tier: strings.ToLower(str(m, "spec", "tier")), Order: floatField(m, "spec", "priority")}
	if p.Tier == "" {
		p.Tier = "application"
	}
	if p.Order == nil {
		p.Unsupported = append(p.Unsupported, "spec.priority is missing")
	}
	for _, v := range objects(m, "spec", "appliedTo") {
		p.AppliedTo = append(p.AppliedTo, antreaEntity(asMap(v), !cluster))
	}
	for _, v := range objects(m, "spec", "ingress") {
		p.Ingress = append(p.Ingress, antreaRule(asMap(v), true, !cluster))
	}
	for _, v := range objects(m, "spec", "egress") {
		p.Egress = append(p.Egress, antreaRule(asMap(v), false, !cluster))
	}
	o.OrderedPolicy = p
}

func normalizeAntreaTier(o *domain.Observation, m map[string]any) {
	o.PolicyTier = &domain.PolicyTier{Engine: "antrea", Order: floatField(m, "spec", "priority")}
}
