package kubernetes

import (
	"net/netip"
	"strconv"
	"strings"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
	"github.com/luiscorreiaOps/K8G/internal/netreach/selector"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

// Calico policy resources, collected with --include-calico-policies. The
// crd.projectcalico.org/v1 CRDs exist in every Calico install, with or
// without the projectcalico.org/v3 API server, and share its spec.
// Kubernetes NetworkPolicies are not stored there, so nothing is counted
// twice.
var (
	CalicoNetworkPoliciesGVR       = schema.GroupVersionResource{Group: "crd.projectcalico.org", Version: "v1", Resource: "networkpolicies"}
	CalicoGlobalNetworkPoliciesGVR = schema.GroupVersionResource{Group: "crd.projectcalico.org", Version: "v1", Resource: "globalnetworkpolicies"}
	CalicoTiersGVR                 = schema.GroupVersionResource{Group: "crd.projectcalico.org", Version: "v1", Resource: "tiers"}
)

// hashedSelector parses a Calico selector and hashes its keys and values.
// Errors name the field only, never the selector text, which holds raw
// labels.
func hashedSelector(field, raw string) (string, string) {
	e, err := selector.Parse(raw)
	if err != nil {
		return "", field + " is not a valid selector"
	}
	h, err := e.Hashed(hashString)
	if err != nil {
		return "", field + ": " + err.Error()
	}
	return h.String(), ""
}

// floatField reads a number that may decode as int64 or float64.
func floatField(m map[string]any, p ...string) *float64 {
	v, found, _ := unstructured.NestedFieldNoCopy(m, p...)
	if !found {
		return nil
	}
	switch n := v.(type) {
	case int64:
		f := float64(n)
		return &f
	case float64:
		return &n
	case string:
		if f, err := strconv.ParseFloat(n, 64); err == nil {
			return &f
		}
	}
	return nil
}

// protocolName maps a Calico or Antrea protocol (name or IANA number) to
// the upper-case name reach queries use.
func protocolName(v any) string {
	switch p := v.(type) {
	case string:
		if n, err := strconv.Atoi(p); err == nil {
			return protocolName(int64(n))
		}
		return strings.ToUpper(evidence.Safe(p))
	case int64:
		switch p {
		case 6:
			return "TCP"
		case 17:
			return "UDP"
		case 132:
			return "SCTP"
		case 1:
			return "ICMP"
		}
		return strconv.FormatInt(p, 10)
	case float64:
		return protocolName(int64(p))
	}
	return ""
}

func validNets(list []string) ([]string, string) {
	var out []string
	for _, n := range list {
		if _, err := netip.ParsePrefix(n); err != nil {
			if a, err := netip.ParseAddr(n); err == nil {
				out = append(out, netip.PrefixFrom(a, a.BitLen()).String())
				continue
			}
			return nil, "a CIDR is not valid"
		}
		out = append(out, n)
	}
	return out, ""
}

// calicoPorts reads Calico ports: numbers, "start:end" ranges or names.
func calicoPorts(list []any, protocol string) []domain.NetPolPort {
	if protocol == "" {
		protocol = "ANY"
	}
	var out []domain.NetPolPort
	for _, v := range list {
		p := domain.NetPolPort{Protocol: protocol}
		switch n := v.(type) {
		case int64:
			p.Port = strconv.FormatInt(n, 10)
		case float64:
			p.Port = strconv.FormatInt(int64(n), 10)
		case string:
			if start, end, ok := strings.Cut(n, ":"); ok {
				e, err := strconv.ParseInt(end, 10, 64)
				if _, err2 := strconv.ParseInt(start, 10, 64); err != nil || err2 != nil {
					p.Port = evidence.Safe(n)
				} else {
					p.Port, p.EndPort = start, e
				}
			} else {
				p.Port = evidence.Safe(n)
			}
		}
		out = append(out, p)
	}
	return out
}

// calicoEntity converts an EntityRule, without its ports.
func calicoEntity(m map[string]any, namespaced bool) (domain.PolicyEntity, bool) {
	e := domain.PolicyEntity{}
	set := false
	for _, f := range []struct {
		field  string
		target *string
	}{{"selector", &e.Selector}, {"notSelector", &e.NotSelector}, {"namespaceSelector", &e.NamespaceSelector}} {
		raw, found, _ := unstructured.NestedString(m, f.field)
		if !found || strings.TrimSpace(raw) == "" {
			continue
		}
		set = true
		h, problem := hashedSelector(f.field, raw)
		if problem != "" {
			e.Unsupported = append(e.Unsupported, problem)
		}
		*f.target = h
	}
	for _, f := range []struct {
		field  string
		target *[]string
	}{{"nets", &e.Nets}, {"notNets", &e.NotNets}} {
		list := stringSlice(m, f.field)
		if len(list) == 0 {
			continue
		}
		set = true
		nets, problem := validNets(list)
		if problem != "" {
			e.Unsupported = append(e.Unsupported, f.field+": "+problem)
		}
		*f.target = nets
	}
	if sa, ok := m["serviceAccounts"].(map[string]any); ok {
		set = true
		for _, n := range stringSlice(sa, "names") {
			e.ServiceAccounts = append(e.ServiceAccounts, evidence.Safe(n))
		}
		if raw := str(sa, "selector"); strings.TrimSpace(raw) != "" {
			h, problem := hashedSelector("serviceAccounts.selector", raw)
			if problem != "" {
				e.Unsupported = append(e.Unsupported, problem)
			}
			e.ServiceAccountSelector = h
		}
	}
	if _, ok := m["services"]; ok {
		set = true
		e.Unsupported = append(e.Unsupported, "a services match is not evaluated")
	}
	e.SameNamespace = namespaced && e.NamespaceSelector == ""
	return e, set
}

func calicoRule(m map[string]any, ingress, namespaced bool) domain.OrderedRule {
	r := domain.OrderedRule{}
	switch a := strings.ToLower(str(m, "action")); a {
	case "allow", "deny", "log", "pass":
		r.Action = strings.ToUpper(a[:1]) + a[1:]
	default:
		r.Action = "Unknown"
		r.Unsupported = append(r.Unsupported, "the rule action is not Allow, Deny, Log or Pass")
	}
	r.Protocol = protocolName(m["protocol"])
	r.NotProtocol = protocolName(m["notProtocol"])
	r.IPVersion = integer(m, "ipVersion")
	if _, ok := m["http"]; ok {
		r.Unsupported = append(r.Unsupported, "an http match needs Calico application layer policy and is not evaluated")
	}
	source, _ := m["source"].(map[string]any)
	destination, _ := m["destination"].(map[string]any)
	if len(objects(source, "ports")) > 0 || len(objects(source, "notPorts")) > 0 {
		r.Unsupported = append(r.Unsupported, "source ports are ephemeral and not evaluated")
	}
	r.Ports = calicoPorts(objects(destination, "ports"), r.Protocol)
	r.NotPorts = calicoPorts(objects(destination, "notPorts"), r.Protocol)
	peer, local := source, destination
	if !ingress {
		peer, local = destination, source
	}
	if e, ok := calicoEntity(peer, namespaced); ok {
		r.Peers = []domain.PolicyEntity{e}
	}
	if e, ok := calicoEntity(local, namespaced); ok {
		r.Local = &e
	}
	return r
}

// normalizeCalicoPolicy maps a Calico NetworkPolicy or GlobalNetworkPolicy.
func normalizeCalicoPolicy(o *domain.Observation, m map[string]any, global bool) {
	p := &domain.OrderedPolicy{Engine: "calico", Tier: str(m, "spec", "tier"), Order: floatField(m, "spec", "order")}
	if p.Tier == "" {
		p.Tier = "default"
	}
	applied := domain.PolicyEntity{SameNamespace: !global}
	raw := str(m, "spec", "selector")
	h, problem := hashedSelector("spec.selector", raw)
	applied.Selector = h
	if problem != "" {
		applied.Unsupported = append(applied.Unsupported, problem)
	}
	if ns := str(m, "spec", "namespaceSelector"); global && strings.TrimSpace(ns) != "" {
		h, problem := hashedSelector("spec.namespaceSelector", ns)
		applied.NamespaceSelector = h
		if problem != "" {
			applied.Unsupported = append(applied.Unsupported, problem)
		}
	}
	if sa := str(m, "spec", "serviceAccountSelector"); strings.TrimSpace(sa) != "" {
		h, problem := hashedSelector("spec.serviceAccountSelector", sa)
		applied.ServiceAccountSelector = h
		if problem != "" {
			applied.Unsupported = append(applied.Unsupported, problem)
		}
	}
	for _, field := range []string{"doNotTrack", "preDNAT"} {
		if v, _, _ := unstructured.NestedBool(m, "spec", field); v {
			// Such policies apply to host endpoints only.
			applied = domain.PolicyEntity{NonPod: true}
		}
	}
	p.AppliedTo = []domain.PolicyEntity{applied}
	for _, v := range objects(m, "spec", "ingress") {
		p.Ingress = append(p.Ingress, calicoRule(asMap(v), true, !global))
	}
	for _, v := range objects(m, "spec", "egress") {
		p.Egress = append(p.Egress, calicoRule(asMap(v), false, !global))
	}
	p.Types = stringSlice(m, "spec", "types")
	if len(p.Types) == 0 {
		_, hasEgress, _ := unstructured.NestedFieldNoCopy(m, "spec", "egress")
		_, hasIngress, _ := unstructured.NestedFieldNoCopy(m, "spec", "ingress")
		switch {
		case hasEgress && hasIngress:
			p.Types = []string{"Ingress", "Egress"}
		case hasEgress:
			p.Types = []string{"Egress"}
		default:
			p.Types = []string{"Ingress"}
		}
	}
	o.OrderedPolicy = p
}

func normalizeCalicoTier(o *domain.Observation, m map[string]any) {
	t := &domain.PolicyTier{Engine: "calico", Order: floatField(m, "spec", "order"), DefaultAction: "Deny"}
	if strings.EqualFold(str(m, "spec", "defaultAction"), "Pass") {
		t.DefaultAction = "Pass"
	}
	o.PolicyTier = t
}

func hashString(s string) string { return domain.Hash(s) }
