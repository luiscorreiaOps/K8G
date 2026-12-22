// Package netreach evaluates whether Kubernetes NetworkPolicies and Cilium
// policies allow traffic between two workloads, using only collected
// evidence. It never sends traffic. Anything the evidence cannot decide
// (matchExpressions, ipBlock or CIDR peers, FQDN rules, namespace labels
// other than kubernetes.io/metadata.name, incomplete collection) yields
// "indeterminate" instead of a guess.
package netreach

import (
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/luiscorreiaOps/K8G/internal/domain"
)

const (
	Allowed       = "allowed"
	Denied        = "denied"
	Indeterminate = "indeterminate"
)

// Endpoint names a workload, Pod or Service: Kind/Namespace/Name.
type Endpoint struct {
	Kind      string `json:"kind"`
	Namespace string `json:"namespace"`
	Name      string `json:"name"`
}

func (e Endpoint) String() string { return e.Namespace + "/" + e.Kind + "/" + e.Name }

// Query is one reachability question. Port is the destination container
// port, or the Service port when To is a Service.
type Query struct {
	From     Endpoint `json:"from"`
	To       Endpoint `json:"to"`
	Port     int64    `json:"port"`
	Protocol string   `json:"protocol"`
}

// Side is the verdict of one direction: egress from the source or ingress
// to the destination.
type Side struct {
	Verdict string `json:"verdict"`
	// Policies select the Pod on this side; empty means the side is not
	// isolated and allows all traffic.
	Policies []string `json:"policies,omitempty"`
	// AllowedBy names the policies with a rule matching this traffic;
	// DeniedBy names Cilium deny rules that match it.
	AllowedBy []string `json:"allowedBy,omitempty"`
	DeniedBy  []string `json:"deniedBy,omitempty"`
	Reasons   []string `json:"reasons,omitempty"`
}

// PairResult is the verdict for one source Pod and one destination Pod.
type PairResult struct {
	FromPod string `json:"fromPod"`
	ToPod   string `json:"toPod"`
	// TargetPort is the destination container port evaluated, after
	// translating a Service port.
	TargetPort int64  `json:"targetPort,omitempty"`
	Verdict    string `json:"verdict"`
	Egress     Side   `json:"egress"`
	Ingress    Side   `json:"ingress"`
}

// Result aggregates every Pod pair. Verdict is the common verdict, or
// indeterminate when pairs disagree.
type Result struct {
	Query       Query                            `json:"query"`
	Verdict     string                           `json:"verdict"`
	Pairs       []PairResult                     `json:"pairs,omitempty"`
	Enforcement *domain.NetworkPolicyEnforcement `json:"enforcement,omitempty"`
	Limitations []string                         `json:"limitations,omitempty"`
}

// maxPairs bounds the evaluated Pod pairs for large workloads.
const maxPairs = 50

var (
	metadataNameKey = domain.Hash("kubernetes.io/metadata.name")
	// ciliumNamespaceKey mirrors collector.CiliumNamespaceLabel; Cilium
	// labels every endpoint with its namespace.
	ciliumNamespaceKey = domain.Hash("io.kubernetes.pod.namespace")
)

var policyKinds = map[string]bool{"NetworkPolicy": true, "CiliumNetworkPolicy": true, "CiliumClusterwideNetworkPolicy": true}

// target is one destination Pod and the container port to evaluate.
type target struct {
	pod     domain.Observation
	port    int64
	problem string
}

// Evaluate answers q against b. complete reports whether a resource
// ("pods", "networkpolicies", "services", "ciliumnetworkpolicies") was
// collected completely.
func Evaluate(b domain.Bundle, complete func(resource string) bool, q Query) Result {
	if q.Protocol == "" {
		q.Protocol = "TCP"
	}
	q.Protocol = strings.ToUpper(q.Protocol)
	r := Result{Query: q, Enforcement: b.NetworkPolicyEnforcement}
	if !complete("pods") || !complete("networkpolicies") {
		r.Verdict = Indeterminate
		r.Limitations = append(r.Limitations, "Pods or NetworkPolicies were not collected completely; a missing policy could change the answer.")
		return r
	}
	var pods, policies []domain.Observation
	byKey := map[string]domain.Observation{}
	for _, e := range b.Evidence {
		o := e.Observation
		byKey[refKey(o.Ref.Kind, o.Ref.Namespace, o.Ref.Name)] = o
		switch {
		case o.Ref.Kind == "Pod":
			if o.Phase != "Succeeded" && o.Phase != "Failed" {
				pods = append(pods, o)
			}
		case policyKinds[o.Ref.Kind]:
			policies = append(policies, o)
		}
	}
	if r.Enforcement != nil && r.Enforcement.Status == "not-enforced" {
		r.Limitations = append(r.Limitations, "NetworkPolicy is not enforced in this cluster ("+r.Enforcement.Source+"); the verdict describes the declared policy, and all traffic currently flows.")
	}
	sources := resolve(q.From, pods, byKey)
	var targets []target
	if strings.EqualFold(q.To.Kind, "Service") {
		var limitation string
		targets, limitation = serviceTargets(q, pods, byKey, complete)
		if limitation != "" {
			r.Verdict = Indeterminate
			r.Limitations = append(r.Limitations, limitation)
			return r
		}
	} else {
		for _, p := range resolve(q.To, pods, byKey) {
			targets = append(targets, target{pod: p, port: q.Port})
		}
	}
	if len(sources) == 0 || len(targets) == 0 {
		r.Verdict = Indeterminate
		missing := q.From.String()
		if len(sources) != 0 {
			missing = q.To.String()
		}
		r.Limitations = append(r.Limitations, fmt.Sprintf("No running Pod of %s was found in the collected evidence.", missing))
		return r
	}
	verdicts := map[string]bool{}
	for _, src := range sources {
		for _, dst := range targets {
			if len(r.Pairs) == maxPairs {
				r.Limitations = append(r.Limitations, fmt.Sprintf("Only the first %d Pod pairs were evaluated.", maxPairs))
				break
			}
			pair := PairResult{FromPod: src.Ref.Namespace + "/" + src.Ref.Name, ToPod: dst.pod.Ref.Namespace + "/" + dst.pod.Ref.Name, TargetPort: dst.port}
			if dst.problem != "" {
				pair.Verdict = Indeterminate
				pair.Ingress = Side{Verdict: Indeterminate, Reasons: []string{dst.problem}}
				pair.Egress = Side{Verdict: Indeterminate, Reasons: []string{dst.problem}}
			} else {
				pq := q
				pq.Port = dst.port
				pair.Egress = evaluateSide(policies, src, dst.pod, dst.pod, pq, "Egress")
				pair.Ingress = evaluateSide(policies, dst.pod, src, dst.pod, pq, "Ingress")
				pair.Verdict = combine(pair.Egress.Verdict, pair.Ingress.Verdict)
			}
			r.Pairs = append(r.Pairs, pair)
			verdicts[pair.Verdict] = true
		}
	}
	if len(verdicts) == 1 {
		for v := range verdicts {
			r.Verdict = v
		}
	} else {
		r.Verdict = Indeterminate
		r.Limitations = append(r.Limitations, "Pod pairs disagree; Pods of the same workload carry different labels or ports.")
	}
	if !complete("ciliumnetworkpolicies") {
		note := "CiliumNetworkPolicies were not collected (use --include-cilium-policies on clusters running Cilium); other CNI-specific policies and service mesh authorization are not considered."
		if r.Enforcement != nil && strings.Contains(r.Enforcement.Source, "cilium") {
			note = "Cilium enforces policy in this cluster, but CiliumNetworkPolicies were not collected; rerun with --include-cilium-policies."
		}
		r.Limitations = append(r.Limitations, note)
	} else {
		r.Limitations = append(r.Limitations, "Evaluates Kubernetes NetworkPolicy and Cilium L3/L4 rules; Cilium L7 rules, other CNI-specific policies and service mesh authorization are not considered.")
	}
	return r
}

// serviceTargets resolves a Service to its backing Pods and translates the
// Service port to each Pod's target port.
func serviceTargets(q Query, pods []domain.Observation, byKey map[string]domain.Observation, complete func(string) bool) ([]target, string) {
	if !complete("services") {
		return nil, "Services were not collected completely."
	}
	svc, ok := byKey[refKey("Service", q.To.Namespace, q.To.Name)]
	if !ok {
		return nil, fmt.Sprintf("Service %s was not found in the collected evidence.", q.To)
	}
	if len(svc.Selector) == 0 {
		return nil, fmt.Sprintf("Service %s has no selector; its endpoints are managed outside Kubernetes and cannot be resolved to Pods.", q.To)
	}
	var port *domain.ServicePort
	for i, p := range svc.ServicePorts {
		if p.Port == q.Port && strings.EqualFold(p.Protocol, q.Protocol) {
			port = &svc.ServicePorts[i]
		}
	}
	if port == nil {
		var offered []string
		for _, p := range svc.ServicePorts {
			offered = append(offered, fmt.Sprintf("%s/%d", p.Protocol, p.Port))
		}
		return nil, fmt.Sprintf("Service %s does not expose %s/%d (ports: %s).", q.To, q.Protocol, q.Port, strings.Join(offered, ", "))
	}
	var out []target
	for _, p := range pods {
		if p.Ref.Namespace != q.To.Namespace || !subset(svc.Selector, p.Labels) {
			continue
		}
		t := target{pod: p}
		switch n, err := strconv.ParseInt(port.TargetPort, 10, 64); {
		case port.TargetPort == "":
			t.port = port.Port
		case err == nil:
			t.port = n
		default:
			if resolved, ok := namedPort(p, port.TargetPort, q.Protocol); ok {
				t.port = resolved
			} else {
				t.problem = fmt.Sprintf("Pod %s declares no %s port named %q for the Service's targetPort.", p.Ref.Name, q.Protocol, port.TargetPort)
			}
		}
		out = append(out, t)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].pod.Ref.Name < out[j].pod.Ref.Name })
	return out, ""
}

func namedPort(pod domain.Observation, name, protocol string) (int64, bool) {
	for _, p := range pod.PodPorts {
		if p.Name == name && (protocol == "ANY" || strings.EqualFold(p.Protocol, protocol)) {
			return p.Port, true
		}
	}
	return 0, false
}

func combine(egress, ingress string) string {
	switch {
	case egress == Denied || ingress == Denied:
		return Denied
	case egress == Allowed && ingress == Allowed:
		return Allowed
	default:
		return Indeterminate
	}
}

// appliesTo reports whether policy p can select pod: same namespace, or a
// clusterwide Cilium policy.
func appliesTo(p, pod domain.Observation) bool {
	return p.Ref.Namespace == pod.Ref.Namespace || (p.Ref.Kind == "CiliumClusterwideNetworkPolicy" && p.Ref.Namespace == "")
}

// evaluateSide decides one direction for pod (the side being isolated)
// talking to peer. dst is the destination Pod, whose declared ports resolve
// named ports in either direction.
func evaluateSide(policies []domain.Observation, pod, peer, dst domain.Observation, q Query, direction string) Side {
	s := Side{}
	unknownSelection := false
	isolated := false
	var selecting []domain.Observation
	for _, p := range policies {
		if !appliesTo(p, pod) || !hasType(p, direction) {
			continue
		}
		if p.NetPolSelectorUnsupported {
			unknownSelection = true
			s.Reasons = append(s.Reasons, fmt.Sprintf("%s %s uses a selector K8G cannot evaluate (matchExpressions or reserved labels).", p.Ref.Kind, p.Ref.Name))
			continue
		}
		if subset(p.Selector, withNamespace(pod)) {
			selecting = append(selecting, p)
			s.Policies = append(s.Policies, p.Ref.Name)
			if !contains(p.NetPolNoDefaultDeny, direction) {
				isolated = true
			}
		}
	}
	unknownRule := unknownSelection
	unknownDeny := false
	for _, p := range selecting {
		allow, deny := p.NetPolIngress, p.NetPolIngressDeny
		if direction == "Egress" {
			allow, deny = p.NetPolEgress, p.NetPolEgressDeny
		}
		for _, rule := range deny {
			switch matchRule(rule, p, peer, dst, q) {
			case Allowed:
				s.DeniedBy = append(s.DeniedBy, p.Ref.Name)
			case Indeterminate:
				unknownDeny = true
			}
		}
		for _, rule := range allow {
			switch matchRule(rule, p, peer, dst, q) {
			case Allowed:
				s.AllowedBy = append(s.AllowedBy, p.Ref.Name)
			case Indeterminate:
				unknownRule = true
			}
		}
	}
	s.AllowedBy = dedupe(s.AllowedBy)
	s.DeniedBy = dedupe(s.DeniedBy)
	switch {
	case len(s.DeniedBy) > 0:
		s.Verdict = Denied
		s.Reasons = append(s.Reasons, fmt.Sprintf("A deny rule in %s matches %s/%d.", strings.Join(s.DeniedBy, ", "), q.Protocol, q.Port))
	case !isolated && !unknownSelection:
		if unknownDeny {
			s.Verdict = Indeterminate
			s.Reasons = append(s.Reasons, "A deny rule could not be evaluated from the evidence.")
		} else {
			s.Verdict = Allowed
			if len(selecting) == 0 {
				s.Reasons = append(s.Reasons, "No "+direction+" policy selects this Pod.")
			}
		}
	case len(s.AllowedBy) > 0 && !unknownDeny:
		s.Verdict = Allowed
	case len(s.AllowedBy) > 0 || unknownRule || unknownDeny:
		s.Verdict = Indeterminate
		s.Reasons = append(s.Reasons, "A rule could not be evaluated from the evidence (matchExpressions, an unresolved named port, an ipBlock, CIDR or FQDN peer, or a namespace label other than kubernetes.io/metadata.name).")
	default:
		s.Verdict = Denied
		s.Reasons = append(s.Reasons, fmt.Sprintf("Selected by %s, and no %s rule matches %s/%d.", strings.Join(s.Policies, ", "), strings.ToLower(direction), q.Protocol, q.Port))
	}
	return s
}

func matchRule(rule domain.NetPolRule, policy, peer, dst domain.Observation, q Query) string {
	ports := matchPorts(rule.Ports, dst, q)
	if ports == Denied {
		return Denied
	}
	peers := Allowed
	if len(rule.Peers) > 0 {
		peers = Denied
		for _, p := range rule.Peers {
			switch matchPeer(p, policy, peer) {
			case Allowed:
				peers = Allowed
			case Indeterminate:
				if peers == Denied {
					peers = Indeterminate
				}
			}
			if peers == Allowed {
				break
			}
		}
	}
	return combine(ports, peers)
}

func matchPorts(ports []domain.NetPolPort, dst domain.Observation, q Query) string {
	if len(ports) == 0 {
		return Allowed
	}
	result := Denied
	for _, p := range ports {
		if p.Protocol != "ANY" && !strings.EqualFold(p.Protocol, q.Protocol) {
			continue
		}
		if p.Port == "" {
			return Allowed
		}
		n, err := strconv.ParseInt(p.Port, 10, 64)
		if err != nil {
			// A named port refers to the destination Pod's declared ports.
			if len(dst.PodPorts) == 0 {
				result = Indeterminate
				continue
			}
			if resolved, ok := namedPort(dst, p.Port, q.Protocol); ok && resolved == q.Port {
				return Allowed
			}
			continue
		}
		end := n
		if p.EndPort >= n {
			end = p.EndPort
		}
		if q.Port >= n && q.Port <= end {
			return Allowed
		}
	}
	return result
}

func matchPeer(p domain.NetPolPeer, policy, peer domain.Observation) string {
	if p.Unsupported || p.IPBlock {
		return Indeterminate
	}
	namespaceOK := Allowed
	if p.HasNamespaceSelector {
		namespaceOK = matchNamespace(p.NamespaceSelector, peer.Ref.Namespace)
	} else if peer.Ref.Namespace != policy.Ref.Namespace {
		namespaceOK = Denied
	}
	podOK := Allowed
	if p.HasPodSelector && !subset(p.PodSelector, withNamespace(peer)) {
		podOK = Denied
	}
	return combine(namespaceOK, podOK)
}

// matchNamespace evaluates a namespaceSelector without Namespace objects:
// an empty selector matches every namespace, and the automatic
// kubernetes.io/metadata.name label equals the namespace name.
func matchNamespace(selector map[string]string, namespace string) string {
	if len(selector) == 0 {
		return Allowed
	}
	for k, v := range selector {
		if k != metadataNameKey {
			return Indeterminate
		}
		if v != domain.Hash(namespace) {
			return Denied
		}
	}
	return Allowed
}

func hasType(p domain.Observation, direction string) bool {
	if len(p.NetPolPolicyTypes) == 0 {
		// Kubernetes defaults: Ingress always, Egress when egress rules exist.
		return direction == "Ingress" || len(p.NetPolEgress) > 0
	}
	return contains(p.NetPolPolicyTypes, direction)
}

// withNamespace returns pod's labels plus the namespace label Cilium
// attaches to every endpoint. NetworkPolicy selectors never use that key.
func withNamespace(pod domain.Observation) map[string]string {
	labels := make(map[string]string, len(pod.Labels)+1)
	for k, v := range pod.Labels {
		labels[k] = v
	}
	labels[ciliumNamespaceKey] = domain.Hash(pod.Ref.Namespace)
	return labels
}

func subset(selector, labels map[string]string) bool {
	for k, v := range selector {
		if labels[k] != v {
			return false
		}
	}
	return true
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

func refKey(kind, namespace, name string) string { return kind + "/" + namespace + "/" + name }

// resolve returns the running Pods of e: the Pod itself, or the Pods whose
// owner chain (ReplicaSet, Deployment, StatefulSet, DaemonSet, Job, CronJob)
// reaches e, or the Pods a Service selects.
func resolve(e Endpoint, pods []domain.Observation, byKey map[string]domain.Observation) []domain.Observation {
	var out []domain.Observation
	svc, isService := byKey[refKey("Service", e.Namespace, e.Name)]
	isService = isService && strings.EqualFold(e.Kind, "Service")
	for _, p := range pods {
		if p.Ref.Namespace != e.Namespace {
			continue
		}
		switch {
		case strings.EqualFold(e.Kind, "Pod"):
			if p.Ref.Name == e.Name {
				out = append(out, p)
			}
		case isService:
			if len(svc.Selector) > 0 && subset(svc.Selector, p.Labels) {
				out = append(out, p)
			}
		case ownedBy(p, e, byKey, 0):
			out = append(out, p)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Ref.Name < out[j].Ref.Name })
	return out
}

func ownedBy(o domain.Observation, e Endpoint, byKey map[string]domain.Observation, depth int) bool {
	if depth > 3 {
		return false
	}
	for _, owner := range o.Owners {
		if strings.EqualFold(owner.Kind, e.Kind) && owner.Name == e.Name {
			return true
		}
		ns := owner.Namespace
		if ns == "" {
			ns = o.Ref.Namespace
		}
		if parent, ok := byKey[refKey(owner.Kind, ns, owner.Name)]; ok && ownedBy(parent, e, byKey, depth+1) {
			return true
		}
	}
	return false
}

func dedupe(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}
