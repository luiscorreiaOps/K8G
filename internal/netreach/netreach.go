// Package netreach evaluates whether Kubernetes NetworkPolicies and Cilium,
// Calico or Antrea policies allow traffic between two workloads, using only
// collected evidence. It never sends traffic. Anything the evidence cannot
// decide (matchExpressions in Kubernetes or Cilium selectors, ipBlock or
// CIDR peers without Pod IPs, FQDN rules, namespace labels other than the
// namespace name, incomplete collection) yields "indeterminate" instead of a
// guess.
//
// Only one engine enforces policy in a cluster, so its semantics decide how
// the policies combine:
//   - Kubernetes NetworkPolicy alone, or with Cilium: a Pod selected for a
//     direction is isolated and allows the union of the selecting policies'
//     rules; Cilium deny rules win over any allow.
//   - Calico: Kubernetes NetworkPolicies join Calico's default tier at order
//     1000 next to Calico NetworkPolicies and GlobalNetworkPolicies; tiers,
//     orders and rule actions decide (see calicoSide).
//   - Antrea: Antrea-native policies in tiers before baseline, then
//     Kubernetes NetworkPolicies, then the baseline tier (see antreaSide).
//
// The engine is the one the enforcement detection names; without it, the
// only engine whose policies were collected. Policies of other engines are
// ignored with a limitation note.
package netreach

import (
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/netreach/selector"
)

const (
	Allowed = "allowed"
	Denied  = "denied"
	// L7Restricted means L3/L4 rules allow the flow but L7 rules (Cilium
	// HTTP, DNS, Kafka or l7proto, Antrea l7Protocols) further restrict
	// which requests pass.
	L7Restricted  = "l7-restricted"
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
	// L7 summarizes the L7 constraints when the verdict is l7-restricted.
	L7 []string `json:"l7,omitempty"`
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
	Query   Query  `json:"query"`
	Verdict string `json:"verdict"`
	// Engine is the policy engine whose semantics were applied:
	// kubernetes, cilium, calico or antrea.
	Engine      string                           `json:"engine,omitempty"`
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

// policySet holds the collected policies by engine, and the Calico and
// Antrea Tiers by engine and name.
type policySet struct {
	kubernetes, cilium, calico, antrea []domain.Observation
	tiers                              map[string]map[string]domain.PolicyTier
}

func (ps policySet) count(engine string) int {
	return len(map[string][]domain.Observation{"cilium": ps.cilium, "calico": ps.calico, "antrea": ps.antrea}[engine])
}

var engineLabels = map[string]string{"kubernetes": "Kubernetes", "cilium": "Cilium", "calico": "Calico", "antrea": "Antrea"}

// selectEngine picks the engine whose semantics apply, from the
// enforcement detection or, without it, from the engines whose policies
// were collected. "" means several engines' policies exist and none is
// known to enforce.
func selectEngine(enf *domain.NetworkPolicyEnforcement, ps policySet) (string, []string) {
	var notes []string
	engine := ""
	if enf != nil && enf.Status == "enforced" {
		switch src := enf.Source; {
		case strings.Contains(src, "calico") || strings.Contains(src, "canal"):
			engine = "calico"
		case strings.Contains(src, "antrea"):
			engine = "antrea"
		case strings.Contains(src, "cilium"):
			engine = "cilium"
		default:
			engine = "kubernetes"
		}
	} else {
		var present []string
		for _, e := range []string{"cilium", "calico", "antrea"} {
			if ps.count(e) > 0 {
				present = append(present, e)
			}
		}
		switch len(present) {
		case 0:
			engine = "kubernetes"
		case 1:
			engine = present[0]
			if engine != "cilium" {
				notes = append(notes, fmt.Sprintf("The enforcing network plugin was not identified; %s semantics were applied because only %s policies were collected.", engineLabels[engine], engineLabels[engine]))
			}
		default:
			return "", []string{"Policies of several network plugins (" + strings.Join(present, ", ") + ") were collected and the enforcing plugin was not identified (enable networkPolicyInsight); their combination cannot be decided."}
		}
	}
	for _, e := range []string{"cilium", "calico", "antrea"} {
		if e != engine && ps.count(e) > 0 {
			notes = append(notes, fmt.Sprintf("%d %s policies were ignored: the enforcing network plugin (%s) does not apply them.", ps.count(e), engineLabels[e], enf.Source))
		}
	}
	return engine, notes
}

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
	var pods []domain.Observation
	ps := policySet{tiers: map[string]map[string]domain.PolicyTier{"calico": {}, "antrea": {}}}
	byKey := map[string]domain.Observation{}
	for _, e := range b.Evidence {
		o := e.Observation
		if domain.NetworkPolicyEngine(o.Ref) == "" {
			byKey[refKey(o.Ref.Kind, o.Ref.Namespace, o.Ref.Name)] = o
		}
		switch domain.NetworkPolicyEngine(o.Ref) {
		case "kubernetes":
			ps.kubernetes = append(ps.kubernetes, o)
		case "cilium":
			ps.cilium = append(ps.cilium, o)
		case "calico":
			if o.OrderedPolicy != nil {
				ps.calico = append(ps.calico, o)
			}
		case "antrea":
			if o.OrderedPolicy != nil {
				ps.antrea = append(ps.antrea, o)
			}
		}
		if o.Ref.Kind == "Pod" && o.Phase != "Succeeded" && o.Phase != "Failed" {
			pods = append(pods, o)
		}
		if t := o.PolicyTier; t != nil && ps.tiers[t.Engine] != nil {
			ps.tiers[t.Engine][strings.ToLower(o.Ref.Name)] = *t
		}
	}
	engine, engineNotes := selectEngine(r.Enforcement, ps)
	r.Engine = engine
	r.Limitations = append(r.Limitations, engineNotes...)
	policies := append(append([]domain.Observation{}, ps.kubernetes...), ps.cilium...)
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
			pq := q
			pq.Port = dst.port
			switch {
			case dst.problem != "" || engine == "":
				reason := dst.problem
				if reason == "" {
					reason = "The enforcing network plugin is unknown."
				}
				pair.Verdict = Indeterminate
				pair.Ingress = Side{Verdict: Indeterminate, Reasons: []string{reason}}
				pair.Egress = Side{Verdict: Indeterminate, Reasons: []string{reason}}
			case engine == "calico" || engine == "antrea":
				side := calicoSide
				if engine == "antrea" {
					side = antreaSide
				}
				eval := func(local, peer domain.Observation, direction string) Side {
					return side(ps, &evaluator{engine: engine, q: pq, local: local, peer: peer, src: src, dst: dst.pod, dir: direction, parsed: map[string]*selector.Expr{}})
				}
				pair.Egress = eval(src, dst.pod, "Egress")
				pair.Ingress = eval(dst.pod, src, "Ingress")
				pair.Verdict = combine(pair.Egress.Verdict, pair.Ingress.Verdict)
			default:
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
	r.Limitations = append(r.Limitations, coverageNotes(engine, r.Enforcement, complete, b.Coverage)...)
	return r
}

// engineResources are the resources (as Complete names them) and the flag
// that collects them, per CNI engine.
var engineResources = map[string]struct {
	resources []string
	flag      string
	group     string
}{
	"cilium": {[]string{"ciliumnetworkpolicies"}, "--include-cilium-policies", "cilium.io/"},
	"calico": {[]string{"networkpolicies.crd.projectcalico.org", "globalnetworkpolicies.crd.projectcalico.org", "tiers.crd.projectcalico.org"}, "--include-calico-policies", "crd.projectcalico.org/"},
	"antrea": {[]string{"networkpolicies.crd.antrea.io", "clusternetworkpolicies.crd.antrea.io", "tiers.crd.antrea.io"}, "--include-antrea-policies", "crd.antrea.io/"},
}

// unservedReasons are the coverage reasons of a list whose API the cluster
// does not serve: the engine is not installed, so its flag is no help.
var unservedReasons = map[string]bool{"resource-unavailable": true, "discovery-resource-unavailable": true}

// engineCoverage reports whether the engine's policy lists were asked for
// in this collection, and whether every one of them was found unserved.
func engineCoverage(e string, coverage []domain.Coverage) (requested, unserved bool) {
	unserved = true
	for _, c := range coverage {
		if !strings.HasPrefix(c.Resource, engineResources[e].group) || (e == "cilium" && !strings.Contains(c.Resource, "networkpolicies")) {
			continue
		}
		requested = true
		unserved = unserved && unservedReasons[c.Reason]
	}
	return requested, requested && unserved
}

func coverageNotes(engine string, enf *domain.NetworkPolicyEnforcement, complete func(string) bool, coverage []domain.Coverage) []string {
	enforcing := ""
	if enf != nil && enf.Status == "enforced" {
		enforcing = engine
	}
	var notes []string
	for _, e := range []string{"cilium", "calico", "antrea"} {
		res := engineResources[e]
		collected := true
		for _, resource := range res.resources {
			collected = collected && complete(resource)
		}
		if e == enforcing && !collected {
			notes = append(notes, fmt.Sprintf("%s enforces policy in this cluster, but its policies were not collected completely; rerun with %s.", engineLabels[e], res.flag))
		}
	}
	switch engine {
	case "calico":
		notes = append(notes, "Evaluated with Calico semantics: tiers, policy order and rule actions, with Kubernetes NetworkPolicies in the default tier at order 1000. Calico HTTP matches, staged policies and service mesh authorization are not considered.")
	case "antrea":
		notes = append(notes, "Evaluated with Antrea semantics: Antrea-native tiers and priorities, then Kubernetes NetworkPolicies, then the baseline tier. ClusterGroups, FQDN rules and service mesh authorization are not considered.")
	case "cilium":
		notes = append(notes, "Evaluates Kubernetes NetworkPolicy and Cilium L3/L4 rules; Cilium L7 rules are summarized, not matched per request, and service mesh authorization is not considered.")
	case "kubernetes":
		note := "Only Kubernetes NetworkPolicies were evaluated; service mesh authorization is not considered."
		if enforcing == "" {
			// Suggest only the flags not already given: an engine that was
			// asked for and whose API the cluster does not serve is not
			// installed, and one asked for but not read is said as such.
			var flags, unread []string
			for _, e := range []string{"cilium", "calico", "antrea"} {
				requested, unserved := engineCoverage(e, coverage)
				switch {
				case !requested:
					flags = append(flags, engineResources[e].flag)
				case !unserved && !allComplete(engineResources[e].resources, complete):
					unread = append(unread, engineLabels[e])
				}
			}
			if len(flags) > 0 {
				note = "Only Kubernetes NetworkPolicies were evaluated; on clusters running Cilium, Calico or Antrea collect their policies with " + strings.Join(flags, ", ") + ". Service mesh authorization is not considered."
			}
			if len(unread) > 0 {
				note += " " + strings.Join(unread, ", ") + " policies were asked for but not read completely."
			}
		}
		notes = append(notes, note)
	}
	return notes
}

func allComplete(resources []string, complete func(string) bool) bool {
	for _, r := range resources {
		if !complete(r) {
			return false
		}
	}
	return true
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
	case egress == Indeterminate || ingress == Indeterminate:
		return Indeterminate
	case egress == L7Restricted || ingress == L7Restricted:
		return L7Restricted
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
	fullAllow := false
	var l7 []string
	for _, p := range selecting {
		allow, deny := p.NetPolIngress, p.NetPolIngressDeny
		if direction == "Egress" {
			allow, deny = p.NetPolEgress, p.NetPolEgressDeny
		}
		for _, rule := range deny {
			switch v, _ := matchRule(rule, p, peer, dst, q); v {
			case Allowed:
				s.DeniedBy = append(s.DeniedBy, p.Ref.Name)
			case Indeterminate:
				unknownDeny = true
			}
		}
		for _, rule := range allow {
			switch v, ruleL7 := matchRule(rule, p, peer, dst, q); v {
			case Allowed:
				s.AllowedBy = append(s.AllowedBy, p.Ref.Name)
				if len(ruleL7) == 0 {
					fullAllow = true
				}
				l7 = append(l7, ruleL7...)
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
		} else if len(l7) > 0 && !fullAllow {
			// Without default deny, the L7 proxy still filters this port.
			s.Verdict = L7Restricted
			s.L7 = dedupe(l7)
			s.Reasons = append(s.Reasons, "L7 rules restrict which requests pass: "+strings.Join(s.L7, "; ")+".")
		} else {
			s.Verdict = Allowed
			if len(selecting) == 0 {
				s.Reasons = append(s.Reasons, "No "+direction+" policy selects this Pod.")
			}
		}
	case len(s.AllowedBy) > 0 && !unknownDeny && !fullAllow && unknownRule:
		// An unevaluable rule might allow the flow without L7 rules.
		s.Verdict = Indeterminate
		s.L7 = dedupe(l7)
		s.Reasons = append(s.Reasons, "L7 rules restrict the matching rules, and another rule that might allow the flow without them could not be evaluated.")
	case len(s.AllowedBy) > 0 && !unknownDeny && !fullAllow:
		s.Verdict = L7Restricted
		s.L7 = dedupe(l7)
		s.Reasons = append(s.Reasons, "L3/L4 rules allow the flow, but L7 rules restrict which requests pass: "+strings.Join(s.L7, "; ")+".")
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

// matchRule also returns the L7 constraints of the matching ports when
// every matching port carries them.
func matchRule(rule domain.NetPolRule, policy, peer, dst domain.Observation, q Query) (string, []string) {
	ports, l7 := matchPorts(rule.Ports, dst, q)
	if ports == Denied {
		return Denied, nil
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
	v := combine(ports, peers)
	if v != Allowed {
		l7 = nil
	}
	return v, l7
}

// matchPorts returns Allowed with nil L7 when a port without L7 rules
// matches, or Allowed with the L7 summaries when only ports with L7 rules
// match.
func matchPorts(ports []domain.NetPolPort, dst domain.Observation, q Query) (string, []string) {
	if len(ports) == 0 {
		return Allowed, nil
	}
	result := Denied
	var l7 []string
	for _, p := range ports {
		switch matchPort(p, dst, q) {
		case Allowed:
			if len(p.L7) == 0 {
				return Allowed, nil
			}
			l7 = append(l7, p.L7...)
		case Indeterminate:
			result = Indeterminate
		}
	}
	if len(l7) > 0 {
		return Allowed, l7
	}
	return result, nil
}

func matchPort(p domain.NetPolPort, dst domain.Observation, q Query) string {
	if p.Protocol != "ANY" && !strings.EqualFold(p.Protocol, q.Protocol) {
		return Denied
	}
	if p.Port == "" {
		return Allowed
	}
	n, err := strconv.ParseInt(p.Port, 10, 64)
	if err != nil {
		// A named port refers to the destination Pod's declared ports.
		if len(dst.PodPorts) == 0 {
			return Indeterminate
		}
		if resolved, ok := namedPort(dst, p.Port, q.Protocol); ok && resolved == q.Port {
			return Allowed
		}
		return Denied
	}
	end := n
	if p.EndPort >= n {
		end = p.EndPort
	}
	if q.Port >= n && q.Port <= end {
		return Allowed
	}
	return Denied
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
