package netreach

import (
	"fmt"
	"math"
	"net/netip"
	"sort"
	"strings"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/netreach/selector"
)

// Calico and Antrea evaluate ordered rules with explicit actions, so a
// verdict can hinge on a condition the evidence cannot decide (an
// unsupported field, an unknown namespace label, a missing Pod IP). The
// walker explores both answers of every such condition and reports a
// verdict only when all branches agree.

type outcome struct {
	verdict string
	by      string
	detail  string
	l7      []string
}

type walker struct {
	path    []bool
	pos     int
	unknown []string
}

// decide returns s when it is known; otherwise it records reason and takes
// the branch named by the current path.
func (w *walker) decide(s selector.State, reason string) bool {
	switch s {
	case selector.Yes:
		return true
	case selector.No:
		return false
	}
	w.unknown = append(w.unknown, reason)
	if w.pos < len(w.path) {
		v := w.path[w.pos]
		w.pos++
		return v
	}
	w.path = append(w.path, true)
	w.pos++
	return true
}

// maxBranches bounds the explored combinations of undecidable conditions.
const maxBranches = 256

func explore(run func(*walker) outcome) Side {
	var path []bool
	var outcomes []outcome
	var unknown []string
	for n := 0; ; n++ {
		if n == maxBranches {
			return Side{Verdict: Indeterminate, Reasons: dedupe(append(unknown, "Too many conditions could not be evaluated from the evidence."))}
		}
		w := &walker{path: append([]bool(nil), path...)}
		outcomes = append(outcomes, run(w))
		unknown = append(unknown, w.unknown...)
		p := w.path
		for len(p) > 0 && !p[len(p)-1] {
			p = p[:len(p)-1]
		}
		if len(p) == 0 {
			break
		}
		p[len(p)-1] = false
		path = p
	}
	s := Side{Verdict: outcomes[0].verdict}
	for _, o := range outcomes[1:] {
		if o.verdict != s.Verdict {
			s.Verdict = Indeterminate
		}
	}
	if s.Verdict == Indeterminate && len(unknown) > 0 {
		s.Reasons = append(s.Reasons, dedupe(unknown)...)
	}
	for _, o := range outcomes {
		if s.Verdict != Indeterminate || o.verdict == Indeterminate {
			s.Reasons = append(s.Reasons, o.detail)
		}
		switch {
		case o.by == "" || s.Verdict == Indeterminate:
		case s.Verdict == Denied:
			s.DeniedBy = append(s.DeniedBy, o.by)
		default:
			s.AllowedBy = append(s.AllowedBy, o.by)
		}
		if s.Verdict == L7Restricted {
			s.L7 = append(s.L7, o.l7...)
		}
	}
	s.Reasons = dedupe(s.Reasons)
	s.AllowedBy = dedupe(s.AllowedBy)
	s.DeniedBy = dedupe(s.DeniedBy)
	s.L7 = dedupe(s.L7)
	return s
}

// candidate is one policy in Calico or Antrea precedence: an ordered policy
// or a Kubernetes NetworkPolicy.
type candidate struct {
	name  string
	obs   domain.Observation
	tier  string
	order float64
}

type evaluator struct {
	engine string
	q      Query
	local  domain.Observation
	peer   domain.Observation
	src    domain.Observation
	dst    domain.Observation
	dir    string
	parsed map[string]*selector.Expr
}

var (
	calicoNameKey      = domain.Hash("projectcalico.org/name")
	calicoNamespaceKey = domain.Hash("projectcalico.org/namespace")
	calicoOrchKey      = domain.Hash("projectcalico.org/orchestrator")
	calicoSAKey        = domain.Hash("projectcalico.org/serviceaccount")
)

func (e *evaluator) expr(s string) (*selector.Expr, bool) {
	if x, ok := e.parsed[s]; ok {
		return x, x != nil
	}
	x, err := selector.Parse(s)
	if err != nil {
		x = nil
	}
	e.parsed[s] = x
	return x, x != nil
}

func (e *evaluator) eval(sel string, labels selector.Labels, what string) (selector.State, string) {
	x, ok := e.expr(sel)
	if !ok {
		return selector.Unknown, what + " could not be parsed."
	}
	s := x.Eval(labels)
	if s == selector.Unknown {
		return s, what + " refers to labels that are not collected."
	}
	return s, ""
}

func (e *evaluator) podLabels(pod domain.Observation) selector.Labels {
	return func(key string) (string, bool, bool) {
		if e.engine == "calico" {
			switch key {
			case calicoNamespaceKey:
				return domain.Hash(pod.Ref.Namespace), true, true
			case calicoOrchKey:
				return domain.Hash("k8s"), true, true
			case calicoSAKey:
				if pod.ServiceAccountName == "" {
					return "", false, false
				}
				return domain.Hash(pod.ServiceAccountName), true, true
			}
		}
		v, ok := pod.Labels[key]
		return v, ok, true
	}
}

// namespaceLabels knows only the labels derived from the namespace name:
// kubernetes.io/metadata.name and, for Calico, projectcalico.org/name.
func (e *evaluator) namespaceLabels(namespace string) selector.Labels {
	return func(key string) (string, bool, bool) {
		if key == metadataNameKey || (e.engine == "calico" && key == calicoNameKey) {
			return domain.Hash(namespace), true, true
		}
		return "", false, false
	}
}

func serviceAccountLabels(pod domain.Observation) selector.Labels {
	return func(key string) (string, bool, bool) {
		if key == calicoNameKey && pod.ServiceAccountName != "" {
			return domain.Hash(pod.ServiceAccountName), true, true
		}
		return "", false, false
	}
}

// tri accumulates a conjunction and the reasons of its unknown parts.
type tri struct {
	state   selector.State
	reasons []string
}

func (t *tri) and(s selector.State, reason string) {
	t.state = selector.And(t.state, s)
	if s == selector.Unknown && reason != "" {
		t.reasons = append(t.reasons, reason)
	}
}

func (t tri) reason() string { return strings.Join(dedupe(t.reasons), " ") }

// entity matches pod against a PolicyEntity. policyNS is the policy's
// namespace and localNS the namespace of the Pod the policy applies to.
func (e *evaluator) entity(en domain.PolicyEntity, pod domain.Observation, policyNS string) tri {
	t := tri{state: selector.Yes}
	if en.NonPod {
		t.state = selector.No
		return t
	}
	if len(en.Unsupported) > 0 {
		t.and(selector.Unknown, strings.Join(en.Unsupported, "; ")+".")
	}
	scoped := en.Selector != "" || en.NotSelector != "" || en.NamespaceSelector != "" || len(en.ServiceAccounts) > 0 || en.ServiceAccountSelector != "" || en.SelfNamespace
	if scoped {
		switch {
		case en.NamespaceSelector != "":
			t.and(e.eval(en.NamespaceSelector, e.namespaceLabels(pod.Ref.Namespace), "A namespace selector"))
		case en.SameNamespace:
			t.and(selector.FromBool(pod.Ref.Namespace == policyNS), "")
		case en.SelfNamespace:
			t.and(selector.FromBool(pod.Ref.Namespace == e.local.Ref.Namespace), "")
		}
	}
	if en.Selector != "" {
		t.and(e.eval(en.Selector, e.podLabels(pod), "A Pod selector"))
	}
	if en.NotSelector != "" {
		s, reason := e.eval(en.NotSelector, e.podLabels(pod), "A notSelector")
		t.and(selector.Not(s), reason)
	}
	if len(en.ServiceAccounts) > 0 {
		if pod.ServiceAccountName == "" {
			t.and(selector.Unknown, "The Pod's service account was not collected.")
		} else {
			t.and(selector.FromBool(contains(en.ServiceAccounts, pod.ServiceAccountName)), "")
		}
	}
	if en.ServiceAccountSelector != "" {
		t.and(e.eval(en.ServiceAccountSelector, serviceAccountLabels(pod), "A service account selector"))
	}
	if len(en.Nets) > 0 || len(en.NotNets) > 0 {
		addrs := podAddrs(pod)
		if len(addrs) == 0 {
			t.and(selector.Unknown, "A CIDR peer needs the Pod IP, which was not collected.")
		} else {
			if len(en.Nets) > 0 {
				t.and(selector.FromBool(inNets(addrs, en.Nets)), "")
			}
			if len(en.NotNets) > 0 {
				t.and(selector.FromBool(!inNets(addrs, en.NotNets)), "")
			}
		}
	}
	return t
}

func podAddrs(pod domain.Observation) []netip.Addr {
	var out []netip.Addr
	for _, ip := range pod.PodIPs {
		if a, err := netip.ParseAddr(ip); err == nil {
			out = append(out, a)
		}
	}
	return out
}

func inNets(addrs []netip.Addr, nets []string) bool {
	for _, n := range nets {
		p, err := netip.ParsePrefix(n)
		if err != nil {
			continue
		}
		for _, a := range addrs {
			if p.Contains(a) {
				return true
			}
		}
	}
	return false
}

func anyEntity(e *evaluator, list []domain.PolicyEntity, pod domain.Observation, policyNS string) tri {
	if len(list) == 0 {
		return tri{state: selector.Yes}
	}
	out := tri{state: selector.No}
	for _, en := range list {
		t := e.entity(en, pod, policyNS)
		out.state = selector.Or(out.state, t.state)
		if t.state == selector.Unknown {
			out.reasons = append(out.reasons, t.reasons...)
		}
	}
	return out
}

func ipVersion(pod domain.Observation) int64 {
	addrs := podAddrs(pod)
	if len(addrs) != 1 {
		return 0
	}
	if addrs[0].Is4() {
		return 4
	}
	return 6
}

// rule matches an ordered rule against the flow.
func (e *evaluator) rule(r domain.OrderedRule, policyNS string) tri {
	t := tri{state: selector.Yes}
	if r.Protocol != "" {
		t.and(selector.FromBool(strings.EqualFold(r.Protocol, e.q.Protocol)), "")
	}
	if r.NotProtocol != "" {
		t.and(selector.FromBool(!strings.EqualFold(r.NotProtocol, e.q.Protocol)), "")
	}
	if len(r.Ports) > 0 {
		v, _ := matchPorts(r.Ports, e.dst, e.q)
		t.and(verdictState(v), "A named port could not be resolved against the destination Pod.")
	}
	if len(r.NotPorts) > 0 {
		v, _ := matchPorts(r.NotPorts, e.dst, e.q)
		t.and(selector.Not(verdictState(v)), "A named port could not be resolved against the destination Pod.")
	}
	if r.IPVersion != 0 {
		v := ipVersion(e.src)
		if v == 0 {
			t.and(selector.Unknown, "An ipVersion match needs the Pod IP family, which was not collected or is dual-stack.")
		} else {
			t.and(selector.FromBool(v == r.IPVersion), "")
		}
	}
	if t.state == selector.No {
		return t
	}
	if len(r.AppliedTo) > 0 {
		a := anyEntity(e, r.AppliedTo, e.local, policyNS)
		t.and(a.state, a.reason())
	}
	if r.Local != nil {
		l := e.entity(*r.Local, e.local, policyNS)
		t.and(l.state, l.reason())
	}
	if len(r.Peers) > 0 {
		p := anyEntity(e, r.Peers, e.peer, policyNS)
		t.and(p.state, p.reason())
	}
	if len(r.Unsupported) > 0 {
		t.and(selector.Unknown, strings.Join(r.Unsupported, "; ")+".")
	}
	return t
}

func verdictState(v string) selector.State {
	switch v {
	case Allowed:
		return selector.Yes
	case Denied:
		return selector.No
	}
	return selector.Unknown
}

// selects reports whether candidate c selects the local Pod for the
// direction.
func (e *evaluator) selects(c candidate) tri {
	p := c.obs.OrderedPolicy
	if p == nil {
		if c.obs.NetPolSelectorUnsupported {
			return tri{state: selector.Unknown, reasons: []string{"NetworkPolicy " + c.obs.Ref.Name + " uses a selector K8G cannot evaluate."}}
		}
		return tri{state: selector.FromBool(hasType(c.obs, e.dir) && subset(c.obs.Selector, e.local.Labels))}
	}
	if p.Engine == "calico" && !contains(p.Types, e.dir) {
		return tri{state: selector.No}
	}
	t := anyEntity(e, p.AppliedTo, e.local, c.obs.Ref.Namespace)
	if len(p.Unsupported) > 0 {
		t.and(selector.Unknown, strings.Join(p.Unsupported, "; ")+".")
	}
	return t
}

// firstAction walks c's rules for the direction and returns the first
// decisive action: Allow, Deny (Calico Deny, Antrea Drop or Reject), Pass,
// or "" when no rule decides. Kubernetes NetworkPolicy rules are Allow.
func (e *evaluator) firstAction(w *walker, c candidate) (action, detail string, l7 []string) {
	if c.obs.OrderedPolicy == nil {
		rules := c.obs.NetPolIngress
		if e.dir == "Egress" {
			rules = c.obs.NetPolEgress
		}
		for i, r := range rules {
			v, _ := matchRule(r, c.obs, e.peer, e.dst, e.q)
			if w.decide(verdictState(v), "A rule of NetworkPolicy "+c.obs.Ref.Name+" could not be evaluated (matchExpressions, an ipBlock, a named port or a namespace label other than kubernetes.io/metadata.name).") {
				return "Allow", fmt.Sprintf("%s %s rule %d allows it.", c.name, strings.ToLower(e.dir), i+1), nil
			}
		}
		return "", "", nil
	}
	p := c.obs.OrderedPolicy
	rules := p.Ingress
	if e.dir == "Egress" {
		rules = p.Egress
	}
	for i, r := range rules {
		t := e.rule(r, c.obs.Ref.Namespace)
		if !w.decide(t.state, c.name+" rule "+fmt.Sprint(i+1)+": "+t.reason()) {
			continue
		}
		detail := fmt.Sprintf("%s %s rule %d (%s) matches.", c.name, strings.ToLower(e.dir), i+1, r.Action)
		switch r.Action {
		case "Log":
			continue
		case "Allow":
			return "Allow", detail, r.L7
		case "Deny", "Drop", "Reject":
			return "Deny", detail, nil
		case "Pass":
			return "Pass", detail, nil
		default:
			return "Unknown", detail + " Its action is not recognized.", nil
		}
	}
	return "", "", nil
}

// group evaluates policies of equal precedence. Their relative order is
// not modeled, so they must agree on the action.
func (e *evaluator) group(w *walker, group []candidate) (applied bool, action string, o outcome) {
	var by []string
	var details []string
	var l7 []string
	for _, c := range group {
		s := e.selects(c)
		if !w.decide(s.state, s.reason()) {
			continue
		}
		applied = true
		a, detail, rl7 := e.firstAction(w, c)
		if a == "" {
			continue
		}
		switch {
		case action == "":
			action = a
		case action != a:
			action = "Conflict"
		}
		by = append(by, c.name)
		details = append(details, detail)
		l7 = append(l7, rl7...)
	}
	o = outcome{by: strings.Join(by, ", "), detail: strings.Join(details, " "), l7: l7}
	if action == "Conflict" {
		o.detail = fmt.Sprintf("%s have the same precedence and disagree; their tie-break is not modeled.", strings.Join(by, " and "))
	}
	return applied, action, o
}

func (o outcome) withAction(action string) outcome {
	switch action {
	case "Allow":
		o.verdict = Allowed
		if len(o.l7) > 0 {
			o.verdict = L7Restricted
		}
	case "Deny":
		o.verdict = Denied
	default:
		o.verdict = Indeterminate
	}
	return o
}

// groupByOrder splits sorted candidates into runs of equal order.
func groupByOrder(cands []candidate) [][]candidate {
	sort.SliceStable(cands, func(i, j int) bool {
		if cands[i].order != cands[j].order {
			return cands[i].order < cands[j].order
		}
		return cands[i].name < cands[j].name
	})
	var out [][]candidate
	for i, c := range cands {
		if i == 0 || c.order != cands[i-1].order {
			out = append(out, nil)
		}
		out[len(out)-1] = append(out[len(out)-1], c)
	}
	return out
}

type tierInfo struct {
	name          string
	order         float64
	known         bool
	defaultAction string
	members       []candidate
}

func orderedName(o domain.Observation) string {
	return domain.NetworkPolicyEngine(o.Ref) + "/" + o.Ref.Kind + "/" + o.Ref.Name
}

func orderOf(p *domain.OrderedPolicy) float64 {
	if p.Order == nil {
		return math.Inf(1)
	}
	return *p.Order
}

// tiersFor groups candidates by tier and sorts the tiers. It fails when
// several tiers apply and one's order is unknown.
func tiersFor(cands []candidate, known map[string]domain.PolicyTier, defaults map[string]domain.PolicyTier, engine string) ([]*tierInfo, string) {
	byName := map[string]*tierInfo{}
	var tiers []*tierInfo
	for _, c := range cands {
		t, ok := byName[c.tier]
		if !ok {
			t = &tierInfo{name: c.tier}
			if pt, found := known[c.tier]; found {
				t.known, t.defaultAction = true, pt.DefaultAction
				t.order = 1000000
				if pt.Order != nil {
					t.order = *pt.Order
				}
			} else if pt, found := defaults[c.tier]; found {
				t.known, t.order, t.defaultAction = true, *pt.Order, pt.DefaultAction
			}
			byName[c.tier] = t
			tiers = append(tiers, t)
		}
		t.members = append(t.members, c)
	}
	if len(tiers) > 1 {
		for _, t := range tiers {
			if !t.known {
				return nil, fmt.Sprintf("%s tier %q was not collected, so its order relative to the other tiers is unknown.", engine, t.name)
			}
		}
	}
	sort.SliceStable(tiers, func(i, j int) bool {
		if tiers[i].order != tiers[j].order {
			return tiers[i].order < tiers[j].order
		}
		return tiers[i].name < tiers[j].name
	})
	return tiers, ""
}

func float(f float64) *float64 { return &f }

// calicoDefaultTier applies when the default Tier object was not collected.
var calicoDefaultTier = map[string]domain.PolicyTier{"default": {Engine: "calico", Order: float(1000000), DefaultAction: "Deny"}}

// kubernetesOrderInCalico is the order Calico gives Kubernetes
// NetworkPolicies, which it places in the default tier.
const kubernetesOrderInCalico = 1000

// calicoSide evaluates one direction with Calico semantics: tiers in
// ascending order; within a tier, policies by ascending order (none last);
// within a policy, rules in order. Allow and Deny are final, Log continues,
// Pass skips to the next tier. A tier whose policies select the Pod but take
// no action applies its default action (Deny unless the Tier says Pass).
// When no tier applies, or the last applicable tier passes, the Kubernetes
// namespace profile allows the traffic.
func calicoSide(ps policySet, e *evaluator) Side {
	var cands []candidate
	for _, p := range ps.calico {
		if p.Ref.Namespace != "" && p.Ref.Namespace != e.local.Ref.Namespace {
			continue
		}
		cands = append(cands, candidate{name: orderedName(p), obs: p, tier: p.OrderedPolicy.Tier, order: orderOf(p.OrderedPolicy)})
	}
	for _, p := range ps.kubernetes {
		if p.Ref.Namespace == e.local.Ref.Namespace {
			cands = append(cands, candidate{name: p.Ref.Name, obs: p, tier: "default", order: kubernetesOrderInCalico})
		}
	}
	s := Side{Policies: selectingNames(e, cands)}
	tiers, problem := tiersFor(cands, ps.tiers["calico"], calicoDefaultTier, "Calico")
	if problem != "" {
		s.Verdict, s.Reasons = Indeterminate, []string{problem}
		return s
	}
	result := explore(func(w *walker) outcome {
		for _, t := range tiers {
			applied := false
			for _, g := range groupByOrder(t.members) {
				gApplied, action, o := e.group(w, g)
				applied = applied || gApplied
				switch action {
				case "":
					continue
				case "Pass":
					applied = false
				default:
					return o.withAction(action)
				}
				break
			}
			if !applied {
				continue
			}
			switch t.defaultAction {
			case "Pass":
				continue
			case "Deny":
				return outcome{verdict: Denied, by: "tier " + t.name, detail: fmt.Sprintf("Calico tier %q selects the Pod and no rule matches %s/%d; the tier's default action denies it.", t.name, e.q.Protocol, e.q.Port)}
			default:
				return outcome{verdict: Indeterminate, detail: fmt.Sprintf("The default action of Calico tier %q is unknown because the Tier was not collected.", t.name)}
			}
		}
		return outcome{verdict: Allowed, detail: "No Calico tier decides this " + strings.ToLower(e.dir) + " traffic; the Kubernetes namespace profile allows it."}
	})
	result.Policies = s.Policies
	return result
}

// antreaTierPriority holds Antrea's static tiers. Kubernetes
// NetworkPolicies are enforced after every tier except baseline.
var antreaTierPriority = map[string]domain.PolicyTier{
	"emergency":   {Engine: "antrea", Order: float(50)},
	"securityops": {Engine: "antrea", Order: float(100)},
	"networkops":  {Engine: "antrea", Order: float(150)},
	"platform":    {Engine: "antrea", Order: float(200)},
	"application": {Engine: "antrea", Order: float(250)},
	"baseline":    {Engine: "antrea", Order: float(253)},
}

// antreaSide evaluates one direction with Antrea semantics: Antrea-native
// policies in every tier but baseline (tiers by priority, policies by
// priority, rules in order), then Kubernetes NetworkPolicies, then the
// baseline tier. Allow, Drop and Reject are final (an Allow also skips
// Kubernetes NetworkPolicies); Pass skips to the Kubernetes NetworkPolicies.
// Antrea-native policies do not isolate a Pod by themselves; a Kubernetes
// NetworkPolicy that selects the Pod drops what none of its rules allow
// before the baseline tier is reached. Otherwise the traffic is allowed.
func antreaSide(ps policySet, e *evaluator) Side {
	var native, baseline []candidate
	for _, p := range ps.antrea {
		if p.Ref.Namespace != "" && p.Ref.Namespace != e.local.Ref.Namespace {
			continue
		}
		c := candidate{name: orderedName(p), obs: p, tier: p.OrderedPolicy.Tier, order: orderOf(p.OrderedPolicy)}
		if c.tier == "baseline" {
			baseline = append(baseline, c)
		} else {
			native = append(native, c)
		}
	}
	var knp []candidate
	for _, p := range ps.kubernetes {
		if p.Ref.Namespace == e.local.Ref.Namespace {
			knp = append(knp, candidate{name: p.Ref.Name, obs: p})
		}
	}
	s := Side{Policies: selectingNames(e, append(append(append([]candidate{}, native...), knp...), baseline...))}
	tiers, problem := tiersFor(native, ps.tiers["antrea"], antreaTierPriority, "Antrea")
	if problem != "" {
		s.Verdict, s.Reasons = Indeterminate, []string{problem}
		return s
	}
	result := explore(func(w *walker) outcome {
		passed := false
		for _, t := range tiers {
			for _, g := range groupByOrder(t.members) {
				_, action, o := e.group(w, g)
				switch action {
				case "":
					continue
				case "Pass":
					passed = true
				default:
					return o.withAction(action)
				}
				break
			}
			if passed {
				break
			}
		}
		isolated := false
		for _, c := range knp {
			sel := e.selects(c)
			if !w.decide(sel.state, sel.reason()) {
				continue
			}
			isolated = true
			if action, detail, _ := e.firstAction(w, c); action == "Allow" {
				return outcome{verdict: Allowed, by: c.name, detail: detail}
			}
		}
		if isolated {
			return outcome{verdict: Denied, detail: fmt.Sprintf("A Kubernetes NetworkPolicy selects the Pod and none of its %s rules matches %s/%d.", strings.ToLower(e.dir), e.q.Protocol, e.q.Port)}
		}
		for _, g := range groupByOrder(baseline) {
			_, action, o := e.group(w, g)
			if action != "" {
				return o.withAction(action)
			}
		}
		return outcome{verdict: Allowed, detail: "No Antrea or Kubernetes policy decides this " + strings.ToLower(e.dir) + " traffic; Antrea allows it."}
	})
	result.Policies = s.Policies
	return result
}

// selectingNames lists the candidates that certainly select the local Pod.
func selectingNames(e *evaluator, cands []candidate) []string {
	var out []string
	for _, c := range cands {
		if e.selects(c).state == selector.Yes {
			out = append(out, c.name)
		}
	}
	sort.Strings(out)
	return out
}
