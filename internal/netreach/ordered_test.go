package netreach

import (
	"strings"
	"testing"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/netreach/selector"
)

// hs hashes a selector expression the way the collector stores it.
func hs(t *testing.T, raw string) string {
	t.Helper()
	e, err := selector.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	h, err := e.Hashed(func(s string) string { return domain.Hash(s) })
	if err != nil {
		t.Fatal(err)
	}
	return h.String()
}

func f(v float64) *float64 { return &v }

func orderedPolicy(apiVersion, kind, ns, name string, p domain.OrderedPolicy) domain.Evidence {
	return domain.Evidence{ID: apiVersion + kind + ns + name, Observation: domain.Observation{Ref: domain.ResourceRef{APIVersion: apiVersion, Kind: kind, Namespace: ns, Name: name}, OrderedPolicy: &p}}
}

func tier(apiVersion, name string, t domain.PolicyTier) domain.Evidence {
	return domain.Evidence{ID: apiVersion + name, Observation: domain.Observation{Ref: domain.ResourceRef{APIVersion: apiVersion, Kind: "Tier", Name: name}, PolicyTier: &t}}
}

const (
	calicoAPI = "crd.projectcalico.org/v1"
	antreaAPI = "crd.antrea.io/v1beta1"
)

// calicoNP is a namespaced Calico NetworkPolicy in the default tier.
func calicoNP(ns, name string, order *float64, sel string, types []string, ingress, egress []domain.OrderedRule) domain.Evidence {
	return orderedPolicy(calicoAPI, "NetworkPolicy", ns, name, domain.OrderedPolicy{Engine: "calico", Tier: "default", Order: order,
		AppliedTo: []domain.PolicyEntity{{Selector: sel, SameNamespace: true}}, Types: types, Ingress: ingress, Egress: egress})
}

func withIPs(e domain.Evidence, sa string, ips ...string) domain.Evidence {
	e.Observation.PodIPs = ips
	e.Observation.ServiceAccountName = sa
	return e
}

func orderedBase(engine string, extra ...domain.Evidence) domain.Bundle {
	ev := []domain.Evidence{
		withIPs(pod("shop", "web-1", "web", map[string]string{"app": "web"}), "web-sa", "10.0.1.5"),
		replicaSet("shop", "web"),
		withPorts(withIPs(pod("shop", "api-1", "api", map[string]string{"app": "api"}), "api-sa", "10.0.2.7"), domain.PodPort{Name: "http", Port: 8080, Protocol: "TCP"}),
		replicaSet("shop", "api"),
		withIPs(pod("ops", "probe-1", "", map[string]string{"app": "probe"}), "probe-sa", "10.0.3.9"),
		pod("ops", "noip-1", "", map[string]string{"app": "probe"}),
	}
	source := map[string]string{"calico": "kube-system/calico-node", "antrea": "kube-system/antrea-agent"}[engine]
	return domain.Bundle{Evidence: append(ev, extra...), NetworkPolicyEnforcement: &domain.NetworkPolicyEnforcement{Status: "enforced", Source: source}}
}

var (
	probeToAPI = Query{From: Endpoint{"Pod", "ops", "probe-1"}, To: Endpoint{"Deployment", "shop", "api"}, Port: 8080}
	noIPToAPI  = Query{From: Endpoint{"Pod", "ops", "noip-1"}, To: Endpoint{"Deployment", "shop", "api"}, Port: 8080}
)

type reachCase struct {
	name     string
	policies []domain.Evidence
	query    Query
	want     string
	// side and by optionally check which policy decided the ingress (or
	// egress) side; reason checks a substring of that side's reasons.
	egress bool
	by     string
	reason string
}

func runCases(t *testing.T, engine string, cases []reachCase) {
	t.Helper()
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			q := c.query
			if q.Port == 0 {
				q = webToAPI
			}
			r := Evaluate(orderedBase(engine, c.policies...), complete, q)
			if r.Verdict != c.want || r.Engine != engine {
				t.Fatalf("verdict %s (engine %s), want %s: %+v %v", r.Verdict, r.Engine, c.want, r.Pairs, r.Limitations)
			}
			side := r.Pairs[0].Ingress
			if c.egress {
				side = r.Pairs[0].Egress
			}
			if c.by != "" && !contains(append(side.AllowedBy, side.DeniedBy...), c.by) {
				t.Fatalf("decided by %v/%v, want %s", side.AllowedBy, side.DeniedBy, c.by)
			}
			if c.reason != "" && !strings.Contains(strings.Join(side.Reasons, " "), c.reason) {
				t.Fatalf("reasons %v lack %q", side.Reasons, c.reason)
			}
		})
	}
}

func TestCalicoPolicies(t *testing.T) {
	api := hs(t, "app == 'api'")
	web := hs(t, "app == 'web'")
	fromWeb := []domain.PolicyEntity{{Selector: web, SameNamespace: true}}
	allowWeb := domain.OrderedRule{Action: "Allow", Peers: fromWeb}
	denyWeb := domain.OrderedRule{Action: "Deny", Peers: fromWeb}
	ing := []string{"Ingress"}
	securityTier := tier(calicoAPI, "security", domain.PolicyTier{Engine: "calico", Order: f(100), DefaultAction: "Deny"})
	passTier := tier(calicoAPI, "security", domain.PolicyTier{Engine: "calico", Order: f(100), DefaultAction: "Pass"})
	inTier := func(e domain.Evidence, name string) domain.Evidence {
		e.Observation.OrderedPolicy.Tier = name
		return e
	}
	runCases(t, "calico", []reachCase{
		{name: "no policy: profile allows", want: Allowed, reason: "namespace profile"},
		{name: "allow from selector", policies: []domain.Evidence{calicoNP("shop", "api", f(100), api, ing, []domain.OrderedRule{allowWeb}, nil)}, want: Allowed, by: "calico/NetworkPolicy/api"},
		{name: "selector is scoped to the policy namespace", policies: []domain.Evidence{calicoNP("shop", "api", f(100), api, ing, []domain.OrderedRule{{Action: "Allow", Peers: []domain.PolicyEntity{{Selector: hs(t, "all()"), SameNamespace: true}}}}, nil)}, query: probeToAPI, want: Denied, by: "tier default", reason: "default action denies"},
		{name: "namespaceSelector by projectcalico.org/name", policies: []domain.Evidence{calicoNP("shop", "api", f(100), api, ing, []domain.OrderedRule{{Action: "Allow", Peers: []domain.PolicyEntity{{Selector: hs(t, "all()"), NamespaceSelector: hs(t, "projectcalico.org/name == 'ops'")}}}}, nil)}, query: probeToAPI, want: Allowed},
		{name: "namespaceSelector on an uncollected label", policies: []domain.Evidence{calicoNP("shop", "api", f(100), api, ing, []domain.OrderedRule{{Action: "Allow", Peers: []domain.PolicyEntity{{NamespaceSelector: hs(t, "team == 'ops'")}}}}, nil)}, query: probeToAPI, want: Indeterminate, reason: "not collected"},
		{name: "known namespace label decides despite an unknown one", policies: []domain.Evidence{calicoNP("shop", "api", f(100), api, ing, []domain.OrderedRule{{Action: "Allow", Peers: []domain.PolicyEntity{{NamespaceSelector: hs(t, "team == 'ops' && kubernetes.io/metadata.name == 'prod'")}}}}, nil)}, query: probeToAPI, want: Denied},
		{name: "lower order deny wins", policies: []domain.Evidence{calicoNP("shop", "deny", f(10), api, ing, []domain.OrderedRule{denyWeb}, nil), calicoNP("shop", "allow", f(20), api, ing, []domain.OrderedRule{allowWeb}, nil)}, want: Denied, by: "calico/NetworkPolicy/deny"},
		{name: "lower order allow wins", policies: []domain.Evidence{calicoNP("shop", "deny", f(30), api, ing, []domain.OrderedRule{denyWeb}, nil), calicoNP("shop", "allow", f(20), api, ing, []domain.OrderedRule{allowWeb}, nil)}, want: Allowed, by: "calico/NetworkPolicy/allow"},
		{name: "policy without order comes last", policies: []domain.Evidence{calicoNP("shop", "deny", nil, api, ing, []domain.OrderedRule{denyWeb}, nil), calicoNP("shop", "allow", f(5000), api, ing, []domain.OrderedRule{allowWeb}, nil)}, want: Allowed},
		{name: "same order and disagreeing actions", policies: []domain.Evidence{calicoNP("shop", "a", f(10), api, ing, []domain.OrderedRule{denyWeb}, nil), calicoNP("shop", "b", f(10), api, ing, []domain.OrderedRule{allowWeb}, nil)}, want: Indeterminate, reason: "same precedence"},
		{name: "same order and agreeing actions", policies: []domain.Evidence{calicoNP("shop", "a", f(10), api, ing, []domain.OrderedRule{allowWeb}, nil), calicoNP("shop", "b", f(10), api, ing, []domain.OrderedRule{allowWeb}, nil)}, want: Allowed},
		{name: "log continues to the next rule", policies: []domain.Evidence{calicoNP("shop", "api", f(1), api, ing, []domain.OrderedRule{{Action: "Log"}, denyWeb, allowWeb}, nil)}, want: Denied},
		{name: "pass skips to the next tier", policies: []domain.Evidence{securityTier,
			inTier(calicoNP("shop", "sec", f(1), api, ing, []domain.OrderedRule{{Action: "Pass", Peers: fromWeb}, {Action: "Deny"}}, nil), "security"),
			calicoNP("shop", "app", f(1), api, ing, []domain.OrderedRule{allowWeb}, nil)}, want: Allowed, by: "calico/NetworkPolicy/app"},
		{name: "earlier tier denies", policies: []domain.Evidence{securityTier,
			inTier(calicoNP("shop", "sec", f(1), api, ing, []domain.OrderedRule{{Action: "Deny"}}, nil), "security"),
			calicoNP("shop", "app", f(1), api, ing, []domain.OrderedRule{allowWeb}, nil)}, want: Denied, by: "calico/NetworkPolicy/sec"},
		{name: "pass in the last tier reaches the profile", policies: []domain.Evidence{securityTier, inTier(calicoNP("shop", "sec", f(1), api, ing, []domain.OrderedRule{{Action: "Pass"}}, nil), "security")}, want: Allowed},
		{name: "end of tier denies", policies: []domain.Evidence{securityTier, inTier(calicoNP("shop", "sec", f(1), api, ing, []domain.OrderedRule{{Action: "Allow", Peers: []domain.PolicyEntity{{Selector: hs(t, "app == 'probe'")}}}}, nil), "security")}, want: Denied, by: "tier security"},
		{name: "tier default action pass", policies: []domain.Evidence{passTier, inTier(calicoNP("shop", "sec", f(1), api, ing, []domain.OrderedRule{{Action: "Allow", Peers: []domain.PolicyEntity{{Selector: hs(t, "app == 'probe'")}}}}, nil), "security")}, want: Allowed},
		{name: "uncollected tier among several", policies: []domain.Evidence{inTier(calicoNP("shop", "sec", f(1), api, ing, []domain.OrderedRule{denyWeb}, nil), "custom"), calicoNP("shop", "app", f(1), api, ing, []domain.OrderedRule{allowWeb}, nil)}, want: Indeterminate, reason: `tier "custom" was not collected`},
		{name: "uncollected tier alone: end-of-tier action unknown", policies: []domain.Evidence{inTier(calicoNP("shop", "sec", f(1), api, ing, []domain.OrderedRule{{Action: "Allow", Peers: []domain.PolicyEntity{{Selector: hs(t, "app == 'probe'")}}}}, nil), "custom")}, want: Indeterminate},
		{name: "kubernetes policy sits at order 1000: earlier Calico deny wins", policies: []domain.Evidence{
			calicoNP("shop", "deny", f(500), api, ing, []domain.OrderedRule{denyWeb}, nil),
			policy("shop", "knp-allow", map[string]string{"app": "api"}, ing, []domain.NetPolRule{{}}, nil)}, want: Denied, by: "calico/NetworkPolicy/deny"},
		{name: "kubernetes policy without a match falls through to a later Calico allow", policies: []domain.Evidence{
			policy("shop", "knp-deny-all", nil, ing, nil, nil),
			calicoNP("shop", "late", f(2000), api, ing, []domain.OrderedRule{allowWeb}, nil)}, want: Allowed, by: "calico/NetworkPolicy/late"},
		{name: "kubernetes default deny alone", policies: []domain.Evidence{policy("shop", "knp-deny-all", nil, ing, nil, nil)}, want: Denied},
		{name: "http match is unsupported", policies: []domain.Evidence{calicoNP("shop", "api", f(1), api, ing, []domain.OrderedRule{{Action: "Allow", Peers: fromWeb, Unsupported: []string{"an http match needs Calico application layer policy and is not evaluated"}}}, nil)}, want: Indeterminate, reason: "http match"},
		{name: "a definite earlier deny outweighs a later unsupported rule", policies: []domain.Evidence{calicoNP("shop", "api", f(1), api, ing, []domain.OrderedRule{denyWeb, {Action: "Allow", Unsupported: []string{"x"}}}, nil)}, want: Denied},
		{name: "unsupported selection", policies: []domain.Evidence{orderedPolicy(calicoAPI, "NetworkPolicy", "shop", "odd", domain.OrderedPolicy{Engine: "calico", Tier: "default", Types: ing, AppliedTo: []domain.PolicyEntity{{Unsupported: []string{"spec.selector: operator \"contains\" cannot be evaluated on hashed label values"}}}})}, want: Indeterminate, reason: "contains"},
		{name: "service account names", policies: []domain.Evidence{calicoNP("shop", "api", f(1), api, ing, []domain.OrderedRule{{Action: "Allow", Peers: []domain.PolicyEntity{{ServiceAccounts: []string{"web-sa"}, SameNamespace: true}}}}, nil)}, want: Allowed},
		{name: "service account names other namespace", policies: []domain.Evidence{calicoNP("shop", "api", f(1), api, ing, []domain.OrderedRule{{Action: "Allow", Peers: []domain.PolicyEntity{{ServiceAccounts: []string{"probe-sa"}, SameNamespace: true}}}}, nil)}, query: probeToAPI, want: Denied},
		{name: "service account unknown", policies: []domain.Evidence{calicoNP("shop", "api", f(1), api, ing, []domain.OrderedRule{{Action: "Allow", Peers: []domain.PolicyEntity{{ServiceAccounts: []string{"probe-sa"}}}}}, nil)}, query: noIPToAPI, want: Indeterminate, reason: "service account"},
		{name: "service account selector by name", policies: []domain.Evidence{calicoNP("shop", "api", f(1), api, ing, []domain.OrderedRule{{Action: "Allow", Peers: []domain.PolicyEntity{{ServiceAccountSelector: hs(t, "projectcalico.org/name == 'web-sa'"), SameNamespace: true}}}}, nil)}, want: Allowed},
		{name: "service account selector on labels", policies: []domain.Evidence{calicoNP("shop", "api", f(1), api, ing, []domain.OrderedRule{{Action: "Allow", Peers: []domain.PolicyEntity{{ServiceAccountSelector: hs(t, "role == 'frontend'"), SameNamespace: true}}}}, nil)}, want: Indeterminate},
		{name: "pod label projectcalico.org/serviceaccount", policies: []domain.Evidence{calicoNP("shop", "api", f(1), api, ing, []domain.OrderedRule{{Action: "Allow", Peers: []domain.PolicyEntity{{Selector: hs(t, "projectcalico.org/serviceaccount == 'web-sa'"), SameNamespace: true}}}}, nil)}, want: Allowed},
		{name: "nets match the Pod IP", policies: []domain.Evidence{calicoNP("shop", "api", f(1), api, ing, []domain.OrderedRule{{Action: "Allow", Peers: []domain.PolicyEntity{{Nets: []string{"10.0.1.0/24"}}}}}, nil)}, want: Allowed},
		{name: "nets miss the Pod IP", policies: []domain.Evidence{calicoNP("shop", "api", f(1), api, ing, []domain.OrderedRule{{Action: "Allow", Peers: []domain.PolicyEntity{{Nets: []string{"192.168.0.0/16"}}}}}, nil)}, want: Denied},
		{name: "notNets exclude the Pod IP", policies: []domain.Evidence{calicoNP("shop", "api", f(1), api, ing, []domain.OrderedRule{{Action: "Allow", Peers: []domain.PolicyEntity{{Nets: []string{"10.0.0.0/8"}, NotNets: []string{"10.0.1.0/24"}}}}}, nil)}, want: Denied},
		{name: "nets without a Pod IP", policies: []domain.Evidence{calicoNP("shop", "api", f(1), api, ing, []domain.OrderedRule{{Action: "Allow", Peers: []domain.PolicyEntity{{Nets: []string{"10.0.0.0/8"}}}}}, nil)}, query: noIPToAPI, want: Indeterminate, reason: "Pod IP"},
		{name: "ipVersion", policies: []domain.Evidence{calicoNP("shop", "api", f(1), api, ing, []domain.OrderedRule{{Action: "Allow", IPVersion: 6}}, nil)}, want: Denied},
		{name: "port range", policies: []domain.Evidence{calicoNP("shop", "api", f(1), api, ing, []domain.OrderedRule{{Action: "Allow", Protocol: "TCP", Ports: []domain.NetPolPort{{Protocol: "TCP", Port: "8000", EndPort: 8100}}}}, nil)}, want: Allowed},
		{name: "port mismatch", policies: []domain.Evidence{calicoNP("shop", "api", f(1), api, ing, []domain.OrderedRule{{Action: "Allow", Protocol: "TCP", Ports: []domain.NetPolPort{{Protocol: "TCP", Port: "9090"}}}}, nil)}, want: Denied},
		{name: "named port", policies: []domain.Evidence{calicoNP("shop", "api", f(1), api, ing, []domain.OrderedRule{{Action: "Allow", Protocol: "TCP", Ports: []domain.NetPolPort{{Protocol: "TCP", Port: "http"}}}}, nil)}, want: Allowed},
		{name: "notPorts", policies: []domain.Evidence{calicoNP("shop", "api", f(1), api, ing, []domain.OrderedRule{{Action: "Allow", NotPorts: []domain.NetPolPort{{Protocol: "ANY", Port: "8080"}}}}, nil)}, want: Denied},
		{name: "protocol mismatch", policies: []domain.Evidence{calicoNP("shop", "api", f(1), api, ing, []domain.OrderedRule{{Action: "Allow", Protocol: "UDP"}}, nil)}, want: Denied},
		{name: "notProtocol", policies: []domain.Evidence{calicoNP("shop", "api", f(1), api, ing, []domain.OrderedRule{{Action: "Allow", NotProtocol: "UDP"}}, nil)}, want: Allowed},
		{name: "local entity restricts the destination", policies: []domain.Evidence{calicoNP("shop", "api", f(1), api, ing, []domain.OrderedRule{{Action: "Allow", Local: &domain.PolicyEntity{Selector: hs(t, "app == 'other'"), SameNamespace: true}}}, nil)}, want: Denied},
		{name: "egress deny in a global policy", policies: []domain.Evidence{orderedPolicy(calicoAPI, "GlobalNetworkPolicy", "", "no-api", domain.OrderedPolicy{Engine: "calico", Tier: "default", Order: f(1), Types: []string{"Egress"},
			AppliedTo: []domain.PolicyEntity{{Selector: web}}, Egress: []domain.OrderedRule{{Action: "Deny", Peers: []domain.PolicyEntity{{Selector: api}}}}})}, want: Denied, egress: true, by: "calico/GlobalNetworkPolicy/no-api"},
		{name: "types exclude the direction", policies: []domain.Evidence{calicoNP("shop", "api", f(1), api, []string{"Egress"}, []domain.OrderedRule{denyWeb}, nil)}, want: Allowed},
		{name: "global policy namespaceSelector", policies: []domain.Evidence{orderedPolicy(calicoAPI, "GlobalNetworkPolicy", "", "shop-only", domain.OrderedPolicy{Engine: "calico", Tier: "default", Order: f(1), Types: ing,
			AppliedTo: []domain.PolicyEntity{{Selector: hs(t, "all()"), NamespaceSelector: hs(t, "kubernetes.io/metadata.name == 'ops'")}}, Ingress: []domain.OrderedRule{{Action: "Deny"}}})}, want: Allowed},
		{name: "host-only policy", policies: []domain.Evidence{orderedPolicy(calicoAPI, "GlobalNetworkPolicy", "", "host", domain.OrderedPolicy{Engine: "calico", Tier: "default", Order: f(1), Types: ing, AppliedTo: []domain.PolicyEntity{{NonPod: true}}, Ingress: []domain.OrderedRule{{Action: "Deny"}}})}, want: Allowed},
		{name: "policy in another namespace", policies: []domain.Evidence{calicoNP("ops", "api", f(1), hs(t, "all()"), ing, []domain.OrderedRule{{Action: "Deny"}}, nil)}, want: Allowed},
	})
}

func TestAntreaPolicies(t *testing.T) {
	web := hs(t, "app == 'web'")
	api := hs(t, "app == 'api'")
	all := hs(t, "all()")
	acnp := func(name, tierName string, priority float64, ingress ...domain.OrderedRule) domain.Evidence {
		return orderedPolicy(antreaAPI, "ClusterNetworkPolicy", "", name, domain.OrderedPolicy{Engine: "antrea", Tier: tierName, Order: f(priority), AppliedTo: []domain.PolicyEntity{{Selector: api}}, Ingress: ingress})
	}
	fromWeb := []domain.PolicyEntity{{Selector: web}}
	drop := domain.OrderedRule{Action: "Drop", Peers: fromWeb}
	allow := domain.OrderedRule{Action: "Allow", Peers: fromWeb}
	ing := []string{"Ingress"}
	knpDenyAll := policy("shop", "knp-deny-all", nil, ing, nil, nil)
	knpAllowAll := policy("shop", "knp-allow-all", nil, ing, []domain.NetPolRule{{}}, nil)
	runCases(t, "antrea", []reachCase{
		{name: "no policy allows", want: Allowed},
		{name: "drop beats a kubernetes allow", policies: []domain.Evidence{acnp("drop-web", "securityops", 5, drop), knpAllowAll}, want: Denied, by: "antrea/ClusterNetworkPolicy/drop-web"},
		{name: "reject denies", policies: []domain.Evidence{acnp("reject-web", "application", 5, domain.OrderedRule{Action: "Reject", Peers: fromWeb})}, want: Denied, reason: "(Reject)"},
		{name: "allow skips kubernetes isolation", policies: []domain.Evidence{acnp("allow-web", "application", 5, allow), knpDenyAll}, want: Allowed, by: "antrea/ClusterNetworkPolicy/allow-web"},
		{name: "native policies do not isolate", policies: []domain.Evidence{acnp("allow-probe", "application", 5, domain.OrderedRule{Action: "Allow", Peers: []domain.PolicyEntity{{Selector: hs(t, "app == 'probe'")}}})}, want: Allowed, reason: "Antrea allows it"},
		{name: "pass hands over to kubernetes isolation", policies: []domain.Evidence{acnp("pass", "securityops", 1, domain.OrderedRule{Action: "Pass", Peers: fromWeb}), acnp("allow", "application", 1, allow), knpDenyAll}, want: Denied},
		{name: "pass then kubernetes allow", policies: []domain.Evidence{acnp("pass", "securityops", 1, domain.OrderedRule{Action: "Pass"}), knpAllowAll}, want: Allowed, by: "knp-allow-all"},
		{name: "pass then baseline drop", policies: []domain.Evidence{acnp("pass", "securityops", 1, domain.OrderedRule{Action: "Pass"}), acnp("base", "baseline", 1, domain.OrderedRule{Action: "Drop"})}, want: Denied, by: "antrea/ClusterNetworkPolicy/base"},
		{name: "baseline cannot override kubernetes isolation", policies: []domain.Evidence{acnp("base", "baseline", 1, allow), knpDenyAll}, want: Denied},
		{name: "kubernetes allow precedes baseline drop", policies: []domain.Evidence{acnp("base", "baseline", 1, domain.OrderedRule{Action: "Drop"}), knpAllowAll}, want: Allowed},
		{name: "emergency tier first", policies: []domain.Evidence{acnp("emergency-allow", "emergency", 9, allow), acnp("secops-drop", "securityops", 1, drop)}, want: Allowed, by: "antrea/ClusterNetworkPolicy/emergency-allow"},
		{name: "priority within a tier", policies: []domain.Evidence{acnp("p2-allow", "application", 2, allow), acnp("p1-drop", "application", 1, drop)}, want: Denied, by: "antrea/ClusterNetworkPolicy/p1-drop"},
		{name: "same priority disagreeing", policies: []domain.Evidence{acnp("a", "application", 1, allow), acnp("b", "application", 1, drop)}, want: Indeterminate, reason: "same precedence"},
		{name: "custom tier without its Tier", policies: []domain.Evidence{acnp("c", "custom", 1, drop), acnp("a", "application", 1, allow)}, want: Indeterminate, reason: `tier "custom" was not collected`},
		{name: "custom tier with its Tier", policies: []domain.Evidence{tier(antreaAPI, "custom", domain.PolicyTier{Engine: "antrea", Order: f(10)}), acnp("c", "custom", 1, drop), acnp("a", "emergency", 1, allow)}, want: Denied, by: "antrea/ClusterNetworkPolicy/c"},
		{name: "cluster policy podSelector spans namespaces", policies: []domain.Evidence{acnp("drop-probe", "application", 1, domain.OrderedRule{Action: "Drop", Peers: []domain.PolicyEntity{{Selector: hs(t, "app == 'probe'")}}})}, query: probeToAPI, want: Denied},
		{name: "namespaced policy podSelector stays in its namespace", policies: []domain.Evidence{orderedPolicy(antreaAPI, "NetworkPolicy", "shop", "drop-probe", domain.OrderedPolicy{Engine: "antrea", Tier: "application", Order: f(1),
			AppliedTo: []domain.PolicyEntity{{Selector: api, SameNamespace: true}}, Ingress: []domain.OrderedRule{{Action: "Drop", Peers: []domain.PolicyEntity{{Selector: hs(t, "app == 'probe'"), SameNamespace: true}}}}})}, query: probeToAPI, want: Allowed},
		{name: "namespaces match Self", policies: []domain.Evidence{acnp("self", "application", 1, domain.OrderedRule{Action: "Allow", Peers: []domain.PolicyEntity{{Selector: all, SelfNamespace: true}}}, domain.OrderedRule{Action: "Drop"})}, query: probeToAPI, want: Denied},
		{name: "namespaces match Self same namespace", policies: []domain.Evidence{acnp("self", "application", 1, domain.OrderedRule{Action: "Allow", Peers: []domain.PolicyEntity{{Selector: all, SelfNamespace: true}}}, domain.OrderedRule{Action: "Drop"})}, want: Allowed},
		{name: "group peer is unsupported", policies: []domain.Evidence{acnp("group", "application", 1, domain.OrderedRule{Action: "Drop", Peers: []domain.PolicyEntity{{Unsupported: []string{"Group and ClusterGroup references are not collected"}}}})}, want: Indeterminate, reason: "ClusterGroup"},
		{name: "nodeSelector peer never matches a Pod", policies: []domain.Evidence{acnp("nodes", "application", 1, domain.OrderedRule{Action: "Drop", Peers: []domain.PolicyEntity{{NonPod: true}}})}, want: Allowed},
		{name: "ipBlock with except", policies: []domain.Evidence{acnp("cidr", "application", 1, domain.OrderedRule{Action: "Drop", Peers: []domain.PolicyEntity{{Nets: []string{"10.0.0.0/8"}, NotNets: []string{"10.0.1.0/24"}}}})}, want: Allowed},
		{name: "ipBlock matches", policies: []domain.Evidence{acnp("cidr", "application", 1, domain.OrderedRule{Action: "Drop", Peers: []domain.PolicyEntity{{Nets: []string{"10.0.0.0/8"}}}})}, want: Denied},
		{name: "rule-level appliedTo", policies: []domain.Evidence{orderedPolicy(antreaAPI, "ClusterNetworkPolicy", "", "rule-applied", domain.OrderedPolicy{Engine: "antrea", Tier: "application", Order: f(1),
			Ingress: []domain.OrderedRule{{Action: "Drop", AppliedTo: []domain.PolicyEntity{{Selector: hs(t, "app == 'other'")}}}, {Action: "Drop", AppliedTo: []domain.PolicyEntity{{Selector: api}}, Peers: fromWeb}}})}, want: Denied},
		{name: "service account peer", policies: []domain.Evidence{acnp("sa", "application", 1, domain.OrderedRule{Action: "Drop", Peers: []domain.PolicyEntity{{ServiceAccounts: []string{"web-sa"}, NamespaceSelector: hs(t, "kubernetes.io/metadata.name == 'shop'")}}})}, want: Denied},
		{name: "l7 protocols restrict an allow", policies: []domain.Evidence{acnp("l7", "application", 1, domain.OrderedRule{Action: "Allow", Peers: fromWeb, L7: []string{"HTTP method=GET path=/api"}}), knpDenyAll}, want: L7Restricted},
		{name: "egress drop", policies: []domain.Evidence{orderedPolicy(antreaAPI, "ClusterNetworkPolicy", "", "web-egress", domain.OrderedPolicy{Engine: "antrea", Tier: "application", Order: f(1),
			AppliedTo: []domain.PolicyEntity{{Selector: web}}, Egress: []domain.OrderedRule{{Action: "Drop", Peers: []domain.PolicyEntity{{Selector: api}}, Ports: []domain.NetPolPort{{Protocol: "TCP", Port: "8080"}}}}})}, want: Denied, egress: true},
		{name: "kubernetes isolation alone", policies: []domain.Evidence{knpDenyAll}, want: Denied},
	})
}

func TestAntreaL7Summary(t *testing.T) {
	b := orderedBase("antrea", orderedPolicy(antreaAPI, "ClusterNetworkPolicy", "", "l7", domain.OrderedPolicy{Engine: "antrea", Tier: "application", Order: f(1),
		AppliedTo: []domain.PolicyEntity{{Selector: hs(t, "app == 'api'")}}, Ingress: []domain.OrderedRule{{Action: "Allow", L7: []string{"HTTP method=GET"}}}}))
	r := Evaluate(b, complete, webToAPI)
	if r.Verdict != L7Restricted || len(r.Pairs[0].Ingress.L7) != 1 || r.Pairs[0].Ingress.L7[0] != "HTTP method=GET" {
		t.Fatalf("%+v", r.Pairs)
	}
}

func TestCiliumL7(t *testing.T) {
	webPeer := domain.NetPolPeer{HasPodSelector: true, PodSelector: hashed(map[string]string{"app": "web"})}
	l7 := cilium("CiliumNetworkPolicy", "shop", "api-http", map[string]string{"app": "api"}, func(o *domain.Observation) {
		o.NetPolPolicyTypes = []string{"Ingress"}
		o.NetPolIngress = []domain.NetPolRule{{Peers: []domain.NetPolPeer{webPeer}, Ports: []domain.NetPolPort{{Protocol: "TCP", Port: "8080", L7: []string{"HTTP method=GET path=/api/.*"}}}}}
	})
	r := Evaluate(base(l7), complete, webToAPI)
	in := r.Pairs[0].Ingress
	if r.Verdict != L7Restricted || in.Verdict != L7Restricted || len(in.L7) != 1 || !strings.Contains(strings.Join(in.Reasons, " "), "L7 rules restrict") {
		t.Fatalf("%+v", r.Pairs)
	}
	plain := cilium("CiliumNetworkPolicy", "shop", "api-l4", map[string]string{"app": "api"}, func(o *domain.Observation) {
		o.NetPolPolicyTypes = []string{"Ingress"}
		o.NetPolIngress = []domain.NetPolRule{{Peers: []domain.NetPolPeer{webPeer}}}
	})
	if r := Evaluate(base(l7, plain), complete, webToAPI); r.Verdict != Allowed {
		t.Fatalf("an L3/L4-only allow lifts the L7 restriction: %+v", r.Pairs)
	}
	deny := cilium("CiliumNetworkPolicy", "shop", "deny", map[string]string{"app": "api"}, func(o *domain.Observation) {
		o.NetPolPolicyTypes = []string{"Ingress"}
		o.NetPolIngressDeny = []domain.NetPolRule{{Peers: []domain.NetPolPeer{webPeer}}}
	})
	if r := Evaluate(base(l7, deny), complete, webToAPI); r.Verdict != Denied {
		t.Fatalf("deny wins over an L7 allow: %+v", r.Pairs)
	}
	noDefaultDeny := l7
	noDefaultDeny.Observation.NetPolNoDefaultDeny = []string{"Ingress"}
	if r := Evaluate(base(noDefaultDeny), complete, webToAPI); r.Verdict != L7Restricted {
		t.Fatalf("the L7 proxy filters the port without default deny too: %+v", r.Pairs)
	}
	other := webToAPI
	other.Port = 9090
	if r := Evaluate(base(l7), complete, other); r.Verdict != Denied {
		t.Fatalf("L7 port does not match 9090: %+v", r.Pairs)
	}
	unknown := cilium("CiliumNetworkPolicy", "shop", "named", map[string]string{"app": "api"}, func(o *domain.Observation) {
		o.NetPolPolicyTypes = []string{"Ingress"}
		o.NetPolIngress = []domain.NetPolRule{{Ports: []domain.NetPolPort{{Protocol: "TCP", Port: "http"}}}}
	})
	if r := Evaluate(base(l7, unknown), complete, webToAPI); r.Verdict != Indeterminate {
		t.Fatalf("an unevaluable rule might allow without L7: %+v", r.Pairs)
	}
}

func TestCombine(t *testing.T) {
	cases := []struct{ egress, ingress, want string }{
		{Allowed, Allowed, Allowed},
		{Allowed, L7Restricted, L7Restricted},
		{L7Restricted, Indeterminate, Indeterminate},
		{Denied, L7Restricted, Denied},
		{Indeterminate, Denied, Denied},
	}
	for _, c := range cases {
		if got := combine(c.egress, c.ingress); got != c.want {
			t.Errorf("combine(%s, %s) = %s, want %s", c.egress, c.ingress, got, c.want)
		}
	}
}

func TestEngineSelection(t *testing.T) {
	calicoDeny := calicoNP("shop", "deny", f(1), hs(t, "all()"), []string{"Ingress"}, []domain.OrderedRule{{Action: "Deny"}}, nil)
	antreaDrop := orderedPolicy(antreaAPI, "ClusterNetworkPolicy", "", "drop", domain.OrderedPolicy{Engine: "antrea", Tier: "application", Order: f(1), AppliedTo: []domain.PolicyEntity{{Selector: hs(t, "all()")}}, Ingress: []domain.OrderedRule{{Action: "Drop"}}})
	cnpDeny := cilium("CiliumNetworkPolicy", "shop", "cnp", nil, func(o *domain.Observation) {
		o.NetPolPolicyTypes = []string{"Ingress"}
		o.NetPolIngressDeny = []domain.NetPolRule{{}}
	})
	cases := []struct {
		name        string
		enforcement *domain.NetworkPolicyEnforcement
		policies    []domain.Evidence
		engine      string
		verdict     string
		note        string
	}{
		{"calico enforces, cilium ignored", &domain.NetworkPolicyEnforcement{Status: "enforced", Source: "kube-system/calico-node"}, []domain.Evidence{cnpDeny}, "calico", Allowed, "1 Cilium policies were ignored"},
		{"canal is calico", &domain.NetworkPolicyEnforcement{Status: "enforced", Source: "kube-system/canal"}, []domain.Evidence{calicoDeny}, "calico", Denied, "Calico semantics"},
		{"antrea enforces", &domain.NetworkPolicyEnforcement{Status: "enforced", Source: "kube-system/antrea-agent"}, []domain.Evidence{antreaDrop, calicoDeny}, "antrea", Denied, "1 Calico policies were ignored"},
		{"vpc cni ignores calico policies", &domain.NetworkPolicyEnforcement{Status: "enforced", Source: "kube-system/aws-node network policy agent"}, []domain.Evidence{calicoDeny}, "kubernetes", Allowed, "Calico policies were ignored"},
		{"unknown enforcement, only calico collected", nil, []domain.Evidence{calicoDeny}, "calico", Denied, "only Calico policies were collected"},
		{"unknown enforcement, several engines", &domain.NetworkPolicyEnforcement{Status: "unknown", Source: "x"}, []domain.Evidence{calicoDeny, antreaDrop}, "", Indeterminate, "several network plugins"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			b := base(c.policies...)
			b.NetworkPolicyEnforcement = c.enforcement
			r := Evaluate(b, complete, webToAPI)
			if r.Engine != c.engine || r.Verdict != c.verdict || !strings.Contains(strings.Join(r.Limitations, " "), c.note) {
				t.Fatalf("engine %q verdict %s limitations %v", r.Engine, r.Verdict, r.Limitations)
			}
		})
	}
	notCollected := func(resource string) bool { return !strings.HasSuffix(resource, ".crd.projectcalico.org") }
	b := base()
	b.NetworkPolicyEnforcement = &domain.NetworkPolicyEnforcement{Status: "enforced", Source: "kube-system/calico-node"}
	if r := Evaluate(b, notCollected, webToAPI); !strings.Contains(strings.Join(r.Limitations, " "), "rerun with --include-calico-policies") {
		t.Fatalf("%v", r.Limitations)
	}
}

func TestBranchExplorationAgreesDespiteUnknowns(t *testing.T) {
	// Whether the unsupported first rule matches, the second rule or the
	// end of tier denies: the verdict is certain.
	p := calicoNP("shop", "api", f(1), hs(t, "app == 'api'"), []string{"Ingress"}, []domain.OrderedRule{{Action: "Deny", Unsupported: []string{"x"}}, {Action: "Deny"}}, nil)
	if r := Evaluate(orderedBase("calico", p), complete, webToAPI); r.Verdict != Denied {
		t.Fatalf("%+v", r.Pairs)
	}
}
