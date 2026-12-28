package netreach

import (
	"strings"
	"testing"

	"github.com/luiscorreiaOps/K8G/internal/domain"
)

func hashed(m map[string]string) map[string]string {
	out := map[string]string{}
	for k, v := range m {
		out[domain.Hash(k)] = domain.Hash(v)
	}
	return out
}

func pod(ns, name, owner string, labels map[string]string) domain.Evidence {
	o := domain.Observation{Ref: domain.ResourceRef{Kind: "Pod", Namespace: ns, Name: name}, Labels: hashed(labels), Phase: "Running"}
	if owner != "" {
		o.Owners = []domain.ResourceRef{{Kind: "ReplicaSet", Namespace: ns, Name: owner + "-rs"}}
	}
	return domain.Evidence{ID: ns + name, Observation: o}
}

func replicaSet(ns, deployment string) domain.Evidence {
	return domain.Evidence{ID: ns + deployment + "rs", Observation: domain.Observation{Ref: domain.ResourceRef{Kind: "ReplicaSet", Namespace: ns, Name: deployment + "-rs"}, Owners: []domain.ResourceRef{{Kind: "Deployment", Namespace: ns, Name: deployment}}}}
}

func policy(ns, name string, selector map[string]string, types []string, ingress, egress []domain.NetPolRule) domain.Evidence {
	return domain.Evidence{ID: ns + name, Observation: domain.Observation{Ref: domain.ResourceRef{Kind: "NetworkPolicy", Namespace: ns, Name: name}, Selector: hashed(selector), NetPolPolicyTypes: types, NetPolIngress: ingress, NetPolEgress: egress}}
}

func complete(string) bool { return true }

func base(extra ...domain.Evidence) domain.Bundle {
	ev := []domain.Evidence{
		pod("shop", "web-1", "web", map[string]string{"app": "web"}),
		replicaSet("shop", "web"),
		pod("shop", "api-1", "api", map[string]string{"app": "api"}),
		replicaSet("shop", "api"),
		pod("ops", "probe-1", "", map[string]string{"app": "probe"}),
	}
	return domain.Bundle{Evidence: append(ev, extra...)}
}

var webToAPI = Query{From: Endpoint{"Deployment", "shop", "web"}, To: Endpoint{"Deployment", "shop", "api"}, Port: 8080}

func TestNoPoliciesAllowsTraffic(t *testing.T) {
	r := Evaluate(base(), complete, webToAPI)
	if r.Verdict != Allowed || len(r.Pairs) != 1 || r.Pairs[0].FromPod != "shop/web-1" || r.Pairs[0].ToPod != "shop/api-1" {
		t.Fatalf("%+v", r)
	}
}

func TestDefaultDenyIngressBlocksAndNamesPolicy(t *testing.T) {
	r := Evaluate(base(policy("shop", "default-deny", nil, []string{"Ingress"}, nil, nil)), complete, webToAPI)
	if r.Verdict != Denied || r.Pairs[0].Ingress.Verdict != Denied || r.Pairs[0].Egress.Verdict != Allowed {
		t.Fatalf("%+v", r.Pairs)
	}
	if got := r.Pairs[0].Ingress.Policies; len(got) != 1 || got[0] != "default-deny" {
		t.Fatalf("policies %v", got)
	}
}

func TestIngressRuleWithPodSelectorAndPort(t *testing.T) {
	allowWeb := policy("shop", "api-from-web", map[string]string{"app": "api"}, []string{"Ingress"}, []domain.NetPolRule{{
		Peers: []domain.NetPolPeer{{HasPodSelector: true, PodSelector: hashed(map[string]string{"app": "web"})}},
		Ports: []domain.NetPolPort{{Protocol: "TCP", Port: "8000", EndPort: 8100}},
	}}, nil)
	b := base(allowWeb)
	if r := Evaluate(b, complete, webToAPI); r.Verdict != Allowed || r.Pairs[0].Ingress.AllowedBy[0] != "api-from-web" {
		t.Fatalf("port in range: %+v", r.Pairs)
	}
	other := webToAPI
	other.Port = 9090
	if r := Evaluate(b, complete, other); r.Verdict != Denied {
		t.Fatalf("port out of range: %+v", r)
	}
	udp := webToAPI
	udp.Protocol = "udp"
	if r := Evaluate(b, complete, udp); r.Verdict != Denied {
		t.Fatalf("protocol mismatch: %+v", r)
	}
	fromProbe := Query{From: Endpoint{"Pod", "ops", "probe-1"}, To: webToAPI.To, Port: 8080}
	if r := Evaluate(b, complete, fromProbe); r.Verdict != Denied {
		t.Fatalf("podSelector without namespaceSelector must not match another namespace: %+v", r)
	}
}

func TestNamespaceSelectorByMetadataName(t *testing.T) {
	allowOps := policy("shop", "api-from-ops", map[string]string{"app": "api"}, []string{"Ingress"}, []domain.NetPolRule{{
		Peers: []domain.NetPolPeer{{HasNamespaceSelector: true, NamespaceSelector: hashed(map[string]string{"kubernetes.io/metadata.name": "ops"})}},
	}}, nil)
	fromProbe := Query{From: Endpoint{"Pod", "ops", "probe-1"}, To: webToAPI.To, Port: 8080}
	if r := Evaluate(base(allowOps), complete, fromProbe); r.Verdict != Allowed {
		t.Fatalf("%+v", r.Pairs)
	}
	if r := Evaluate(base(allowOps), complete, webToAPI); r.Verdict != Denied {
		t.Fatalf("shop is not ops: %+v", r.Pairs)
	}
	custom := policy("shop", "api-from-team", map[string]string{"app": "api"}, []string{"Ingress"}, []domain.NetPolRule{{
		Peers: []domain.NetPolPeer{{HasNamespaceSelector: true, NamespaceSelector: hashed(map[string]string{"team": "ops"})}},
	}}, nil)
	if r := Evaluate(base(custom), complete, fromProbe); r.Verdict != Indeterminate {
		t.Fatalf("custom namespace labels are not collected: %+v", r.Pairs)
	}
}

func TestEgressDenyAndDefaultPolicyTypes(t *testing.T) {
	// No policyTypes plus egress rules means Ingress and Egress.
	webEgress := policy("shop", "web-egress", map[string]string{"app": "web"}, nil, nil, []domain.NetPolRule{{
		Ports: []domain.NetPolPort{{Protocol: "UDP", Port: "53"}},
	}})
	r := Evaluate(base(webEgress), complete, webToAPI)
	if r.Verdict != Denied || r.Pairs[0].Egress.Verdict != Denied || r.Pairs[0].Ingress.Verdict != Allowed {
		t.Fatalf("%+v", r.Pairs)
	}
}

func TestUnevaluableRulesAreIndeterminate(t *testing.T) {
	named := policy("shop", "api-named", map[string]string{"app": "api"}, []string{"Ingress"}, []domain.NetPolRule{{
		Ports: []domain.NetPolPort{{Protocol: "TCP", Port: "http"}},
	}}, nil)
	if r := Evaluate(base(named), complete, webToAPI); r.Verdict != Indeterminate {
		t.Fatalf("named port: %+v", r.Pairs)
	}
	expr := base(policy("shop", "expr", nil, []string{"Ingress"}, nil, nil))
	expr.Evidence[len(expr.Evidence)-1].Observation.NetPolSelectorUnsupported = true
	if r := Evaluate(expr, complete, webToAPI); r.Verdict != Indeterminate {
		t.Fatalf("matchExpressions: %+v", r.Pairs)
	}
	block := policy("shop", "cidr", map[string]string{"app": "api"}, []string{"Ingress"}, []domain.NetPolRule{{Peers: []domain.NetPolPeer{{IPBlock: true}}}}, nil)
	if r := Evaluate(base(block), complete, webToAPI); r.Verdict != Indeterminate {
		t.Fatalf("ipBlock: %+v", r.Pairs)
	}
	// One definite allow outweighs another policy's unevaluable rule.
	allowAll := policy("shop", "allow-all", nil, []string{"Ingress"}, []domain.NetPolRule{{}}, nil)
	if r := Evaluate(base(named, allowAll), complete, webToAPI); r.Verdict != Allowed {
		t.Fatalf("allow-all plus named port: %+v", r.Pairs)
	}
}

func TestIncompleteEvidenceAndMissingWorkload(t *testing.T) {
	partial := func(resource string) bool { return resource != "networkpolicies" }
	if r := Evaluate(base(), partial, webToAPI); r.Verdict != Indeterminate || len(r.Limitations) == 0 {
		t.Fatalf("%+v", r)
	}
	missing := webToAPI
	missing.To.Name = "nope"
	if r := Evaluate(base(), complete, missing); r.Verdict != Indeterminate || len(r.Pairs) != 0 {
		t.Fatalf("%+v", r)
	}
}

func service(ns, name string, selector map[string]string, ports ...domain.ServicePort) domain.Evidence {
	return domain.Evidence{ID: ns + name + "svc", Observation: domain.Observation{Ref: domain.ResourceRef{Kind: "Service", Namespace: ns, Name: name}, Selector: hashed(selector), ServicePorts: ports}}
}

func withPorts(e domain.Evidence, ports ...domain.PodPort) domain.Evidence {
	e.Observation.PodPorts = ports
	return e
}

func TestServicePortTranslatesToTargetPort(t *testing.T) {
	api := withPorts(pod("shop", "api-1", "api", map[string]string{"app": "api"}), domain.PodPort{Name: "http", Port: 8080, Protocol: "TCP"})
	allow8080 := policy("shop", "api-8080", map[string]string{"app": "api"}, []string{"Ingress"}, []domain.NetPolRule{{Ports: []domain.NetPolPort{{Protocol: "TCP", Port: "8080"}}}}, nil)
	b := domain.Bundle{Evidence: []domain.Evidence{
		pod("shop", "web-1", "web", map[string]string{"app": "web"}), replicaSet("shop", "web"),
		api, replicaSet("shop", "api"), allow8080,
		service("shop", "api", map[string]string{"app": "api"},
			domain.ServicePort{Name: "web", Port: 80, TargetPort: "http", Protocol: "TCP"},
			domain.ServicePort{Name: "admin", Port: 9000, TargetPort: "9000", Protocol: "TCP"}),
	}}
	q := Query{From: Endpoint{"Deployment", "shop", "web"}, To: Endpoint{"Service", "shop", "api"}, Port: 80}
	r := Evaluate(b, complete, q)
	if r.Verdict != Allowed || r.Pairs[0].TargetPort != 8080 {
		t.Fatalf("named targetPort: %+v", r)
	}
	q.Port = 9000
	if r := Evaluate(b, complete, q); r.Verdict != Denied || r.Pairs[0].TargetPort != 9000 {
		t.Fatalf("numeric targetPort: %+v", r)
	}
	q.Port = 443
	if r := Evaluate(b, complete, q); r.Verdict != Indeterminate || len(r.Pairs) != 0 || !strings.Contains(r.Limitations[0], "does not expose TCP/443") {
		t.Fatalf("unknown service port: %+v", r)
	}
}

func TestNamedPortInPolicyResolvesAgainstDestinationPod(t *testing.T) {
	api := withPorts(pod("shop", "api-1", "api", map[string]string{"app": "api"}), domain.PodPort{Name: "http", Port: 8080, Protocol: "TCP"})
	named := policy("shop", "api-named", map[string]string{"app": "api"}, []string{"Ingress"}, []domain.NetPolRule{{Ports: []domain.NetPolPort{{Protocol: "TCP", Port: "http"}}}}, nil)
	b := base(named)
	b.Evidence[2] = api
	if r := Evaluate(b, complete, webToAPI); r.Verdict != Allowed {
		t.Fatalf("http=8080: %+v", r.Pairs)
	}
	other := webToAPI
	other.Port = 9090
	if r := Evaluate(b, complete, other); r.Verdict != Denied {
		t.Fatalf("9090 is not http: %+v", r.Pairs)
	}
}

func cilium(kind, ns, name string, selector map[string]string, mutate func(*domain.Observation)) domain.Evidence {
	o := domain.Observation{Ref: domain.ResourceRef{Kind: kind, Namespace: ns, Name: name}, Selector: hashed(selector)}
	mutate(&o)
	return domain.Evidence{ID: kind + ns + name, Observation: o}
}

func TestCiliumPolicies(t *testing.T) {
	webPeer := domain.NetPolPeer{HasPodSelector: true, PodSelector: hashed(map[string]string{"app": "web"})}
	cnp := cilium("CiliumNetworkPolicy", "shop", "api-from-web", map[string]string{"app": "api"}, func(o *domain.Observation) {
		o.NetPolPolicyTypes = []string{"Ingress"}
		o.NetPolIngress = []domain.NetPolRule{{Peers: []domain.NetPolPeer{webPeer}, Ports: []domain.NetPolPort{{Protocol: "ANY", Port: "8080"}}}}
	})
	if r := Evaluate(base(cnp), complete, webToAPI); r.Verdict != Allowed || r.Pairs[0].Ingress.AllowedBy[0] != "api-from-web" {
		t.Fatalf("cnp allow: %+v", r.Pairs)
	}
	fromProbe := Query{From: Endpoint{"Pod", "ops", "probe-1"}, To: webToAPI.To, Port: 8080}
	if r := Evaluate(base(cnp), complete, fromProbe); r.Verdict != Denied {
		t.Fatalf("cnp isolates other sources: %+v", r.Pairs)
	}
	// A clusterwide deny wins over the namespaced allow.
	ccnp := cilium("CiliumClusterwideNetworkPolicy", "", "deny-web", map[string]string{"io.kubernetes.pod.namespace": "shop", "app": "api"}, func(o *domain.Observation) {
		o.NetPolPolicyTypes = []string{"Ingress"}
		o.NetPolIngressDeny = []domain.NetPolRule{{Peers: []domain.NetPolPeer{{HasPodSelector: true, PodSelector: hashed(map[string]string{"app": "web"}), HasNamespaceSelector: true, NamespaceSelector: map[string]string{}}}}}
		o.NetPolNoDefaultDeny = []string{"Ingress"}
	})
	r := Evaluate(base(cnp, ccnp), complete, webToAPI)
	if r.Verdict != Denied || len(r.Pairs[0].Ingress.DeniedBy) != 1 || r.Pairs[0].Ingress.DeniedBy[0] != "deny-web" {
		t.Fatalf("deny wins: %+v", r.Pairs)
	}
	// enableDefaultDeny=false: the policy does not isolate by itself.
	if r := Evaluate(base(ccnp), complete, fromProbe); r.Verdict != Allowed {
		t.Fatalf("no default deny: %+v", r.Pairs)
	}
	// The namespace label in the clusterwide selector limits it to shop.
	other := base(ccnp, pod("ops", "api-ops", "", map[string]string{"app": "api"}))
	q := Query{From: Endpoint{"Deployment", "shop", "web"}, To: Endpoint{"Pod", "ops", "api-ops"}, Port: 8080}
	if r := Evaluate(other, complete, q); r.Verdict != Allowed {
		t.Fatalf("ccnp namespace scoping: %+v", r.Pairs)
	}
}

func TestEnforcementLimitationAndCiliumCoverageNote(t *testing.T) {
	b := base()
	b.NetworkPolicyEnforcement = &domain.NetworkPolicyEnforcement{Status: "not-enforced", Source: "kube-system/aws-node network policy agent is disabled"}
	r := Evaluate(b, complete, webToAPI)
	if r.Enforcement == nil || !strings.Contains(strings.Join(r.Limitations, " "), "not enforced") {
		t.Fatalf("%+v", r)
	}
	noCilium := func(resource string) bool { return resource != "ciliumnetworkpolicies" }
	b.NetworkPolicyEnforcement = &domain.NetworkPolicyEnforcement{Status: "enforced", Source: "kube-system/cilium"}
	if r := Evaluate(b, noCilium, webToAPI); !strings.Contains(strings.Join(r.Limitations, " "), "rerun with --include-cilium-policies") {
		t.Fatalf("%+v", r.Limitations)
	}
}

// TestThePluginHintNamesOnlyFlagsNotGiven pins that the note on a cluster
// without an enforcing plugin does not tell the user to pass a flag they
// already passed: an engine asked for and not served is not installed, and
// one asked for but not read is said as such.
func TestThePluginHintNamesOnlyFlagsNotGiven(t *testing.T) {
	complete := func(r string) bool { return r != "ciliumnetworkpolicies" }
	hint := func(cov []domain.Coverage) string {
		for _, n := range coverageNotes("kubernetes", nil, complete, cov) {
			if strings.HasPrefix(n, "Only Kubernetes NetworkPolicies") {
				return n
			}
		}
		t.Fatal("no Kubernetes note")
		return ""
	}
	if n := hint(nil); !strings.Contains(n, "--include-cilium-policies, --include-calico-policies, --include-antrea-policies") {
		t.Fatalf("nothing asked for: want every flag, got %q", n)
	}
	unserved := []domain.Coverage{
		{Resource: "cilium.io/v2, Resource=ciliumnetworkpolicies", Status: "partial", Reason: "resource-unavailable"},
		{Resource: "cilium.io/v2, Resource=ciliumclusterwidenetworkpolicies", Status: "partial", Reason: "resource-unavailable"},
		{Resource: "crd.projectcalico.org/v1, Resource=networkpolicies", Status: "partial", Reason: "resource-unavailable"},
		{Resource: "crd.antrea.io/v1beta1, Resource=networkpolicies", Status: "partial", Reason: "discovery-resource-unavailable"},
	}
	if n := hint(unserved); strings.Contains(n, "--include-") || strings.Contains(n, "asked for") {
		t.Fatalf("every engine asked for and absent: want no flag, got %q", n)
	}
	if n := hint(unserved[2:]); !strings.Contains(n, "with --include-cilium-policies.") || strings.Contains(n, "calico-policies") {
		t.Fatalf("only Cilium not asked for: want only its flag, got %q", n)
	}
	denied := []domain.Coverage{{Resource: "cilium.io/v2, Resource=ciliumnetworkpolicies", Status: "partial", Reason: "access-denied"}}
	if n := hint(denied); !strings.Contains(n, "Cilium policies were asked for but not read completely") || strings.Contains(n, "--include-cilium-policies") {
		t.Fatalf("Cilium asked for and denied: want it said, got %q", n)
	}
}
