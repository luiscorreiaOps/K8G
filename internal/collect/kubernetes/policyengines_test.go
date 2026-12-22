package kubernetes

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/netreach/selector"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/rest"
)

func obj(apiVersion, kind, ns, name string, spec map[string]any) unstructured.Unstructured {
	meta := map[string]any{"name": name}
	if ns != "" {
		meta["namespace"] = ns
	}
	return unstructured.Unstructured{Object: map[string]any{"apiVersion": apiVersion, "kind": kind, "metadata": meta, "spec": spec}}
}

func hashedSel(t *testing.T, raw string) string {
	t.Helper()
	e, err := selector.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	h, err := e.Hashed(hashString)
	if err != nil {
		t.Fatal(err)
	}
	return h.String()
}

func TestNormalizeCalicoPolicy(t *testing.T) {
	np := obj("crd.projectcalico.org/v1", "NetworkPolicy", "shop", "default.api", map[string]any{
		"order":    float64(100),
		"selector": "app == 'api'",
		"ingress": []any{
			map[string]any{"action": "Allow", "protocol": "TCP",
				"source":      map[string]any{"selector": "app in {'web', 'edge'}", "namespaceSelector": "projectcalico.org/name == 'ops'"},
				"destination": map[string]any{"ports": []any{int64(80), "8000:8100", "http"}, "notPorts": []any{int64(8050)}}},
			map[string]any{"action": "deny", "protocol": int64(17), "source": map[string]any{"nets": []any{"10.0.0.0/8", "192.168.1.1"}, "notNets": []any{"10.1.0.0/16"}}},
			map[string]any{"action": "Pass", "source": map[string]any{"serviceAccounts": map[string]any{"names": []any{"web"}, "selector": "role == 'x'"}}},
			map[string]any{"action": "Log", "http": map[string]any{"methods": []any{"GET"}}, "source": map[string]any{"ports": []any{int64(1)}}},
			map[string]any{"action": "Allow", "source": map[string]any{"selector": "app contains 'we'"}, "destination": map[string]any{"selector": "tier == 'db'"}},
			map[string]any{"action": "Bogus", "source": map[string]any{"services": map[string]any{"name": "x"}}},
		},
	})
	o := Normalize(np, "c")
	p := o.OrderedPolicy
	if p == nil || p.Engine != "calico" || p.Tier != "default" || *p.Order != 100 || len(o.NetPolIngress) != 0 {
		t.Fatalf("%+v", o)
	}
	if len(p.Types) != 1 || p.Types[0] != "Ingress" {
		t.Fatalf("types %v", p.Types)
	}
	if a := p.AppliedTo; len(a) != 1 || a[0].Selector != hashedSel(t, "app == 'api'") || !a[0].SameNamespace {
		t.Fatalf("appliedTo %+v", a)
	}
	r := p.Ingress
	if len(r) != 6 {
		t.Fatalf("rules %+v", r)
	}
	if r[0].Action != "Allow" || r[0].Protocol != "TCP" || r[0].Peers[0].Selector != hashedSel(t, "app in {'web', 'edge'}") || r[0].Peers[0].NamespaceSelector != hashedSel(t, "projectcalico.org/name == 'ops'") || r[0].Peers[0].SameNamespace {
		t.Fatalf("rule 0 %+v", r[0])
	}
	if ports := r[0].Ports; len(ports) != 3 || ports[0].Port != "80" || ports[1].Port != "8000" || ports[1].EndPort != 8100 || ports[2].Port != "http" || ports[0].Protocol != "TCP" || r[0].NotPorts[0].Port != "8050" {
		t.Fatalf("ports %+v %+v", ports, r[0].NotPorts)
	}
	if r[1].Action != "Deny" || r[1].Protocol != "UDP" || len(r[1].Peers[0].Nets) != 2 || r[1].Peers[0].Nets[1] != "192.168.1.1/32" || r[1].Peers[0].NotNets[0] != "10.1.0.0/16" {
		t.Fatalf("rule 1 %+v", r[1])
	}
	if r[2].Action != "Pass" || r[2].Peers[0].ServiceAccounts[0] != "web" || r[2].Peers[0].ServiceAccountSelector != hashedSel(t, "role == 'x'") || !r[2].Peers[0].SameNamespace {
		t.Fatalf("rule 2 %+v", r[2])
	}
	if r[3].Action != "Log" || len(r[3].Unsupported) != 2 {
		t.Fatalf("rule 3 must flag http and source ports: %+v", r[3])
	}
	if len(r[4].Peers[0].Unsupported) != 1 || !strings.Contains(r[4].Peers[0].Unsupported[0], "contains") || r[4].Local == nil || r[4].Local.Selector != hashedSel(t, "tier == 'db'") {
		t.Fatalf("rule 4 %+v", r[4])
	}
	if r[5].Action != "Unknown" || len(r[5].Unsupported) != 1 || len(r[5].Peers[0].Unsupported) != 1 {
		t.Fatalf("rule 5 %+v", r[5])
	}
	// Raw label keys and values never reach the evidence.
	raw, _ := json.Marshal(o)
	for _, leak := range []string{"'web'", "edge", "'db'", "role"} {
		if strings.Contains(string(raw), leak) {
			t.Fatalf("%q leaked: %s", leak, raw)
		}
	}
	gnp := obj("projectcalico.org/v3", "GlobalNetworkPolicy", "", "g", map[string]any{
		"tier": "security", "namespaceSelector": "kubernetes.io/metadata.name == 'shop'", "serviceAccountSelector": "all()",
		"egress": []any{map[string]any{"action": "Allow", "destination": map[string]any{"selector": "app == 'db'"}, "source": map[string]any{"selector": "app == 'api'"}}},
	})
	g := Normalize(gnp, "c").OrderedPolicy
	if g == nil || g.Tier != "security" || g.Order != nil || len(g.Types) != 1 || g.Types[0] != "Egress" || g.AppliedTo[0].SameNamespace || g.AppliedTo[0].NamespaceSelector == "" || g.AppliedTo[0].ServiceAccountSelector != "all()" {
		t.Fatalf("gnp %+v", g)
	}
	if e := g.Egress[0]; e.Peers[0].Selector != hashedSel(t, "app == 'db'") || e.Local.Selector != hashedSel(t, "app == 'api'") || e.Peers[0].SameNamespace {
		t.Fatalf("egress peer/local %+v", e)
	}
	host := obj("crd.projectcalico.org/v1", "GlobalNetworkPolicy", "", "h", map[string]any{"preDNAT": true, "ingress": []any{map[string]any{"action": "Deny"}}})
	if h := Normalize(host, "c").OrderedPolicy; !h.AppliedTo[0].NonPod {
		t.Fatalf("preDNAT %+v", h)
	}
	both := obj("crd.projectcalico.org/v1", "NetworkPolicy", "shop", "b", map[string]any{"ingress": []any{}, "egress": []any{}})
	if b := Normalize(both, "c").OrderedPolicy; len(b.Types) != 2 {
		t.Fatalf("default types %v", b.Types)
	}
	tierObj := obj("crd.projectcalico.org/v1", "Tier", "", "security", map[string]any{"order": int64(100), "defaultAction": "Pass"})
	if tr := Normalize(tierObj, "c").PolicyTier; tr == nil || tr.Engine != "calico" || *tr.Order != 100 || tr.DefaultAction != "Pass" {
		t.Fatalf("tier %+v", tr)
	}
}

func TestNormalizeAntreaPolicy(t *testing.T) {
	acnp := obj("crd.antrea.io/v1beta1", "ClusterNetworkPolicy", "", "acnp", map[string]any{
		"tier": "SecurityOps", "priority": float64(5),
		"appliedTo": []any{map[string]any{"podSelector": map[string]any{"matchLabels": map[string]any{"app": "api"}}, "namespaceSelector": map[string]any{"matchExpressions": []any{map[string]any{"key": "env", "operator": "In", "values": []any{"prod"}}}}}},
		"ingress": []any{
			map[string]any{"action": "Allow", "from": []any{map[string]any{"podSelector": map[string]any{"matchLabels": map[string]any{"app": "web"}}}, map[string]any{"namespaces": map[string]any{"match": "Self"}}},
				"ports":       []any{map[string]any{"protocol": "TCP", "port": int64(8080), "endPort": int64(8090)}, map[string]any{"port": "http"}},
				"l7Protocols": []any{map[string]any{"http": map[string]any{"method": "GET", "path": "/api/*"}}}},
			map[string]any{"action": "Reject", "from": []any{map[string]any{"ipBlock": map[string]any{"cidr": "10.0.0.0/8", "except": []any{"10.1.0.0/16"}}}, map[string]any{"group": "g"}, map[string]any{"nodeSelector": map[string]any{}}}},
			map[string]any{"action": "Pass", "from": []any{map[string]any{"serviceAccount": map[string]any{"name": "web", "namespace": "shop"}}}, "ports": []any{map[string]any{"port": int64(1), "sourcePort": int64(2)}}},
			map[string]any{"action": "Drop", "from": []any{}, "protocols": []any{map[string]any{"icmp": map[string]any{}}}, "appliedTo": []any{map[string]any{"podSelector": map[string]any{}}}},
			map[string]any{"action": "Drop", "from": []any{map[string]any{"namespaces": map[string]any{"sameLabels": []any{"team"}}}}},
		},
		"egress": []any{map[string]any{"action": "Drop", "toServices": []any{map[string]any{"name": "x"}}}},
	})
	o := Normalize(acnp, "c")
	p := o.OrderedPolicy
	if p == nil || p.Engine != "antrea" || p.Tier != "securityops" || *p.Order != 5 {
		t.Fatalf("%+v", p)
	}
	if a := p.AppliedTo[0]; a.Selector != hashedSel(t, "app == 'api'") || a.NamespaceSelector != hashedSel(t, "env in {'prod'}") || a.SameNamespace {
		t.Fatalf("appliedTo %+v", a)
	}
	r := p.Ingress
	if r[0].Action != "Allow" || r[0].Peers[0].SameNamespace || !r[0].Peers[1].SelfNamespace || r[0].Peers[1].Selector != "all()" {
		t.Fatalf("rule 0 peers %+v", r[0].Peers)
	}
	if ports := r[0].Ports; ports[0].Port != "8080" || ports[0].EndPort != 8090 || ports[1].Port != "http" || ports[1].Protocol != "TCP" {
		t.Fatalf("ports %+v", ports)
	}
	if len(r[0].L7) != 1 || r[0].L7[0] != "HTTP method=GET path=/api/*" {
		t.Fatalf("l7 %v", r[0].L7)
	}
	if peers := r[1].Peers; r[1].Action != "Reject" || peers[0].Nets[0] != "10.0.0.0/8" || peers[0].NotNets[0] != "10.1.0.0/16" || len(peers[1].Unsupported) != 1 || !peers[2].NonPod {
		t.Fatalf("rule 1 %+v", r[1])
	}
	if sa := r[2].Peers[0]; sa.ServiceAccounts[0] != "web" || sa.NamespaceSelector == "" || len(r[2].Unsupported) != 1 {
		t.Fatalf("rule 2 %+v", r[2])
	}
	if r[3].Protocol != "ICMP" || !r[3].Peers[0].NonPod || len(r[3].AppliedTo) != 1 {
		t.Fatalf("rule 3 %+v", r[3])
	}
	if len(r[4].Peers[0].Unsupported) != 1 {
		t.Fatalf("rule 4 %+v", r[4])
	}
	if len(p.Egress[0].Unsupported) != 1 {
		t.Fatalf("egress %+v", p.Egress)
	}
	annp := obj("crd.antrea.io/v1beta1", "NetworkPolicy", "shop", "annp", map[string]any{
		"priority":  int64(3),
		"appliedTo": []any{map[string]any{"podSelector": map[string]any{}}},
		"ingress":   []any{map[string]any{"action": "Allow", "from": []any{map[string]any{"podSelector": map[string]any{"matchLabels": map[string]any{"app": "web"}}}}}},
	})
	n := Normalize(annp, "c")
	if n.OrderedPolicy.Tier != "application" || !n.OrderedPolicy.AppliedTo[0].SameNamespace || !n.OrderedPolicy.Ingress[0].Peers[0].SameNamespace || n.NetPolPolicyTypes != nil {
		t.Fatalf("annp %+v", n.OrderedPolicy)
	}
	noPriority := obj("crd.antrea.io/v1beta1", "ClusterNetworkPolicy", "", "np", map[string]any{})
	if q := Normalize(noPriority, "c").OrderedPolicy; len(q.Unsupported) != 1 {
		t.Fatalf("missing priority %+v", q)
	}
	tr := Normalize(obj("crd.antrea.io/v1beta1", "Tier", "", "custom", map[string]any{"priority": int64(10)}), "c").PolicyTier
	if tr == nil || tr.Engine != "antrea" || *tr.Order != 10 {
		t.Fatalf("tier %+v", tr)
	}
}

func TestKubernetesNetworkPolicyStillNormalized(t *testing.T) {
	knp := obj("networking.k8s.io/v1", "NetworkPolicy", "shop", "k", map[string]any{"podSelector": map[string]any{"matchLabels": map[string]any{"app": "api"}}, "ingress": []any{map[string]any{}}})
	o := Normalize(knp, "c")
	if o.OrderedPolicy != nil || len(o.NetPolIngress) != 1 || o.Selector[domain.Hash("app")] != domain.Hash("api") {
		t.Fatalf("%+v", o)
	}
	for ref, want := range map[domain.ResourceRef]string{
		{APIVersion: "networking.k8s.io/v1", Kind: "NetworkPolicy"}: "kubernetes",
		{Kind: "NetworkPolicy"}: "kubernetes",
		{APIVersion: "crd.projectcalico.org/v1", Kind: "NetworkPolicy"}:     "calico",
		{APIVersion: "projectcalico.org/v3", Kind: "GlobalNetworkPolicy"}:   "calico",
		{APIVersion: "crd.antrea.io/v1beta1", Kind: "NetworkPolicy"}:        "antrea",
		{APIVersion: "crd.antrea.io/v1beta1", Kind: "ClusterNetworkPolicy"}: "antrea",
		{APIVersion: "cilium.io/v2", Kind: "CiliumNetworkPolicy"}:           "cilium",
		{APIVersion: "crd.antrea.io/v1beta1", Kind: "Tier"}:                 "",
	} {
		if got := domain.NetworkPolicyEngine(ref); got != want {
			t.Errorf("%+v: %q, want %q", ref, got, want)
		}
	}
}

func TestNormalizeCiliumL7AndPodIPs(t *testing.T) {
	cnp := obj("cilium.io/v2", "CiliumNetworkPolicy", "shop", "l7", map[string]any{
		"endpointSelector": map[string]any{"matchLabels": map[string]any{"app": "api"}},
		"ingress": []any{map[string]any{
			"toPorts": []any{
				map[string]any{"ports": []any{map[string]any{"port": "8080", "protocol": "TCP"}},
					"rules": map[string]any{"http": []any{map[string]any{"method": "GET", "path": "/api/.*", "headers": []any{"X-Token: secret"}}, map[string]any{}}}},
				map[string]any{"ports": []any{map[string]any{"port": "53", "protocol": "UDP"}}, "rules": map[string]any{"dns": []any{map[string]any{"matchPattern": "*.example.com"}}}},
				map[string]any{"ports": []any{map[string]any{"port": "9092"}}, "rules": map[string]any{"kafka": []any{map[string]any{"role": "consume", "topic": "orders"}}}},
				map[string]any{"ports": []any{map[string]any{"port": "443"}}, "serverNames": []any{"api.example.com"}},
				map[string]any{"ports": []any{map[string]any{"port": "9000"}}, "rules": map[string]any{"l7proto": "r2d2", "l7": []any{map[string]any{"cmd": "READ"}}}},
				map[string]any{"ports": []any{map[string]any{"port": "9100"}}},
			},
		}},
	})
	ports := Normalize(cnp, "c").NetPolIngress[0].Ports
	want := [][]string{
		{"HTTP method=GET path=/api/.* 1 header constraint(s)", "HTTP any request"},
		{"DNS pattern *.example.com"},
		{"Kafka role=consume topic=orders"},
		{"TLS SNI api.example.com"},
		{"r2d2 (1 rule(s))"},
		nil,
	}
	if len(ports) != len(want) {
		t.Fatalf("%+v", ports)
	}
	for i, w := range want {
		if strings.Join(ports[i].L7, "|") != strings.Join(w, "|") {
			t.Errorf("port %d: %q, want %q", i, ports[i].L7, w)
		}
	}
	raw, _ := json.Marshal(ports)
	if strings.Contains(string(raw), "secret") {
		t.Fatal("header value leaked")
	}
	pod := unstructured.Unstructured{Object: map[string]any{"apiVersion": "v1", "kind": "Pod", "metadata": map[string]any{"name": "p", "namespace": "shop"},
		"status": map[string]any{"podIP": "10.0.0.1", "podIPs": []any{map[string]any{"ip": "10.0.0.1"}, map[string]any{"ip": "fd00::1"}, map[string]any{"ip": "junk"}}}}}
	if ips := Normalize(pod, "c").PodIPs; len(ips) != 2 || ips[1] != "fd00::1" {
		t.Fatalf("pod IPs %v", ips)
	}
}

func TestCompleteForPolicyEngines(t *testing.T) {
	b := domain.Bundle{Coverage: []domain.Coverage{
		{Resource: CalicoNetworkPoliciesGVR.String(), Status: "complete"},
		{Resource: AntreaNetworkPoliciesGVR.String(), Status: "access-denied"},
		{Resource: Resources[15].String(), Status: "partial"},
	}}
	if Resources[15].Resource != "networkpolicies" {
		t.Fatalf("fixture expects networkpolicies at index 15, got %s", Resources[15].Resource)
	}
	if !Complete(b, "networkpolicies.crd.projectcalico.org") || Complete(b, "networkpolicies.crd.antrea.io") || Complete(b, "networkpolicies") || Complete(b, "tiers.crd.projectcalico.org") {
		t.Fatal("group-qualified completeness must not mix with networking.k8s.io")
	}
}

// TestCalicoAndAntreaPoliciesAreOptIn: their resources are requested only
// with the matching option, and a collected Calico policy triggers the
// enforcement detection.
func TestCalicoAndAntreaPoliciesAreOptIn(t *testing.T) {
	var mu sync.Mutex
	var paths []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		mu.Lock()
		paths = append(paths, r.URL.Path)
		mu.Unlock()
		switch {
		case strings.HasSuffix(r.URL.Path, "/crd.projectcalico.org/v1/namespaces/demo/networkpolicies"):
			fmt.Fprint(w, `{"apiVersion":"crd.projectcalico.org/v1","kind":"NetworkPolicyList","items":[
				{"apiVersion":"crd.projectcalico.org/v1","kind":"NetworkPolicy","metadata":{"name":"default.api","namespace":"demo","uid":"c-1"},"spec":{"selector":"app == 'api'","ingress":[{"action":"Deny"}]}}]}`)
		case strings.Contains(r.URL.Path, "/daemonsets/"):
			w.WriteHeader(http.StatusNotFound)
			fmt.Fprint(w, `{"kind":"Status","apiVersion":"v1","status":"Failure","reason":"NotFound","code":404}`)
		default:
			fmt.Fprint(w, `{"apiVersion":"v1","kind":"List","items":[]}`)
		}
	}))
	defer server.Close()
	client, err := dynamic.NewForConfig(&rest.Config{Host: server.URL})
	if err != nil {
		t.Fatal(err)
	}
	Collect(context.Background(), client, nil, "test", Options{Namespace: "demo", PageSize: 50, MaxObjects: 200})
	mu.Lock()
	before := paths
	paths = nil
	mu.Unlock()
	for _, p := range before {
		if strings.Contains(p, "projectcalico.org") || strings.Contains(p, "antrea.io") {
			t.Fatalf("default collection requested %s", p)
		}
	}
	b := Collect(context.Background(), client, nil, "test", Options{Namespace: "demo", PageSize: 50, MaxObjects: 200, CalicoPolicies: true, AntreaPolicies: true})
	mu.Lock()
	joined := strings.Join(paths, " ")
	mu.Unlock()
	for _, want := range []string{"/crd.projectcalico.org/v1/namespaces/demo/networkpolicies", "/crd.projectcalico.org/v1/globalnetworkpolicies", "/crd.projectcalico.org/v1/tiers",
		"/crd.antrea.io/v1beta1/namespaces/demo/networkpolicies", "/crd.antrea.io/v1beta1/clusternetworkpolicies", "/crd.antrea.io/v1beta1/tiers"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("%s not requested: %s", want, joined)
		}
	}
	found := false
	for _, e := range b.Evidence {
		if p := e.Observation.OrderedPolicy; p != nil && p.Engine == "calico" {
			found = true
		}
	}
	if !found || b.NetworkPolicyEnforcement == nil || !Complete(b, "tiers.crd.antrea.io") {
		t.Fatalf("calico policy %v enforcement %+v", found, b.NetworkPolicyEnforcement)
	}
}
