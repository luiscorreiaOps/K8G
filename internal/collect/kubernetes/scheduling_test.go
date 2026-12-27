package kubernetes

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/rest"
)

func TestNodeTolerableSkipsPreferNoScheduleAndRequiresTolerationForHardTaints(t *testing.T) {
	pod := &corev1.Pod{}
	node := &corev1.Node{Spec: corev1.NodeSpec{Taints: []corev1.Taint{{Key: "soft", Effect: corev1.TaintEffectPreferNoSchedule}}}}
	if !nodeTolerable(pod, node) {
		t.Fatal("PreferNoSchedule must never block scheduling by itself")
	}
	node.Spec.Taints = append(node.Spec.Taints, corev1.Taint{Key: "dedicated", Value: "gpu", Effect: corev1.TaintEffectNoSchedule})
	if nodeTolerable(pod, node) {
		t.Fatal("an untolerated NoSchedule taint must block")
	}
	pod.Spec.Tolerations = []corev1.Toleration{{Key: "dedicated", Operator: corev1.TolerationOpEqual, Value: "gpu", Effect: corev1.TaintEffectNoSchedule}}
	if !nodeTolerable(pod, node) {
		t.Fatal("a matching Equal toleration must tolerate the taint")
	}
}

func TestEvaluateNodeCandidateNodeAffinityAndCordon(t *testing.T) {
	pod := &corev1.Pod{Spec: corev1.PodSpec{NodeSelector: map[string]string{"disktype": "ssd"}}}
	ssd := &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "ssd-node", Labels: map[string]string{"disktype": "ssd"}}}
	hdd := &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "hdd-node", Labels: map[string]string{"disktype": "hdd"}}}
	cordoned := &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "cordoned-node", Labels: map[string]string{"disktype": "ssd"}}, Spec: corev1.NodeSpec{Unschedulable: true}}
	nodes := []corev1.Node{*ssd, *hdd, *cordoned}
	v := evaluateNodeCandidate(pod, ssd, nodes, nil, nil)
	if len(v.FailedPredicates) != 0 {
		t.Fatalf("expected ssd-node to satisfy every predicate, got %v", v.FailedPredicates)
	}
	v = evaluateNodeCandidate(pod, hdd, nodes, nil, nil)
	if !contains(v.FailedPredicates, domain.SchedulingPredicateNodeAffinity) {
		t.Fatalf("expected node-affinity failure on hdd-node, got %v", v.FailedPredicates)
	}
	v = evaluateNodeCandidate(pod, cordoned, nodes, nil, nil)
	if !contains(v.FailedPredicates, domain.SchedulingPredicateNodeCordoned) {
		t.Fatalf("expected node-cordoned failure, got %v", v.FailedPredicates)
	}
}

func contains(ss []string, s string) bool {
	for _, v := range ss {
		if v == s {
			return true
		}
	}
	return false
}

func TestPodAffinityRequiresColocationInSameTopologyDomain(t *testing.T) {
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "default", UID: "incoming"},
		Spec: corev1.PodSpec{Affinity: &corev1.Affinity{PodAffinity: &corev1.PodAffinity{
			RequiredDuringSchedulingIgnoredDuringExecution: []corev1.PodAffinityTerm{{
				TopologyKey:   "zone",
				LabelSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "x"}},
			}},
		}}},
	}
	z1 := &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "z1-node", Labels: map[string]string{"zone": "z1"}}}
	z2 := &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "z2-node", Labels: map[string]string{"zone": "z2"}}}
	nodes := []corev1.Node{*z1, *z2}
	existing := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: "default", UID: "existing", Labels: map[string]string{"app": "x"}}, Spec: corev1.PodSpec{NodeName: "z1-node"}}
	pods := []corev1.Pod{*existing}
	if !podAffinitySatisfied(pod, z1, nodes, pods, nil, false) {
		t.Fatal("z1 shares the matching Pod's domain and should satisfy pod affinity")
	}
	if podAffinitySatisfied(pod, z2, nodes, pods, nil, false) {
		t.Fatal("z2 does not share any matching Pod's domain and should fail pod affinity")
	}
}

func TestPodAntiAffinityAvoidsSharedDomain(t *testing.T) {
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "default", UID: "incoming"},
		Spec: corev1.PodSpec{Affinity: &corev1.Affinity{PodAntiAffinity: &corev1.PodAntiAffinity{
			RequiredDuringSchedulingIgnoredDuringExecution: []corev1.PodAffinityTerm{{
				TopologyKey:   "zone",
				LabelSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "x"}},
			}},
		}}},
	}
	z1 := &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "z1-node", Labels: map[string]string{"zone": "z1"}}}
	z2 := &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "z2-node", Labels: map[string]string{"zone": "z2"}}}
	nodes := []corev1.Node{*z1, *z2}
	existing := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: "default", UID: "existing", Labels: map[string]string{"app": "x"}}, Spec: corev1.PodSpec{NodeName: "z1-node"}}
	pods := []corev1.Pod{*existing}
	if podAffinitySatisfied(pod, z1, nodes, pods, nil, true) {
		t.Fatal("z1 shares the matching Pod's domain and should violate anti-affinity")
	}
	if !podAffinitySatisfied(pod, z2, nodes, pods, nil, true) {
		t.Fatal("z2 does not share any matching Pod's domain and should satisfy anti-affinity")
	}
}

// TestTopologySpreadMatchesUpstreamWorkedExample reproduces
// the TopologySpreadConstraint API doc example: zone1 has 2 matching
// Pods, zone2 has 2, zone3 has 1; MaxSkew=1 must allow only a zone3 Node.
func TestTopologySpreadMatchesUpstreamWorkedExample(t *testing.T) {
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "default", UID: "incoming", Labels: map[string]string{"app": "foo"}},
		Spec: corev1.PodSpec{TopologySpreadConstraints: []corev1.TopologySpreadConstraint{{
			MaxSkew:           1,
			TopologyKey:       "zone",
			WhenUnsatisfiable: corev1.DoNotSchedule,
			LabelSelector:     &metav1.LabelSelector{MatchLabels: map[string]string{"app": "foo"}},
		}}},
	}
	nodes := []corev1.Node{
		{ObjectMeta: metav1.ObjectMeta{Name: "n1", Labels: map[string]string{"zone": "zone1"}}},
		{ObjectMeta: metav1.ObjectMeta{Name: "n2", Labels: map[string]string{"zone": "zone1"}}},
		{ObjectMeta: metav1.ObjectMeta{Name: "n3", Labels: map[string]string{"zone": "zone2"}}},
		{ObjectMeta: metav1.ObjectMeta{Name: "n4", Labels: map[string]string{"zone": "zone2"}}},
		{ObjectMeta: metav1.ObjectMeta{Name: "n5", Labels: map[string]string{"zone": "zone3"}}},
	}
	mk := func(uid, node string) corev1.Pod {
		return corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: "default", UID: types.UID(uid), Labels: map[string]string{"app": "foo"}}, Spec: corev1.PodSpec{NodeName: node}}
	}
	pods := []corev1.Pod{mk("p1", "n1"), mk("p2", "n2"), mk("p3", "n3"), mk("p4", "n4"), mk("p5", "n5")}
	for _, n := range nodes {
		n := n
		got := topologySpreadSatisfied(pod, &n, nodes, pods, nil)
		want := n.Labels["zone"] == "zone3"
		if got != want {
			t.Fatalf("node %s (zone %s): got satisfied=%v, want %v", n.Name, n.Labels["zone"], got, want)
		}
	}
}

// schedulingTestServer is a fake API server routed by path suffix. Collect
// gets a nil *rest.Config, which disables discovery, so every built-in GVR is
// listed; unhandled paths return an empty List. A fake dynamic client would
// require every GVR to be pre-registered.
func schedulingTestServer(podObj, nodeObj map[string]any) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasSuffix(r.URL.Path, "/namespaces"):
			fmt.Fprint(w, `{"apiVersion":"v1","kind":"NamespaceList","items":[{"apiVersion":"v1","kind":"Namespace","metadata":{"name":"default"}}]}`)
		case strings.HasSuffix(r.URL.Path, "/nodes"):
			if nodeObj == nil {
				fmt.Fprint(w, `{"apiVersion":"v1","kind":"NodeList","items":[]}`)
				return
			}
			b, _ := json.Marshal(map[string]any{"apiVersion": "v1", "kind": "NodeList", "items": []any{nodeObj}})
			w.Write(b)
		case strings.HasSuffix(r.URL.Path, "/pods"):
			b, _ := json.Marshal(map[string]any{"apiVersion": "v1", "kind": "PodList", "items": []any{podObj}})
			w.Write(b)
		default:
			fmt.Fprint(w, `{"apiVersion":"v1","kind":"List","items":[]}`)
		}
	}))
}

func TestSimulateSchedulingEndToEndViaCollect(t *testing.T) {
	pod := map[string]any{
		"apiVersion": "v1", "kind": "Pod",
		"metadata": map[string]any{"namespace": "default", "name": "pending-pod", "uid": "pod-uid"},
		"spec":     map[string]any{"nodeSelector": map[string]any{"disktype": "ssd"}, "containers": []any{}},
		"status":   map[string]any{"phase": "Pending"},
	}
	node := map[string]any{
		"apiVersion": "v1", "kind": "Node",
		"metadata": map[string]any{"name": "n1", "labels": map[string]any{"disktype": "hdd"}},
	}
	server := schedulingTestServer(pod, node)
	defer server.Close()
	client, err := dynamic.NewForConfig(&rest.Config{Host: server.URL})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	o := Options{Namespace: "default", PageSize: 100, MaxObjects: 1000, SchedulingSimulation: true}
	b := Collect(ctx, client, nil, "test-cluster", o)
	var found bool
	for _, e := range b.Evidence {
		if e.Observation.Ref.Kind == "Pod" && e.Observation.Ref.Name == "pending-pod" {
			found = true
			if len(e.Observation.SchedulingCandidates) != 1 {
				t.Fatalf("expected exactly one candidate verdict (one Node in the cluster), got %d", len(e.Observation.SchedulingCandidates))
			}
			v := e.Observation.SchedulingCandidates[0]
			if v.Node != "n1" {
				t.Fatalf("expected verdict for node n1, got %s", v.Node)
			}
			if !contains(v.FailedPredicates, domain.SchedulingPredicateNodeAffinity) {
				t.Fatalf("expected node-affinity failure (nodeSelector disktype=ssd vs node's hdd), got %v", v.FailedPredicates)
			}
		}
	}
	if !found {
		t.Fatal("expected the pending Pod's own Evidence to carry schedulingCandidates")
	}
}

func TestSimulateSchedulingSkipsAlreadyScheduledPods(t *testing.T) {
	pod := map[string]any{
		"apiVersion": "v1", "kind": "Pod",
		"metadata": map[string]any{"namespace": "default", "name": "running-pod", "uid": "pod-uid"},
		"spec":     map[string]any{"nodeName": "n1", "containers": []any{}},
		"status":   map[string]any{"phase": "Running"},
	}
	server := schedulingTestServer(pod, nil)
	defer server.Close()
	client, err := dynamic.NewForConfig(&rest.Config{Host: server.URL})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	o := Options{Namespace: "default", PageSize: 100, MaxObjects: 1000, SchedulingSimulation: true}
	b := Collect(ctx, client, nil, "test-cluster", o)
	for _, e := range b.Evidence {
		if e.Observation.Ref.Kind == "Pod" && e.Observation.Ref.Name == "running-pod" {
			if e.Observation.SchedulingCandidates != nil {
				t.Fatalf("an already-scheduled Pod must never get schedulingCandidates, got %v", e.Observation.SchedulingCandidates)
			}
		}
	}
}

// TestSimulateSchedulingKeepsTheBundleValid guards the invariant that broke
// once: the simulation changes an Observation after evidence.New computed
// its ID, so without re-digesting, every bundle check (scan --export, the
// Evidence Vault, replay) rejects the whole bundle.
func TestSimulateSchedulingKeepsTheBundleValid(t *testing.T) {
	pod := map[string]any{
		"apiVersion": "v1", "kind": "Pod",
		"metadata": map[string]any{"namespace": "default", "name": "pending-pod", "uid": "pod-uid"},
		"spec":     map[string]any{"nodeSelector": map[string]any{"disktype": "ssd"}, "containers": []any{}},
		"status":   map[string]any{"phase": "Pending"},
	}
	node := map[string]any{
		"apiVersion": "v1", "kind": "Node",
		"metadata": map[string]any{"name": "n1", "labels": map[string]any{"disktype": "hdd"}},
	}
	server := schedulingTestServer(pod, node)
	defer server.Close()
	client, err := dynamic.NewForConfig(&rest.Config{Host: server.URL})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	o := Options{Namespace: "default", PageSize: 100, MaxObjects: 1000, SchedulingSimulation: true}
	b := Collect(ctx, client, nil, "test-cluster", o)
	if err := evidence.Validate(b); err != nil {
		t.Fatalf("a bundle collected with the scheduling simulation must still validate: %v", err)
	}
	var simulated int
	for _, e := range b.Evidence {
		if len(e.Observation.SchedulingCandidates) > 0 {
			simulated++
			if e.ID != evidence.Digest(e) {
				t.Errorf("%s: the Evidence ID does not match its content after the simulation", e.Observation.Ref.Name)
			}
		}
	}
	if simulated == 0 {
		t.Fatal("no Evidence carried scheduling verdicts, so the check would pass vacuously")
	}
}
