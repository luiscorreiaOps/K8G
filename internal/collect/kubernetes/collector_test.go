package kubernetes

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/rest"
)

func TestPaginationAndForbidden(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" {
			t.Error("mutation attempted")
		}
		w.Header().Set("Content-Type", "application/json")
		if strings.HasSuffix(r.URL.Path, "/services") {
			w.WriteHeader(403)
			fmt.Fprint(w, `{"kind":"Status","apiVersion":"v1","status":"Failure","reason":"Forbidden","code":403}`)
			return
		}
		if strings.HasSuffix(r.URL.Path, "/pods") {
			calls.Add(1)
			start := 0
			if r.URL.Query().Get("continue") == "next" {
				start = 50
			}
			n := 50
			token := "next"
			if start == 50 {
				n = 25
				token = ""
			}
			items := []any{}
			for i := start; i < start+n; i++ {
				items = append(items, map[string]any{"apiVersion": "v1", "kind": "Pod", "metadata": map[string]any{"namespace": "demo", "name": fmt.Sprintf("pod-%d", i), "uid": fmt.Sprintf("uid-%d", i)}, "status": map[string]any{"phase": "Running"}})
			}
			json.NewEncoder(w).Encode(map[string]any{"apiVersion": "v1", "kind": "PodList", "metadata": map[string]any{"continue": token}, "items": items})
			return
		}
		fmt.Fprint(w, `{"apiVersion":"v1","kind":"List","items":[]}`)
	}))
	defer server.Close()
	client, err := dynamic.NewForConfig(&rest.Config{Host: server.URL})
	if err != nil {
		t.Fatal(err)
	}
	b := Collect(context.Background(), client, nil, "test", Options{Namespace: "demo", PageSize: 50, MaxObjects: 200})
	if calls.Load() != 2 || len(b.Evidence) != 75 {
		t.Fatalf("calls=%d observations=%d", calls.Load(), len(b.Evidence))
	}
	if Complete(b, "services") {
		t.Fatal("forbidden reported complete")
	}
	if !Complete(b, "pods") {
		t.Fatal("pods incomplete")
	}
	b = Collect(context.Background(), client, nil, "test", Options{Namespace: "demo", PageSize: 50, MaxObjects: 51})
	if len(b.Evidence) != 51 || Complete(b, "pods") {
		t.Fatal("object budget not enforced")
	}
}
func TestRepeatedTokenAndCancellation(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"apiVersion":"v1","kind":"List","metadata":{"continue":"same"},"items":[]}`)
	}))
	defer server.Close()
	client, _ := dynamic.NewForConfig(&rest.Config{Host: server.URL})
	b := Collect(context.Background(), client, nil, "test", Options{Namespace: "demo", PageSize: 1, MaxObjects: 20})
	for _, c := range b.Coverage {
		pages := 2
		if c.Resource == eventsGVR.String() {
			pages = 4 // Warning pass, then Normal pass
		}
		if c.Reason != "repeated-pagination-token" || c.Pages != pages {
			t.Fatal(c)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	b = Collect(ctx, client, nil, "test", Options{Namespace: "demo", PageSize: 1, MaxObjects: 20})
	if len(b.Evidence) != 0 || Complete(b, "pods") {
		t.Fatal("ignored cancellation")
	}
}
func TestUnsafeKubeconfig(t *testing.T) {
	for _, extra := range []string{"    exec:\n      apiVersion: client.authentication.k8s.io/v1\n      command: /must-not-run\n", "    auth-provider:\n      name: anything\n"} {
		p := filepath.Join(t.TempDir(), "config")
		raw := "apiVersion: v1\nkind: Config\ncurrent-context: test\nclusters:\n- name: test\n  cluster:\n    server: https://localhost:6443\ncontexts:\n- name: test\n  context:\n    cluster: test\n    user: test\nusers:\n- name: test\n  user:\n" + extra
		if err := os.WriteFile(p, []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
		if _, _, _, err := Connect(Options{Kubeconfig: p, Timeout: time.Second}); err == nil {
			t.Fatal("accepted unsafe authentication")
		}
	}
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
func TestReadOnlyTransport(t *testing.T) {
	called := false
	guard := getOnly{roundTrip(func(r *http.Request) (*http.Response, error) {
		called = true
		return &http.Response{StatusCode: 200}, nil
	})}
	for _, method := range []string{"POST", "PATCH", "PUT", "DELETE"} {
		req, _ := http.NewRequest(method, "https://example.test", nil)
		if _, err := guard.RoundTrip(req); err == nil || called {
			t.Fatal("mutation escaped guard")
		}
	}
	req, _ := http.NewRequest("GET", "https://example.test", nil)
	if _, err := guard.RoundTrip(req); err != nil || !called {
		t.Fatal("read denied")
	}
}

func TestDiscoveryUsesGlobalDeadline(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(3 * time.Second):
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{}`)
	}))
	defer server.Close()
	cfg := &rest.Config{Host: server.URL, Timeout: 5 * time.Second}
	client, _ := dynamic.NewForConfig(cfg)
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	start := time.Now()
	b := Collect(ctx, client, cfg, "test", Options{Namespace: "demo", PageSize: 10, MaxObjects: 100})
	if time.Since(start) > time.Second {
		t.Fatal("discovery escaped shared deadline")
	}
	if len(b.Evidence) != 0 || Complete(b, "pods") {
		t.Fatal("missing observations reported complete")
	}
}

func TestResponseByteLimit(t *testing.T) {
	guard := getOnly{roundTrip(func(r *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, ContentLength: (16 << 20) + 1, Body: io.NopCloser(strings.NewReader("large"))}, nil
	})}
	req, _ := http.NewRequest("GET", "https://example.test", nil)
	if _, err := guard.RoundTrip(req); err == nil {
		t.Fatal("oversized declared body accepted")
	}
	body := boundedBody{ReadCloser: io.NopCloser(strings.NewReader("12345")), remaining: 4}
	if data, err := io.ReadAll(&body); err == nil || string(data) != "1234" {
		t.Fatal("streaming byte cap not enforced")
	}
	body = boundedBody{ReadCloser: io.NopCloser(strings.NewReader("123")), remaining: 4}
	if data, err := io.ReadAll(&body); err != nil || string(data) != "123" {
		t.Fatal("small body rejected")
	}
}

func TestClusterScopedResourceIgnoresNamespaceScope(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if strings.HasSuffix(r.URL.Path, "/nodes") {
			if strings.Contains(r.URL.Path, "/namespaces/") {
				t.Error("nodes must never be listed through a namespace path")
			}
			fmt.Fprint(w, `{"apiVersion":"v1","kind":"NodeList","items":[{"apiVersion":"v1","kind":"Node","metadata":{"name":"node-1","uid":"uid-node-1"},"status":{"conditions":[{"type":"Ready","status":"True"}]}}]}`)
			return
		}
		fmt.Fprint(w, `{"apiVersion":"v1","kind":"List","items":[]}`)
	}))
	defer server.Close()
	client, err := dynamic.NewForConfig(&rest.Config{Host: server.URL})
	if err != nil {
		t.Fatal(err)
	}
	b := Collect(context.Background(), client, nil, "test", Options{Namespace: "demo", PageSize: 50, MaxObjects: 200})
	if !Complete(b, "nodes") {
		t.Fatal("expected nodes coverage to be complete")
	}
	found := false
	for _, e := range b.Evidence {
		if e.Observation.Ref.Kind == "Node" && e.Observation.Ref.Name == "node-1" {
			found = true
			if e.Observation.Ref.Namespace != "" {
				t.Fatalf("expected a Node's namespace to be empty, got %q", e.Observation.Ref.Namespace)
			}
		}
	}
	if !found {
		t.Fatal("expected the cluster-scoped Node to be collected even though --namespace demo was requested")
	}
}

// TestCertManagerCertificatesAreOptIn: a missing CRD would mark coverage
// incomplete, so default collection must not request Certificates while
// opting in must request them and report their coverage.
func TestCertManagerCertificatesAreOptIn(t *testing.T) {
	var sawCertManagerRequest bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if strings.Contains(r.URL.Path, "cert-manager.io") {
			sawCertManagerRequest = true
			fmt.Fprint(w, `{"apiVersion":"cert-manager.io/v1","kind":"CertificateList","items":[]}`)
			return
		}
		fmt.Fprint(w, `{"apiVersion":"v1","kind":"List","items":[]}`)
	}))
	defer server.Close()
	client, err := dynamic.NewForConfig(&rest.Config{Host: server.URL})
	if err != nil {
		t.Fatal(err)
	}
	b := Collect(context.Background(), client, nil, "test", Options{Namespace: "demo", PageSize: 50, MaxObjects: 200})
	if sawCertManagerRequest {
		t.Fatal("default collection must never request cert-manager.io/v1 certificates")
	}
	for _, c := range b.Coverage {
		if strings.Contains(c.Resource, "cert-manager") {
			t.Fatalf("expected no cert-manager coverage entry by default, got %+v", c)
		}
	}

	sawCertManagerRequest = false
	b2 := Collect(context.Background(), client, nil, "test", Options{Namespace: "demo", PageSize: 50, MaxObjects: 200, CertManager: true})
	if !sawCertManagerRequest {
		t.Fatal("expected --include-cert-manager to actually request the resource")
	}
	if !Complete(b2, "certificates") {
		t.Fatal("expected certificates coverage to be complete when explicitly requested")
	}
}

// TestKumaMeshInsightIsOptIn: dataplaneinsights.kuma.io is requested only
// with KumaMeshInsight set.
func TestKumaMeshInsightIsOptIn(t *testing.T) {
	var sawKumaRequest bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if strings.Contains(r.URL.Path, "kuma.io") {
			sawKumaRequest = true
			fmt.Fprint(w, `{"apiVersion":"kuma.io/v1alpha1","kind":"DataplaneInsightList","items":[]}`)
			return
		}
		fmt.Fprint(w, `{"apiVersion":"v1","kind":"List","items":[]}`)
	}))
	defer server.Close()
	client, err := dynamic.NewForConfig(&rest.Config{Host: server.URL})
	if err != nil {
		t.Fatal(err)
	}
	b := Collect(context.Background(), client, nil, "test", Options{Namespace: "demo", PageSize: 50, MaxObjects: 200})
	if sawKumaRequest {
		t.Fatal("default collection must never request kuma.io dataplaneinsights")
	}
	for _, c := range b.Coverage {
		if strings.Contains(c.Resource, "kuma.io") {
			t.Fatalf("expected no Kuma coverage entry by default, got %+v", c)
		}
	}

	sawKumaRequest = false
	b2 := Collect(context.Background(), client, nil, "test", Options{Namespace: "demo", PageSize: 50, MaxObjects: 200, KumaMeshInsight: true})
	if !sawKumaRequest {
		t.Fatal("expected --include-kuma-mesh to actually request the resource")
	}
	if !Complete(b2, "dataplaneinsights") {
		t.Fatal("expected dataplaneinsights coverage to be complete when explicitly requested")
	}
}

// TestFluxCDIsOptInAndSurfacesControllerReadyCondition: Flux CRDs are
// requested only when opted in, and a Kustomization's Ready=False condition
// reaches the Observation through generic condition extraction.
func TestFluxCDIsOptInAndSurfacesControllerReadyCondition(t *testing.T) {
	var sawFluxRequest bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.Contains(r.URL.Path, "kustomize.toolkit.fluxcd.io"):
			sawFluxRequest = true
			fmt.Fprint(w, `{"apiVersion":"kustomize.toolkit.fluxcd.io/v1","kind":"KustomizationList","items":[
				{"apiVersion":"kustomize.toolkit.fluxcd.io/v1","kind":"Kustomization","metadata":{"name":"web","namespace":"demo","uid":"ks-1"},
				 "status":{"conditions":[{"type":"Ready","status":"False","reason":"BuildFailed"}]}}
			]}`)
		case strings.Contains(r.URL.Path, "helm.toolkit.fluxcd.io"):
			sawFluxRequest = true
			fmt.Fprint(w, `{"apiVersion":"helm.toolkit.fluxcd.io/v2","kind":"HelmReleaseList","items":[]}`)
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
	if sawFluxRequest {
		t.Fatal("default collection must never request Flux CD resources")
	}

	sawFluxRequest = false
	b2 := Collect(context.Background(), client, nil, "test", Options{Namespace: "demo", PageSize: 50, MaxObjects: 200, FluxCD: true})
	if !sawFluxRequest {
		t.Fatal("expected --include-fluxcd to actually request Kustomizations/HelmReleases")
	}
	if !Complete(b2, "kustomizations") || !Complete(b2, "helmreleases") {
		t.Fatal("expected Flux coverage to be complete when explicitly requested")
	}
	var found bool
	for _, e := range b2.Evidence {
		if e.Observation.Ref.Kind != "Kustomization" {
			continue
		}
		for _, c := range e.Observation.Conditions {
			if c.Type == "Ready" && c.Status == "False" && c.Reason == "BuildFailed" {
				found = true
			}
		}
	}
	if !found {
		t.Fatal("expected the Kustomization's real Ready=False/BuildFailed condition to survive collection")
	}
}

// realGatekeeperDiscoveryResponse and realGatekeeperListResponse are
// captured from Gatekeeper v3.17.1 with a K8sRequiredLabels Constraint
// "require-team-label" (enforcementAction "dryrun", matching Pods in "demo")
// after an audit of 5 unlabeled Pods. The discovery response, from
// /apis/constraints.gatekeeper.sh/v1beta1, includes a "/status" subresource
// without the list verb, which must be filtered out. The list response is
// from .../v1beta1/k8srequiredlabels.
const realGatekeeperDiscoveryResponse = `{"kind":"APIResourceList","apiVersion":"v1","groupVersion":"constraints.gatekeeper.sh/v1beta1","resources":[{"name":"k8srequiredlabels","singularName":"k8srequiredlabels","namespaced":false,"kind":"K8sRequiredLabels","verbs":["delete","deletecollection","get","list","patch","create","update","watch"],"categories":["constraint","constraints"],"storageVersionHash":"Q3wNdD5YNSc="},{"name":"k8srequiredlabels/status","singularName":"","namespaced":false,"kind":"K8sRequiredLabels","verbs":["get","patch","update"]}]}`
const realGatekeeperListResponse = `{"apiVersion":"constraints.gatekeeper.sh/v1beta1","items":[{"apiVersion":"constraints.gatekeeper.sh/v1beta1","kind":"K8sRequiredLabels","metadata":{"annotations":{"kubectl.kubernetes.io/last-applied-configuration":"{\"apiVersion\":\"constraints.gatekeeper.sh/v1beta1\",\"kind\":\"K8sRequiredLabels\",\"metadata\":{\"annotations\":{},\"name\":\"require-team-label\"},\"spec\":{\"enforcementAction\":\"dryrun\",\"match\":{\"kinds\":[{\"apiGroups\":[\"\"],\"kinds\":[\"Pod\"]}],\"namespaces\":[\"demo\"]},\"parameters\":{\"labels\":[\"team\"]}}}\n"},"creationTimestamp":"2026-12-13T04:08:18Z","generation":1,"managedFields":[{"apiVersion":"constraints.gatekeeper.sh/v1beta1","fieldsType":"FieldsV1","fieldsV1":{"f:metadata":{"f:annotations":{".":{},"f:kubectl.kubernetes.io/last-applied-configuration":{}}},"f:spec":{".":{},"f:enforcementAction":{},"f:match":{".":{},"f:kinds":{},"f:namespaces":{}},"f:parameters":{".":{},"f:labels":{}}}},"manager":"kubectl-client-side-apply","operation":"Update","time":"2026-12-13T04:08:18Z"},{"apiVersion":"constraints.gatekeeper.sh/v1beta1","fieldsType":"FieldsV1","fieldsV1":{"f:status":{".":{},"f:auditTimestamp":{},"f:byPod":{},"f:totalViolations":{},"f:violations":{}}},"manager":"gatekeeper","operation":"Update","subresource":"status","time":"2026-12-13T04:08:51Z"}],"name":"require-team-label","resourceVersion":"42981","uid":"6affc65e-e388-4904-b206-732cf868a924"},"spec":{"enforcementAction":"dryrun","match":{"kinds":[{"apiGroups":[""],"kinds":["Pod"]}],"namespaces":["demo"]},"parameters":{"labels":["team"]}},"status":{"auditTimestamp":"2026-12-13T04:08:51Z","byPod":[{"constraintUID":"6affc65e-e388-4904-b206-732cf868a924","enforced":true,"id":"gatekeeper-audit-6d4bc797fb-l2f28","observedGeneration":1,"operations":["audit","mutation-status","status"]},{"constraintUID":"6affc65e-e388-4904-b206-732cf868a924","enforced":true,"id":"gatekeeper-controller-manager-57467dbdfb-469l7","observedGeneration":1,"operations":["mutation-webhook","webhook"]},{"constraintUID":"6affc65e-e388-4904-b206-732cf868a924","enforced":true,"id":"gatekeeper-controller-manager-57467dbdfb-4txlw","observedGeneration":1,"operations":["mutation-webhook","webhook"]},{"constraintUID":"6affc65e-e388-4904-b206-732cf868a924","enforced":true,"id":"gatekeeper-controller-manager-57467dbdfb-7fcd9","observedGeneration":1,"operations":["mutation-webhook","webhook"]}],"totalViolations":5,"violations":[{"enforcementAction":"dryrun","group":"","kind":"Pod","message":"you must provide labels: {\"team\"}","name":"pending","namespace":"demo","version":"v1"},{"enforcementAction":"dryrun","group":"","kind":"Pod","message":"you must provide labels: {\"team\"}","name":"oom-test","namespace":"demo","version":"v1"},{"enforcementAction":"dryrun","group":"","kind":"Pod","message":"you must provide labels: {\"team\"}","name":"image-pull","namespace":"demo","version":"v1"},{"enforcementAction":"dryrun","group":"","kind":"Pod","message":"you must provide labels: {\"team\"}","name":"gk-violator","namespace":"demo","version":"v1"},{"enforcementAction":"dryrun","group":"","kind":"Pod","message":"you must provide labels: {\"team\"}","name":"checkout-6bfd994b7d-fmhdc","namespace":"demo","version":"v1"}]}}],"kind":"K8sRequiredLabelsList","metadata":{"continue":"","resourceVersion":"43040"}}`

// TestGatekeeperConstraintsAreOptInAndDynamicallyDiscovered serves the
// captured responses above to check that constraint Kinds are discovered and
// listed only when opted in.
func TestGatekeeperConstraintsAreOptInAndDynamicallyDiscovered(t *testing.T) {
	var sawGatekeeperDiscovery, sawGatekeeperList bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/apis/constraints.gatekeeper.sh/v1beta1":
			sawGatekeeperDiscovery = true
			fmt.Fprint(w, realGatekeeperDiscoveryResponse)
		case "/apis/constraints.gatekeeper.sh/v1beta1/k8srequiredlabels":
			sawGatekeeperList = true
			fmt.Fprint(w, realGatekeeperListResponse)
		default:
			fmt.Fprint(w, `{"kind":"APIResourceList","apiVersion":"v1","groupVersion":"irrelevant","resources":[],"items":[]}`)
		}
	}))
	defer server.Close()
	cfg := &rest.Config{Host: server.URL, Timeout: 5 * time.Second}
	client, err := dynamic.NewForConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	b := Collect(context.Background(), client, cfg, "test", Options{Namespace: "demo", PageSize: 50, MaxObjects: 200})
	if sawGatekeeperDiscovery || sawGatekeeperList {
		t.Fatal("default collection must never request Gatekeeper constraints")
	}
	for _, c := range b.Coverage {
		if strings.Contains(c.Resource, "constraints.gatekeeper.sh") {
			t.Fatalf("expected no gatekeeper coverage entry by default, got %+v", c)
		}
	}

	b2 := Collect(context.Background(), client, cfg, "test", Options{Namespace: "demo", PageSize: 50, MaxObjects: 200, GatekeeperConstraints: true})
	if !sawGatekeeperDiscovery || !sawGatekeeperList {
		t.Fatal("expected --include-gatekeeper-constraints to discover and list the dynamically-registered Kind")
	}
	if !Complete(b2, "k8srequiredlabels") {
		t.Fatal("expected the dynamically-discovered k8srequiredlabels coverage to be complete")
	}
	var found domain.Evidence
	for _, e := range b2.Evidence {
		if e.Observation.Ref.Kind == "K8sRequiredLabels" {
			found = e
		}
	}
	if found.ID == "" {
		t.Fatal("expected the real Constraint object itself to be collected as Evidence")
	}
	if len(found.Observation.GatekeeperViolations) != 5 {
		t.Fatalf("expected 5 real gatekeeper violations on the collected Constraint, got %d", len(found.Observation.GatekeeperViolations))
	}
	raw, err := json.Marshal(found)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "you must provide labels") {
		t.Fatalf("free-form violation message must never survive collection, got: %s", raw)
	}
}

// TestGatekeeperConstraintsWithNoRegisteredKindsIsCompleteNotUnavailable:
// Gatekeeper installed without ConstraintTemplates must report complete, so
// --require-complete does not fail.
func TestGatekeeperConstraintsWithNoRegisteredKindsIsCompleteNotUnavailable(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/apis/constraints.gatekeeper.sh/v1beta1" {
			fmt.Fprint(w, `{"kind":"APIResourceList","apiVersion":"v1","groupVersion":"constraints.gatekeeper.sh/v1beta1","resources":[]}`)
			return
		}
		fmt.Fprint(w, `{"kind":"APIResourceList","apiVersion":"v1","groupVersion":"irrelevant","resources":[],"items":[]}`)
	}))
	defer server.Close()
	cfg := &rest.Config{Host: server.URL, Timeout: 5 * time.Second}
	client, err := dynamic.NewForConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	b := Collect(context.Background(), client, cfg, "test", Options{Namespace: "demo", PageSize: 50, MaxObjects: 200, GatekeeperConstraints: true})
	var sawGroupCoverage bool
	for _, c := range b.Coverage {
		if strings.Contains(c.Resource, "constraints.gatekeeper.sh") {
			sawGroupCoverage = true
			if c.Status != "complete" || c.Reason != "no-constraint-kinds-registered" {
				t.Fatalf("expected complete/no-constraint-kinds-registered, got %+v", c)
			}
		}
	}
	if !sawGroupCoverage {
		t.Fatal("expected a coverage entry reporting the zero-Kinds-registered case")
	}
}

// TestCoreDNSInsightIsAttemptedOnlyWhenACoreDNSDeploymentWasFound: no
// Options flag gates the CoreDNS ConfigMap Get; it runs only when a
// Deployment named "coredns" was collected.
func TestCoreDNSInsightIsAttemptedOnlyWhenACoreDNSDeploymentWasFound(t *testing.T) {
	var sawConfigMapGet bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasSuffix(r.URL.Path, "/deployments"):
			fmt.Fprint(w, `{"apiVersion":"apps/v1","kind":"DeploymentList","items":[
				{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"coredns","namespace":"demo","uid":"dep-1"}}
			]}`)
		case strings.HasSuffix(r.URL.Path, "/configmaps/coredns"):
			sawConfigMapGet = true
			fmt.Fprint(w, `{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"coredns","namespace":"demo","uid":"cm-1"},
				"data":{"Corefile":".:53 {\n  forward . /etc/resolv.conf\n}"}}`)
		default:
			fmt.Fprint(w, `{"apiVersion":"v1","kind":"List","items":[]}`)
		}
	}))
	defer server.Close()
	client, err := dynamic.NewForConfig(&rest.Config{Host: server.URL})
	if err != nil {
		t.Fatal(err)
	}
	b := Collect(context.Background(), client, nil, "test", Options{Namespace: "demo", PageSize: 50, MaxObjects: 200})
	if !sawConfigMapGet {
		t.Fatal("expected the coredns ConfigMap to be fetched once a Deployment named coredns was found")
	}
	if !Complete(b, "configmaps") {
		t.Fatal("expected configmaps coverage to be complete")
	}
	var found bool
	for _, e := range b.Evidence {
		if e.Observation.Ref.Kind == "ConfigMap" && e.Observation.Ref.Name == "coredns" {
			found = true
			if len(e.Observation.CoreDNSForwardTargets) != 1 || e.Observation.CoreDNSForwardTargets[0] != "/etc/resolv.conf" {
				t.Fatalf("unexpected forward targets: %v", e.Observation.CoreDNSForwardTargets)
			}
		}
	}
	if !found {
		t.Fatal("expected a ConfigMap Evidence entry for coredns")
	}
}

func TestCoreDNSInsightIsANoOpWithoutACoreDNSDeployment(t *testing.T) {
	var sawConfigMapGet bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if strings.HasSuffix(r.URL.Path, "/configmaps/coredns") {
			sawConfigMapGet = true
		}
		fmt.Fprint(w, `{"apiVersion":"v1","kind":"List","items":[]}`)
	}))
	defer server.Close()
	client, err := dynamic.NewForConfig(&rest.Config{Host: server.URL})
	if err != nil {
		t.Fatal(err)
	}
	b := Collect(context.Background(), client, nil, "test", Options{Namespace: "demo", PageSize: 50, MaxObjects: 200})
	if sawConfigMapGet {
		t.Fatal("expected no coredns ConfigMap request when no Deployment named coredns was found")
	}
	for _, c := range b.Coverage {
		if c.Resource == CoreDNSConfigMapGVR.String() {
			t.Fatalf("expected no configmaps coverage entry at all, got %+v", c)
		}
	}
}

func TestCoreDNSInsightConfigMapNotFoundIsUnavailable(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasSuffix(r.URL.Path, "/deployments"):
			fmt.Fprint(w, `{"apiVersion":"apps/v1","kind":"DeploymentList","items":[
				{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"coredns","namespace":"demo","uid":"dep-1"}}
			]}`)
		case strings.HasSuffix(r.URL.Path, "/configmaps/coredns"):
			w.WriteHeader(404)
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
	b := Collect(context.Background(), client, nil, "test", Options{Namespace: "demo", PageSize: 50, MaxObjects: 200})
	var gotCoverage bool
	for _, c := range b.Coverage {
		if c.Resource == CoreDNSConfigMapGVR.String() {
			gotCoverage = true
			if c.Status != "unavailable" {
				t.Fatalf("expected unavailable status for a 404 coredns ConfigMap, got %+v", c)
			}
		}
	}
	if !gotCoverage {
		t.Fatal("expected a configmaps coverage entry")
	}
}

func TestCoreDNSInsightConfigMapForbiddenIsPartial(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasSuffix(r.URL.Path, "/deployments"):
			fmt.Fprint(w, `{"apiVersion":"apps/v1","kind":"DeploymentList","items":[
				{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"coredns","namespace":"demo","uid":"dep-1"}}
			]}`)
		case strings.HasSuffix(r.URL.Path, "/configmaps/coredns"):
			w.WriteHeader(403)
			fmt.Fprint(w, `{"kind":"Status","apiVersion":"v1","status":"Failure","reason":"Forbidden","code":403}`)
		default:
			fmt.Fprint(w, `{"apiVersion":"v1","kind":"List","items":[]}`)
		}
	}))
	defer server.Close()
	client, err := dynamic.NewForConfig(&rest.Config{Host: server.URL})
	if err != nil {
		t.Fatal(err)
	}
	b := Collect(context.Background(), client, nil, "test", Options{Namespace: "demo", PageSize: 50, MaxObjects: 200})
	if Complete(b, "configmaps") {
		t.Fatal("expected configmaps coverage to not be complete when forbidden")
	}
}

// TestAllNamespacesCoreDNSCoverageMatchesBundleScope: in an all-namespaces
// bundle, CoreDNS coverage must use the "*" scope (evidence.Validate rejects
// a "kube-system" entry) and must not be duplicated across namespaces.
func TestAllNamespacesCoreDNSCoverageMatchesBundleScope(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/apis/apps/v1/deployments":
			fmt.Fprint(w, `{"apiVersion":"apps/v1","kind":"DeploymentList","items":[
				{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"coredns","namespace":"kube-system","uid":"dep-1"}},
				{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"coredns","namespace":"dns-two","uid":"dep-2"}}
			]}`)
		case r.URL.Path == "/api/v1/namespaces/kube-system/configmaps/coredns":
			fmt.Fprint(w, `{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"coredns","namespace":"kube-system","uid":"cm-1"},
				"data":{"Corefile":".:53 {\n  forward . /etc/resolv.conf\n}"}}`)
		case r.URL.Path == "/api/v1/namespaces/dns-two/configmaps/coredns":
			w.WriteHeader(http.StatusForbidden)
			fmt.Fprint(w, `{"apiVersion":"v1","kind":"Status","status":"Failure","reason":"Forbidden","code":403}`)
		default:
			fmt.Fprint(w, `{"apiVersion":"v1","kind":"List","items":[]}`)
		}
	}))
	defer server.Close()
	client, err := dynamic.NewForConfig(&rest.Config{Host: server.URL})
	if err != nil {
		t.Fatal(err)
	}
	b := Collect(context.Background(), client, nil, "test", Options{AllNamespaces: true, PageSize: 50, MaxObjects: 200})
	var cm []domain.Coverage
	for _, c := range b.Coverage {
		if c.Resource == CoreDNSConfigMapGVR.String() {
			cm = append(cm, c)
		}
	}
	if len(cm) != 1 {
		t.Fatalf("want exactly one configmaps coverage entry, got %+v", cm)
	}
	if cm[0].Namespace != "*" || cm[0].Status != "partial" || cm[0].Objects != 1 {
		t.Fatalf("unexpected merged coverage: %+v", cm[0])
	}
	if err := evidence.Validate(b); err != nil {
		t.Fatalf("all-namespaces bundle with CoreDNS insight must validate: %v", err)
	}
}

func TestMergeScopedCoverage(t *testing.T) {
	if _, ok := mergeScopedCoverage(nil, "*"); ok {
		t.Fatal("no entries must yield no coverage")
	}
	got, _ := mergeScopedCoverage([]domain.Coverage{{Resource: "r", Namespace: "a", Status: "complete", Objects: 1}, {Resource: "r", Namespace: "b", Status: "complete", Objects: 1}}, "*")
	if got.Status != "complete" || got.Objects != 2 || got.Namespace != "*" {
		t.Fatalf("all-complete merge: %+v", got)
	}
	got, _ = mergeScopedCoverage([]domain.Coverage{{Resource: "r", Status: "unavailable", Reason: "resource-unavailable"}, {Resource: "r", Status: "unavailable", Reason: "resource-unavailable"}}, "ns")
	if got.Status != "unavailable" || got.Reason != "resource-unavailable" {
		t.Fatalf("same-status merge: %+v", got)
	}
	got, _ = mergeScopedCoverage([]domain.Coverage{{Resource: "r", Status: "unavailable"}, {Resource: "r", Status: "partial"}}, "ns")
	if got.Status != "partial" {
		t.Fatalf("mixed-status merge: %+v", got)
	}
}

// TestCollectZeroBudgetsUseDefaults: a caller that builds Options without
// PageSize/MaxObjects (as the operator does) must still collect objects,
// with a bounded page size on every list request.
func TestCollectZeroBudgetsUseDefaults(t *testing.T) {
	var limits []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		limits = append(limits, r.URL.Query().Get("limit"))
		if r.URL.Path == "/apis/apps/v1/namespaces/demo/deployments" {
			fmt.Fprint(w, `{"apiVersion":"apps/v1","kind":"DeploymentList","items":[{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"web","namespace":"demo","uid":"d1"}}]}`)
			return
		}
		fmt.Fprint(w, `{"apiVersion":"v1","kind":"List","items":[]}`)
	}))
	defer server.Close()
	client, err := dynamic.NewForConfig(&rest.Config{Host: server.URL})
	if err != nil {
		t.Fatal(err)
	}
	b := Collect(context.Background(), client, nil, "test", Options{Namespace: "demo"})
	found := false
	for _, e := range b.Evidence {
		if e.Observation.Ref.Kind == "Deployment" && e.Observation.Ref.Name == "web" {
			found = true
		}
	}
	if !found {
		t.Fatalf("zero-valued budgets must not stop collection; evidence=%d coverage=%+v", len(b.Evidence), b.Coverage)
	}
	for _, l := range limits {
		if l != strconv.FormatInt(DefaultPageSize, 10) {
			t.Fatalf("list request limit = %q, want %d", l, DefaultPageSize)
		}
	}
}

// TestCollectListsEventsLast: Events share the object and byte budget with
// everything else, and a busy namespace can hold thousands of them. They are
// listed after the cluster-scoped resources so a budget cut drops Events
// rather than the Nodes and volumes they describe.
func TestCollectListsEventsLast(t *testing.T) {
	events := `{"apiVersion":"v1","kind":"EventList","items":[`
	for i := range 5 {
		if i > 0 {
			events += ","
		}
		events += fmt.Sprintf(`{"apiVersion":"v1","kind":"Event","metadata":{"name":"e%d","namespace":"demo","uid":"e%d"},"reason":"BackOff","type":"Warning","involvedObject":{"kind":"Pod","name":"web","namespace":"demo"}}`, i, i)
	}
	events += `]}`
	var paths []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		paths = append(paths, r.URL.Path)
		switch r.URL.Path {
		case "/api/v1/namespaces/demo/events":
			fmt.Fprint(w, events)
		case "/api/v1/nodes":
			fmt.Fprint(w, `{"apiVersion":"v1","kind":"NodeList","items":[{"apiVersion":"v1","kind":"Node","metadata":{"name":"n1","uid":"n1"}}]}`)
		default:
			fmt.Fprint(w, `{"apiVersion":"v1","kind":"List","items":[]}`)
		}
	}))
	defer server.Close()
	client, err := dynamic.NewForConfig(&rest.Config{Host: server.URL})
	if err != nil {
		t.Fatal(err)
	}
	b := Collect(context.Background(), client, nil, "test", Options{Namespace: "demo", MaxObjects: 3})
	kinds := map[string]int{}
	for _, e := range b.Evidence {
		kinds[e.Observation.Ref.Kind]++
	}
	if kinds["Node"] != 1 || kinds["Event"] != 2 {
		t.Fatalf("want the Node and the 2 Events that fit the budget, got %v", kinds)
	}
	if last := paths[len(paths)-1]; last != "/api/v1/namespaces/demo/events" {
		t.Fatalf("Events must be the last list, got %s after %v", last, paths)
	}
	for _, c := range b.Coverage {
		switch c.Resource {
		case "/v1, Resource=nodes":
			if c.Status != "complete" {
				t.Fatalf("nodes coverage = %+v", c)
			}
		case "/v1, Resource=events":
			if c.Status != "partial" || c.Reason != "object-budget-exhausted" {
				t.Fatalf("events coverage = %+v", c)
			}
		}
	}
}

// TestCollectNamespaceList: each listed namespace is listed on its own
// path, objects another namespace returns are still rejected, and coverage
// is reported once per resource under the list scope.
func TestCollectNamespaceList(t *testing.T) {
	var paths []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		paths = append(paths, r.URL.Path)
		switch r.URL.Path {
		case "/apis/apps/v1/namespaces/team-a/deployments":
			fmt.Fprint(w, `{"apiVersion":"apps/v1","kind":"DeploymentList","items":[{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"a","namespace":"team-a","uid":"a"}}]}`)
		case "/apis/apps/v1/namespaces/team-b/deployments":
			// A misbehaving server answering with another namespace's object.
			fmt.Fprint(w, `{"apiVersion":"apps/v1","kind":"DeploymentList","items":[{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"b","namespace":"team-b","uid":"b"}},{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"x","namespace":"secret-team","uid":"x"}}]}`)
		default:
			fmt.Fprint(w, `{"apiVersion":"v1","kind":"List","items":[]}`)
		}
	}))
	defer server.Close()
	client, err := dynamic.NewForConfig(&rest.Config{Host: server.URL})
	if err != nil {
		t.Fatal(err)
	}
	b := Collect(context.Background(), client, nil, "test", Options{Namespace: "team-a, team-b,team-a"})
	if b.Namespace != "team-a,team-b" {
		t.Fatalf("scope = %q", b.Namespace)
	}
	names := map[string]bool{}
	for _, e := range b.Evidence {
		names[e.Observation.Ref.Namespace+"/"+e.Observation.Ref.Name] = true
	}
	if !names["team-a/a"] || !names["team-b/b"] || names["secret-team/x"] {
		t.Fatalf("evidence %v", names)
	}
	deployments := 0
	for _, c := range b.Coverage {
		if c.Namespace != "team-a,team-b" {
			t.Fatalf("coverage namespace %q", c.Namespace)
		}
		if c.Resource == "apps/v1, Resource=deployments" {
			deployments++
			if c.Status != "partial" || c.Reason != "cross-scope-object-rejected" || c.Objects != 2 {
				t.Fatalf("deployments coverage %+v", c)
			}
		}
	}
	if deployments != 1 {
		t.Fatalf("want one merged deployments entry, got %d", deployments)
	}
	if err := evidence.Validate(b); err != nil {
		t.Fatalf("a namespace-list bundle must validate: %v", err)
	}
}

// TestCollectClusterScopedBeforeNamespaced: a tight object budget is spent
// on the few cluster-scoped objects (Nodes) before a large namespaced list
// (Pods), and the cut list names the object budget as its reason.
func TestCollectClusterScopedBeforeNamespaced(t *testing.T) {
	pods := `{"apiVersion":"v1","kind":"PodList","items":[`
	for i := range 5 {
		if i > 0 {
			pods += ","
		}
		pods += fmt.Sprintf(`{"apiVersion":"v1","kind":"Pod","metadata":{"name":"p%d","namespace":"demo","uid":"p%d"}}`, i, i)
	}
	pods += `]}`
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/v1/namespaces/demo/pods":
			fmt.Fprint(w, pods)
		case "/api/v1/nodes":
			fmt.Fprint(w, `{"apiVersion":"v1","kind":"NodeList","items":[{"apiVersion":"v1","kind":"Node","metadata":{"name":"n1","uid":"n1"}},{"apiVersion":"v1","kind":"Node","metadata":{"name":"n2","uid":"n2"}}]}`)
		default:
			fmt.Fprint(w, `{"apiVersion":"v1","kind":"List","items":[]}`)
		}
	}))
	defer server.Close()
	client, err := dynamic.NewForConfig(&rest.Config{Host: server.URL})
	if err != nil {
		t.Fatal(err)
	}
	b := Collect(context.Background(), client, nil, "test", Options{Namespace: "demo", MaxObjects: 4})
	kinds := map[string]int{}
	for _, e := range b.Evidence {
		kinds[e.Observation.Ref.Kind]++
	}
	if kinds["Node"] != 2 || kinds["Pod"] != 2 {
		t.Fatalf("want both Nodes and the 2 Pods that fit, got %v", kinds)
	}
	for _, c := range b.Coverage {
		if c.Resource == "/v1, Resource=pods" && (c.Status != "partial" || c.Reason != "object-budget-exhausted") {
			t.Fatalf("pods coverage = %+v", c)
		}
		if c.Status != "complete" && c.Resource != "/v1, Resource=pods" && c.Reason != "object-budget-exhausted" {
			t.Fatalf("a list cut by the object budget must say so, got %+v", c)
		}
	}
}

// TestCollectDeadlineReason: lists that cannot start because the deadline
// passed say so, instead of a generic budget reason.
func TestCollectDeadlineReason(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"apiVersion":"v1","kind":"List","items":[]}`)
	}))
	defer server.Close()
	client, err := dynamic.NewForConfig(&rest.Config{Host: server.URL})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	b := Collect(ctx, client, nil, "test", Options{Namespace: "demo"})
	for _, c := range b.Coverage {
		if c.Status == "partial" && c.Reason != "collection-deadline-exceeded" {
			t.Fatalf("coverage %+v", c)
		}
	}
}

// TestCollectNamespaceListReadsEveryWarningFirst: with a namespace list,
// one namespace's Normal Events must not spend the shared budget before
// another namespace's Warning Events are read: every namespace's Warning
// pass runs before any Normal pass.
func TestCollectNamespaceListReadsEveryWarningFirst(t *testing.T) {
	list := func(ns, typ string, n int) string {
		items := ""
		for i := range n {
			if i > 0 {
				items += ","
			}
			items += fmt.Sprintf(`{"apiVersion":"v1","kind":"Event","metadata":{"name":"%s-%s-%d","namespace":"%s","uid":"%s-%s-%d"},"reason":"R","type":"%s","involvedObject":{"kind":"Pod","name":"web","namespace":"%s"}}`, ns, typ, i, ns, ns, typ, i, typ, ns)
		}
		return `{"apiVersion":"v1","kind":"EventList","items":[` + items + `]}`
	}
	var mu sync.Mutex
	var order []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		warning := r.URL.Query().Get("fieldSelector") == "type!=Normal"
		switch r.URL.Path {
		case "/api/v1/namespaces/team-a/events":
			mu.Lock()
			order = append(order, "team-a "+r.URL.Query().Get("fieldSelector"))
			mu.Unlock()
			if warning {
				fmt.Fprint(w, list("team-a", "Warning", 0))
			} else {
				fmt.Fprint(w, list("team-a", "Normal", 4))
			}
		case "/api/v1/namespaces/team-b/events":
			mu.Lock()
			order = append(order, "team-b "+r.URL.Query().Get("fieldSelector"))
			mu.Unlock()
			if warning {
				fmt.Fprint(w, list("team-b", "Warning", 2))
			} else {
				fmt.Fprint(w, list("team-b", "Normal", 0))
			}
		default:
			fmt.Fprint(w, `{"apiVersion":"v1","kind":"List","items":[]}`)
		}
	}))
	defer server.Close()
	client, err := dynamic.NewForConfig(&rest.Config{Host: server.URL})
	if err != nil {
		t.Fatal(err)
	}
	b := Collect(context.Background(), client, nil, "test", Options{Namespace: "team-a,team-b", MaxObjects: 3})
	warnings, normals := 0, 0
	for _, e := range b.Evidence {
		if e.Observation.Ref.Kind != "Event" {
			continue
		}
		if e.Observation.Ref.Namespace == "team-b" {
			warnings++
		} else {
			normals++
		}
	}
	if warnings != 2 || normals != 1 {
		t.Fatalf("want team-b's 2 Warning Events and 1 Normal Event in the budget of 3, got %d and %d (lists %v)", warnings, normals, order)
	}
	if len(order) < 3 || order[0] != "team-a type!=Normal" || order[1] != "team-b type!=Normal" || order[2] != "team-a type=Normal" {
		t.Fatalf("list order %v: want every Warning pass first", order)
	}
	found := false
	for _, c := range b.Coverage {
		if c.Resource == eventsGVR.String() {
			found = true
			if c.Namespace != "team-a,team-b" || c.Status != "partial" || c.Reason != domain.NormalEventsDroppedReason || c.Objects != 3 {
				t.Fatalf("events coverage %+v", c)
			}
		}
	}
	if !found {
		t.Fatal("no events coverage")
	}
	if err := evidence.Validate(b); err != nil {
		t.Fatalf("bundle must validate: %v", err)
	}
}
