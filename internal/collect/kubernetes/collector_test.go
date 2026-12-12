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
	"strings"
	"sync/atomic"
	"testing"
	"time"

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
		if c.Reason != "repeated-pagination-token" || c.Pages != 2 {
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

// TestCertManagerCertificatesAreOptIn reproduces a real regression: adding
// cert-manager.io/v1 Certificates to Resources unconditionally made every
// scan of a cluster WITHOUT cert-manager installed report partial
// coverage (the CRD not existing surfaces as "unavailable"/"not-discovered",
// which counts against overall completeness the same as any other
// incomplete resource). Confirms the opt-in fix: default collection never
// even attempts it (so an absent CRD can never affect completeness), and
// explicitly opting in does attempt it and reports its own coverage.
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

// TestFluxCDIsOptInAndSurfacesControllerReadyCondition confirms the same
// opt-in-only-when-requested discipline as TestCertManagerCertificatesAreOptIn
// for Flux's own Kustomization/HelmRelease CRDs, and that a Kustomization's
// real Ready=False condition flows through Normalize's existing generic
// status.conditions extraction into the collected Observation -- the real,
// controller-reported signal domain.GitOpsManagedFromHashedLabels
// deliberately cannot provide on its own (see KustomizationsGVR's own doc
// comment).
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
