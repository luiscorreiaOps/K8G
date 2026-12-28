package operator

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/actionplan"
	"github.com/luiscorreiaOps/K8G/internal/remediation"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apiresource "k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/tools/clientcmd"
	clientcmdapi "k8s.io/client-go/tools/clientcmd/api"
)

func namePodsDeployment(selector *metav1.LabelSelector) *appsv1.Deployment {
	one := int32(1)
	return &appsv1.Deployment{
		TypeMeta:   metav1.TypeMeta{Kind: "Deployment", APIVersion: "apps/v1"},
		ObjectMeta: metav1.ObjectMeta{Name: "web", Namespace: "demo", UID: "dep-uid", ResourceVersion: "7", Generation: 1},
		Spec: appsv1.DeploymentSpec{Replicas: &one, Selector: selector, Template: corev1.PodTemplateSpec{
			ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{"app": "web"}},
			Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "app", Image: "app:1", Resources: corev1.ResourceRequirements{
				Requests: corev1.ResourceList{corev1.ResourceMemory: apiresource.MustParse("32Mi")},
				Limits:   corev1.ResourceList{corev1.ResourceMemory: apiresource.MustParse("32Mi")},
			}}}},
		}},
		Status: appsv1.DeploymentStatus{ObservedGeneration: 1},
	}
}

// fakeAPI serves dep at its GET path over TLS and records every request
// path, and writes private executor and verifier kubeconfigs (distinct
// identities, as ConnectRemote requires) that trust it.
func fakeAPI(t *testing.T, dep *appsv1.Deployment) (executor, verifier string, paths func() []string) {
	t.Helper()
	var mu sync.Mutex
	var seen []string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, r.Method+" "+r.URL.Path)
		mu.Unlock()
		if r.Method == http.MethodGet && r.URL.Path == "/apis/apps/v1/namespaces/demo/deployments/web" {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(dep)
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(srv.Close)
	write := func(name string) string {
		cfg := clientcmdapi.NewConfig()
		cfg.Clusters["kind-k8g-lab"] = &clientcmdapi.Cluster{Server: srv.URL, CertificateAuthorityData: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})}
		cfg.AuthInfos[name] = &clientcmdapi.AuthInfo{Token: "fake-" + name}
		cfg.Contexts["kind-k8g-lab"] = &clientcmdapi.Context{Cluster: "kind-k8g-lab", AuthInfo: name}
		cfg.CurrentContext = "kind-k8g-lab"
		raw, err := clientcmd.Write(*cfg)
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(t.TempDir(), name)
		if err := os.WriteFile(path, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	executor, verifier = write("executor"), write("verifier")
	return executor, verifier, func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), seen...)
	}
}

// TestAnOperatorMemoryBumpNamesItsPods pins that a RemediationPlan's
// memory bump gets the live selector of its target's Pods, read with
// the target's GET alone, as 'lab-remediate auto-run' gives it; and that
// a target selecting with expressions keeps the plan as drafted.
func TestAnOperatorMemoryBumpNamesItsPods(t *testing.T) {
	ctx := context.Background()
	plain := &metav1.LabelSelector{MatchLabels: map[string]string{"app": "web"}}
	withExpr := &metav1.LabelSelector{MatchLabels: map[string]string{"app": "web"}, MatchExpressions: []metav1.LabelSelectorRequirement{{Key: "tier", Operator: metav1.LabelSelectorOpExists}}}
	for name, tc := range map[string]struct {
		selector *metav1.LabelSelector
		want     string
	}{"plain selector": {plain, "app=web"}, "selector with expressions": {withExpr, ""}} {
		t.Run(name, func(t *testing.T) {
			dep := namePodsDeployment(tc.selector)
			executor, verifier, paths := fakeAPI(t, dep)
			now := time.Now().UTC()
			bundle, err := remediation.BundleForTarget(dep, "Deployment", "lab", "demo", now)
			if err != nil {
				t.Fatal(err)
			}
			plan, err := actionplan.BuildBumpMemoryLimit(bundle, "Deployment", "web", "app", now)
			if err != nil {
				t.Fatal(err)
			}
			cluster := &ClusterRemediation{ExecutorFile: executor, VerifierFile: verifier, KubeContext: "kind-k8g-lab"}
			named, err := namePods(ctx, cluster, remediation.Policy{Node: "node-1"}, plan, now)
			if err != nil {
				t.Fatal(err)
			}
			if named.PodSelector != tc.want {
				t.Fatalf("PodSelector %q, want %q", named.PodSelector, tc.want)
			}
			if tc.want != "" && actionplan.Digest(named) == actionplan.Digest(plan) {
				t.Fatal("the plan's digest does not cover its Pod selector")
			}
			if len(paths()) == 0 {
				t.Fatal("namePods did not read the live target")
			}
			for _, p := range paths() {
				if p != "GET /apis/apps/v1/namespaces/demo/deployments/web" {
					t.Fatalf("namePods sent %s; only the target's GET is needed", p)
				}
			}
		})
	}
}
