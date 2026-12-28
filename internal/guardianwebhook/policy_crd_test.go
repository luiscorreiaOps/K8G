package guardianwebhook

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	guardianv1alpha1 "github.com/luiscorreiaOps/K8G/internal/operator/v1alpha1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
)

func crdScheme(t *testing.T) *runtime.Scheme {
	t.Helper()
	scheme := runtime.NewScheme()
	if err := guardianv1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	return scheme
}

func TestLoadPolicyFromCRDConvertsValidSpec(t *testing.T) {
	obj := &guardianv1alpha1.GuardianPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "default", Namespace: "k8g-system"},
		Spec: guardianv1alpha1.GuardianPolicySpec{
			Version: "crd-1",
			Rules: []guardianv1alpha1.RuleSpec{{
				Name:           "deny-exec",
				Resources:      []string{"pods/exec"},
				Operations:     []string{"CONNECT"},
				Subresources:   []string{"exec"},
				Users:          []string{"carol"},
				Groups:         []string{"system:masters"},
				DiffPredicates: []string{"scale-to-zero"},
				Reason:         "exec denied",
			}},
		},
	}
	cl := fake.NewClientBuilder().WithScheme(crdScheme(t)).WithObjects(obj).Build()
	p, err := LoadPolicyFromCRD(context.Background(), cl, "k8g-system", "default")
	if err != nil {
		t.Fatal(err)
	}
	if p.Version != "crd-1" || len(p.Rules) != 1 || p.Rules[0].Name != "deny-exec" {
		t.Fatalf("expected the CRD spec converted field for field, got %+v", p)
	}
	r := p.Rules[0]
	if len(r.Subresources) != 1 || r.Subresources[0] != "exec" {
		t.Fatalf("expected Subresources to survive CRD conversion, got %+v", r.Subresources)
	}
	if len(r.Users) != 1 || r.Users[0] != "carol" {
		t.Fatalf("expected Users to survive CRD conversion, got %+v", r.Users)
	}
	if len(r.Groups) != 1 || r.Groups[0] != "system:masters" {
		t.Fatalf("expected Groups to survive CRD conversion, got %+v", r.Groups)
	}
	if len(r.DiffPredicates) != 1 || r.DiffPredicates[0] != "scale-to-zero" {
		t.Fatalf("expected DiffPredicates to survive CRD conversion, got %+v", r.DiffPredicates)
	}
}

func TestLoadPolicyFromCRDRejectsInvalidSpec(t *testing.T) {
	obj := &guardianv1alpha1.GuardianPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "broken", Namespace: "k8g-system"},
		Spec:       guardianv1alpha1.GuardianPolicySpec{Rules: []guardianv1alpha1.RuleSpec{{Name: "", Resources: nil, Operations: nil, Reason: ""}}},
	}
	cl := fake.NewClientBuilder().WithScheme(crdScheme(t)).WithObjects(obj).Build()
	if _, err := LoadPolicyFromCRD(context.Background(), cl, "k8g-system", "broken"); err == nil {
		t.Fatal("expected an invalid rule spec to be rejected, same as LoadPolicy does for a file")
	}
}

func TestLoadPolicyFromCRDErrorsWhenObjectMissing(t *testing.T) {
	cl := fake.NewClientBuilder().WithScheme(crdScheme(t)).Build()
	if _, err := LoadPolicyFromCRD(context.Background(), cl, "k8g-system", "does-not-exist"); err == nil {
		t.Fatal("expected a missing GuardianPolicy object to error")
	}
}

func TestReadPolicyCRDKeepsLastGoodPolicyWhenCRDBreaks(t *testing.T) {
	scheme := crdScheme(t)
	good := &guardianv1alpha1.GuardianPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "default", Namespace: "k8g-system"},
		Spec: guardianv1alpha1.GuardianPolicySpec{
			Version: "crd-1",
			Rules:   []guardianv1alpha1.RuleSpec{{Name: "deny-all-secrets-delete", Resources: []string{"secrets"}, Operations: []string{"DELETE"}, Reason: "secrets may not be deleted"}},
		},
	}
	cl := fake.NewClientBuilder().WithScheme(scheme).WithObjects(good).Build()
	h := &Handler{PolicyCRDClient: cl, PolicyCRDNamespace: "k8g-system", PolicyCRDName: "default"}

	loaded := h.readPolicy(context.Background())
	if loaded.Version != "crd-1" || len(loaded.Rules) != 1 {
		t.Fatalf("expected the real CRD policy to load, got %+v", loaded)
	}
	h.mu.Lock()
	failingAfterGoodLoad := h.policyFailing
	h.mu.Unlock()
	if failingAfterGoodLoad {
		t.Fatal("expected no failure recorded after a successful load")
	}

	// An invalid spec applied directly must be rejected by
	// LoadPolicyFromCRD's own validation.
	var broken guardianv1alpha1.GuardianPolicy
	if err := cl.Get(context.Background(), client.ObjectKey{Namespace: "k8g-system", Name: "default"}, &broken); err != nil {
		t.Fatal(err)
	}
	broken.Spec.Rules = []guardianv1alpha1.RuleSpec{{Name: "", Resources: nil, Operations: nil, Reason: ""}}
	if err := cl.Update(context.Background(), &broken); err != nil {
		t.Fatal(err)
	}

	stale := h.readPolicy(context.Background())
	if stale.Version != "crd-1" || len(stale.Rules) != 1 {
		t.Fatalf("expected the LAST KNOWN-GOOD CRD policy to still be enforced, not DefaultPolicy, got %+v", stale)
	}
	h.mu.Lock()
	failingAfterBreak := h.policyFailing
	h.mu.Unlock()
	if !failingAfterBreak {
		t.Fatal("expected the broken read to be recorded as failing")
	}

	broken.Spec = guardianv1alpha1.GuardianPolicySpec{Version: "crd-2", Rules: nil}
	if err := cl.Update(context.Background(), &broken); err != nil {
		t.Fatal(err)
	}
	recovered := h.readPolicy(context.Background())
	if recovered.Version != "crd-2" {
		t.Fatalf("expected recovery to serve the fixed object's real content, got %+v", recovered)
	}
}

func TestReadPolicyCRDFallsBackToDefaultWhenNeverLoadedSuccessfully(t *testing.T) {
	cl := fake.NewClientBuilder().WithScheme(crdScheme(t)).Build()
	h := &Handler{PolicyCRDClient: cl, PolicyCRDNamespace: "k8g-system", PolicyCRDName: "does-not-exist"}
	p := h.readPolicy(context.Background())
	if p.Version != "built-in-default" || len(p.Rules) != 2 {
		t.Fatalf("expected DefaultPolicy when nothing ever loaded successfully, got %+v", p)
	}
	h.mu.Lock()
	failing := h.policyFailing
	h.mu.Unlock()
	if !failing {
		t.Fatal("expected the failed read to be recorded")
	}
}

// countingReader counts GuardianPolicy GETs reaching the API server.
type countingReader struct {
	PolicyCRDReader
	gets int
}

func (c *countingReader) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	c.gets++
	return c.PolicyCRDReader.Get(ctx, key, obj, opts...)
}

func TestPolicyRefreshBoundsAPIReads(t *testing.T) {
	good := &guardianv1alpha1.GuardianPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "default", Namespace: "k8g-system"},
		Spec: guardianv1alpha1.GuardianPolicySpec{
			Version: "crd-1",
			Rules:   []guardianv1alpha1.RuleSpec{{Name: "deny-secrets-delete", Resources: []string{"secrets"}, Operations: []string{"DELETE"}, Reason: "no"}},
		},
	}
	reader := &countingReader{PolicyCRDReader: fake.NewClientBuilder().WithScheme(crdScheme(t)).WithObjects(good).Build()}
	h := &Handler{PolicyCRDClient: reader, PolicyCRDNamespace: "k8g-system", PolicyCRDName: "default", PolicyRefresh: time.Hour}
	srv := httptest.NewServer(h)
	defer srv.Close()
	for i := 0; i < 50; i++ {
		resp, err := http.Get(srv.URL + "/status")
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if p := h.readPolicy(context.Background()); p.Version != "crd-1" {
			t.Fatalf("cached policy lost: %+v", p)
		}
	}
	if reader.gets != 1 {
		t.Fatalf("100 status/admission reads within the refresh interval: want 1 API GET, got %d", reader.gets)
	}
	h.mu.Lock()
	h.lastAttempt = time.Now().Add(-2 * time.Hour)
	h.mu.Unlock()
	h.readPolicy(context.Background())
	if reader.gets != 2 {
		t.Fatalf("an expired interval must read again, got %d GETs", reader.gets)
	}
}

func TestReadyzFailsUntilTheConfiguredPolicyLoads(t *testing.T) {
	cl := fake.NewClientBuilder().WithScheme(crdScheme(t)).Build()
	h := &Handler{PolicyCRDClient: cl, PolicyCRDNamespace: "k8g-system", PolicyCRDName: "default"}
	srv := httptest.NewServer(h)
	defer srv.Close()
	get := func() int {
		resp, err := http.Get(srv.URL + "/readyz")
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	if code := get(); code != http.StatusServiceUnavailable {
		t.Fatalf("missing GuardianPolicy: want 503, got %d", code)
	}
	// Unready, but alive: a policy that does not load must not make the
	// kubelet restart the Pod in a loop.
	if resp, err := http.Get(srv.URL + "/livez"); err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("livez with no policy loaded: %v %v", resp, err)
	} else {
		resp.Body.Close()
	}
	good := &guardianv1alpha1.GuardianPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "default", Namespace: "k8g-system"},
		Spec:       guardianv1alpha1.GuardianPolicySpec{Version: "crd-1", Rules: []guardianv1alpha1.RuleSpec{{Name: "r", Resources: []string{"secrets"}, Operations: []string{"DELETE"}, Reason: "no"}}},
	}
	if err := cl.Create(context.Background(), good); err != nil {
		t.Fatal(err)
	}
	if code := get(); code != http.StatusOK {
		t.Fatalf("loaded policy: want 200, got %d", code)
	}
	if code := func() int {
		d := httptest.NewServer(&Handler{})
		defer d.Close()
		resp, err := http.Get(d.URL + "/readyz")
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}(); code != http.StatusOK {
		t.Fatalf("built-in default policy must always be ready, got %d", code)
	}
}
