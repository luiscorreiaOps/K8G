package operator

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
	engine "github.com/luiscorreiaOps/K8G/internal/operator/v1alpha1"
	"github.com/luiscorreiaOps/K8G/internal/planner"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
)

// fakeInvestigationBundle holds a single observed Deployment, enough for
// target resolution to find one Observed node.
func fakeInvestigationBundle(namespace, name string) domain.Bundle {
	now := time.Now().UTC()
	ref := domain.ResourceRef{Cluster: "c", APIVersion: "apps/v1", Kind: "Deployment", Namespace: namespace, Name: name, UID: "uid", ResourceVersion: "1"}
	return domain.Bundle{
		SchemaVersion: domain.Version, Cluster: "c", Namespace: namespace, CollectedAt: now,
		Evidence: []domain.Evidence{evidence.New(domain.Observation{Ref: ref, Desired: 1, Available: 1}, now)},
		Coverage: []domain.Coverage{{Resource: "deployments", Namespace: namespace, Status: "complete"}},
	}
}

func TestInvestigationReconcileCompletesForAnObservedTarget(t *testing.T) {
	inv := &engine.Investigation{
		ObjectMeta: metav1.ObjectMeta{Namespace: "demo", Name: "inv", Generation: 1},
		Spec:       engine.InvestigationSpec{Target: engine.ResourceTarget{Namespace: "demo", Kind: "Deployment", Name: "api"}},
	}
	cl := fake.NewClientBuilder().WithScheme(newScheme(t)).WithObjects(inv).WithStatusSubresource(&engine.Investigation{}).Build()
	r := &InvestigationReconciler{Client: cl, DefaultCluster: "default", Collectors: map[string]func(context.Context) (domain.Bundle, error){
		"default": func(context.Context) (domain.Bundle, error) {
			return fakeInvestigationBundle("demo", "api"), nil
		},
	}}
	req := ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "demo", Name: "inv"}}

	if _, err := r.Reconcile(context.Background(), req); err != nil {
		t.Fatal(err)
	}
	var got engine.Investigation
	if err := cl.Get(context.Background(), req.NamespacedName, &got); err != nil {
		t.Fatal(err)
	}
	if got.Status.Phase != engine.InvestigationPhaseCompleted || got.Status.ObservedGeneration != 1 || got.Status.CompletedAt == nil {
		t.Fatalf("expected a completed investigation, got %+v", got.Status)
	}

	// Terminal for this Generation: a further reconcile must not run again,
	// checked via an unchanged ResourceVersion.
	rv := got.ResourceVersion
	if _, err := r.Reconcile(context.Background(), req); err != nil {
		t.Fatal(err)
	}
	var again engine.Investigation
	if err := cl.Get(context.Background(), req.NamespacedName, &again); err != nil {
		t.Fatal(err)
	}
	if again.ResourceVersion != rv {
		t.Fatalf("expected no further Status write once terminal, got %q -> %q", rv, again.ResourceVersion)
	}
}

func TestInvestigationReconcileFailsForAnUnobservedTarget(t *testing.T) {
	inv := &engine.Investigation{
		ObjectMeta: metav1.ObjectMeta{Namespace: "demo", Name: "inv", Generation: 1},
		Spec:       engine.InvestigationSpec{Target: engine.ResourceTarget{Namespace: "demo", Kind: "Deployment", Name: "missing"}},
	}
	cl := fake.NewClientBuilder().WithScheme(newScheme(t)).WithObjects(inv).WithStatusSubresource(&engine.Investigation{}).Build()
	r := &InvestigationReconciler{Client: cl, DefaultCluster: "default", Collectors: map[string]func(context.Context) (domain.Bundle, error){
		"default": func(context.Context) (domain.Bundle, error) {
			return fakeInvestigationBundle("demo", "api"), nil
		},
	}}
	req := ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "demo", Name: "inv"}}

	if _, err := r.Reconcile(context.Background(), req); err != nil {
		t.Fatal(err)
	}
	var got engine.Investigation
	if err := cl.Get(context.Background(), req.NamespacedName, &got); err != nil {
		t.Fatal(err)
	}
	if got.Status.Phase != engine.InvestigationPhaseFailed || got.Status.Message == "" {
		t.Fatalf("expected a failed investigation with a message, got %+v", got.Status)
	}
}

func TestInvestigationReconcileDispatchesToNonDefaultClusterRef(t *testing.T) {
	inv := &engine.Investigation{
		ObjectMeta: metav1.ObjectMeta{Namespace: "demo", Name: "inv", Generation: 1},
		Spec:       engine.InvestigationSpec{Target: engine.ResourceTarget{Namespace: "demo", Kind: "Deployment", Name: "api", ClusterRef: "staging"}},
	}
	cl := fake.NewClientBuilder().WithScheme(newScheme(t)).WithObjects(inv).WithStatusSubresource(&engine.Investigation{}).Build()
	var defaultCalls, stagingCalls int
	r := &InvestigationReconciler{Client: cl, DefaultCluster: "default", Collectors: map[string]func(context.Context) (domain.Bundle, error){
		"default": func(context.Context) (domain.Bundle, error) {
			defaultCalls++
			return domain.Bundle{}, nil
		},
		"staging": func(context.Context) (domain.Bundle, error) {
			stagingCalls++
			return fakeInvestigationBundle("demo", "api"), nil
		},
	}}
	req := ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "demo", Name: "inv"}}
	if _, err := r.Reconcile(context.Background(), req); err != nil {
		t.Fatal(err)
	}
	if stagingCalls != 1 || defaultCalls != 0 {
		t.Fatalf("expected exactly one call to the staging collector and none to default, got staging=%d default=%d", stagingCalls, defaultCalls)
	}
	var got engine.Investigation
	if err := cl.Get(context.Background(), req.NamespacedName, &got); err != nil {
		t.Fatal(err)
	}
	if got.Status.Phase != engine.InvestigationPhaseCompleted {
		t.Fatalf("expected a completed investigation, got %+v", got.Status)
	}
}

func TestInvestigationReconcileFailsForUnknownClusterRef(t *testing.T) {
	inv := &engine.Investigation{
		ObjectMeta: metav1.ObjectMeta{Namespace: "demo", Name: "inv", Generation: 1},
		Spec:       engine.InvestigationSpec{Target: engine.ResourceTarget{Namespace: "demo", Kind: "Deployment", Name: "api", ClusterRef: "nonexistent"}},
	}
	cl := fake.NewClientBuilder().WithScheme(newScheme(t)).WithObjects(inv).WithStatusSubresource(&engine.Investigation{}).Build()
	r := &InvestigationReconciler{Client: cl, DefaultCluster: "default", Collectors: map[string]func(context.Context) (domain.Bundle, error){
		"default": func(context.Context) (domain.Bundle, error) { return fakeInvestigationBundle("demo", "api"), nil },
	}}
	req := ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "demo", Name: "inv"}}
	if _, err := r.Reconcile(context.Background(), req); err != nil {
		t.Fatal(err)
	}
	var got engine.Investigation
	if err := cl.Get(context.Background(), req.NamespacedName, &got); err != nil {
		t.Fatal(err)
	}
	if got.Status.Phase != engine.InvestigationPhaseFailed || !strings.Contains(got.Status.Message, "unknown clusterRef") {
		t.Fatalf("expected a failed investigation reporting the unknown clusterRef, got %+v", got.Status)
	}
}

func TestInvestigationReconcileMissingObjectIsNotAnError(t *testing.T) {
	cl := fake.NewClientBuilder().WithScheme(newScheme(t)).Build()
	r := &InvestigationReconciler{Client: cl, DefaultCluster: "default", Collectors: map[string]func(context.Context) (domain.Bundle, error){
		"default": func(context.Context) (domain.Bundle, error) { return domain.Bundle{}, nil },
	}}
	req := ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "demo", Name: "missing"}}
	if _, err := r.Reconcile(context.Background(), req); err != nil {
		t.Fatal(err)
	}
}

type fakeProbe struct {
	lines []string
	err   error
	calls *int
}

func (p fakeProbe) Query(context.Context, string, int) ([]string, error) {
	*p.calls++
	return p.lines, p.err
}

func TestInvestigationReconcileRunsConfiguredTelemetryProbes(t *testing.T) {
	inv := &engine.Investigation{
		ObjectMeta: metav1.ObjectMeta{Namespace: "demo", Name: "inv", Generation: 1},
		Spec:       engine.InvestigationSpec{Target: engine.ResourceTarget{Namespace: "demo", Kind: "Deployment", Name: "api"}},
	}
	cl := fake.NewClientBuilder().WithScheme(newScheme(t)).WithObjects(inv).WithStatusSubresource(&engine.Investigation{}).Build()
	logsCalls, metricsCalls := 0, 0
	var probedTarget domain.ResourceRef
	r := &InvestigationReconciler{Client: cl, DefaultCluster: "default", Collectors: map[string]func(context.Context) (domain.Bundle, error){
		"default": func(context.Context) (domain.Bundle, error) { return fakeInvestigationBundle("demo", "api"), nil },
	}, Probes: func(_ context.Context, target domain.ResourceRef) []planner.NamedProbe {
		probedTarget = target
		return []planner.NamedProbe{
			{Name: "logs", Probe: fakeProbe{lines: []string{"OOMKilled", "restarting"}, calls: &logsCalls}, Query: "q", Limit: 10},
			{Name: "metrics", Probe: fakeProbe{err: errors.New("backend unreachable"), calls: &metricsCalls}, Query: "q"},
		}
	}}
	req := ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "demo", Name: "inv"}}
	if _, err := r.Reconcile(context.Background(), req); err != nil {
		t.Fatal(err)
	}
	var got engine.Investigation
	if err := cl.Get(context.Background(), req.NamespacedName, &got); err != nil {
		t.Fatal(err)
	}
	if got.Status.Phase != engine.InvestigationPhaseCompleted {
		t.Fatalf("a failing probe must not fail the investigation: %+v", got.Status)
	}
	if probedTarget.Kind != "Deployment" || probedTarget.Name != "api" || probedTarget.Namespace != "demo" {
		t.Fatalf("probes must be built for the resolved target, got %+v", probedTarget)
	}
	if logsCalls != 1 || metricsCalls != 1 {
		t.Fatalf("each probe runs once: logs=%d metrics=%d", logsCalls, metricsCalls)
	}
	byName := map[string]engine.ProbeSummary{}
	for _, p := range got.Status.Summary.ExternalProbes {
		byName[p.Probe] = p
	}
	if byName["logs"].Results != 2 || byName["logs"].Error != "" || byName["metrics"].Error == "" {
		t.Fatalf("status must summarize each probe: %+v", got.Status.Summary.ExternalProbes)
	}
	rv := got.ResourceVersion
	if _, err := r.Reconcile(context.Background(), req); err != nil {
		t.Fatal(err)
	}
	if err := cl.Get(context.Background(), req.NamespacedName, &got); err != nil || got.ResourceVersion != rv || logsCalls != 1 {
		t.Fatalf("a terminal investigation must not probe again: rv %s->%s calls=%d err=%v", rv, got.ResourceVersion, logsCalls, err)
	}
}

func TestInvestigationProbesOnlyQueryTheDefaultClusterTelemetry(t *testing.T) {
	for _, tc := range []struct {
		clusterRef string
		wantProbe  bool
	}{{"", true}, {"default", true}, {"edge", false}} {
		inv := &engine.Investigation{
			ObjectMeta: metav1.ObjectMeta{Namespace: "demo", Name: "inv", Generation: 1},
			Spec:       engine.InvestigationSpec{Target: engine.ResourceTarget{Namespace: "demo", Kind: "Deployment", Name: "api", ClusterRef: tc.clusterRef}},
		}
		cl := fake.NewClientBuilder().WithScheme(newScheme(t)).WithObjects(inv).WithStatusSubresource(&engine.Investigation{}).Build()
		collect := func(context.Context) (domain.Bundle, error) { return fakeInvestigationBundle("demo", "api"), nil }
		probed := false
		r := &InvestigationReconciler{Client: cl, DefaultCluster: "default",
			Collectors: map[string]func(context.Context) (domain.Bundle, error){"default": collect, "edge": collect},
			Probes: func(context.Context, domain.ResourceRef) []planner.NamedProbe {
				probed = true
				return nil
			}}
		req := ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "demo", Name: "inv"}}
		if _, err := r.Reconcile(context.Background(), req); err != nil {
			t.Fatal(err)
		}
		var got engine.Investigation
		if err := cl.Get(context.Background(), req.NamespacedName, &got); err != nil || got.Status.Phase != engine.InvestigationPhaseCompleted {
			t.Fatalf("clusterRef %q: %+v (%v)", tc.clusterRef, got.Status, err)
		}
		if probed != tc.wantProbe {
			t.Fatalf("clusterRef %q: probed=%v, want %v", tc.clusterRef, probed, tc.wantProbe)
		}
	}
}
