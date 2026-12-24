package correlate

import (
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/analyzers"
	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/sre/correlate/fixture"
)

func TestRelatedPicksWhatTheFailingPodsTouch(t *testing.T) {
	b := fixture.Shop(fixture.Options{DependencyDown: true})
	r := analyzers.Analyze(b)
	s, err := Select(b, r, Query{Owner: "shop/Deployment/checkout", Status: "failing"})
	if err != nil || s.Total != 50 {
		t.Fatalf("%v %d", err, s.Total)
	}
	cands := Related(b, r, s)
	want := []string{"Node/node-3", "ConfigMap/" + fixture.ConfigMap, "PersistentVolumeClaim/" + fixture.PVC, "Secret/" + fixture.Secret, "Service/checkout", "Service/payments"}
	if len(cands) != len(want) {
		t.Fatalf("candidates %+v", cands)
	}
	for i, c := range cands {
		if c.Ref.Kind+"/"+c.Ref.Name != want[i] {
			t.Fatalf("candidate %d: %+v, want %s", i, c, want[i])
		}
	}
	if cands[0].Members != 50 || cands[5].Why != WhyNoEndpoint || cands[5].Members != 0 {
		t.Fatalf("counts: %+v", cands)
	}
	refs := make([]domain.ResourceRef, len(cands))
	for i, c := range cands {
		refs[i] = c.Ref
	}
	cs, err := CorrelateEach(b, r, s, append(refs, domain.ResourceRef{Kind: "Node", Name: "a"}, domain.ResourceRef{Kind: "Node", Name: "b"}, domain.ResourceRef{Kind: "Node", Name: "c"}), DefaultWindow)
	if err != nil || len(cs) != MaxRelated {
		t.Fatalf("correlate each: %v %d", err, len(cs))
	}
	if cs[1].With.Name != fixture.ConfigMap || len(cs[1].Relations) != 2 {
		t.Fatalf("configmap: %+v", cs[1])
	}
	if _, err := CorrelateEach(b, r, s, refs, time.Second); err == nil {
		t.Fatal("a window under a minute was accepted")
	}
	if _, err := CorrelateEach(b, r, Selection{}, refs, DefaultWindow); err != ErrEmpty {
		t.Fatalf("empty: %v", err)
	}
}

func TestWorkloadAndCanonicalKind(t *testing.T) {
	b := fixture.Shop(fixture.Options{Pods: 10, Failing: 2})
	for _, tc := range []struct {
		ref  domain.ResourceRef
		want string
		ok   bool
	}{
		{domain.ResourceRef{Kind: "Pod", Namespace: "shop", Name: "checkout-7d9-00001"}, "Deployment/checkout", true},
		{domain.ResourceRef{Kind: "pod", Name: "checkout-7d9-00001"}, "Deployment/checkout", true},
		{domain.ResourceRef{Kind: "ReplicaSet", Namespace: "shop", Name: fixture.ReplicaSet}, "Deployment/checkout", true},
		{domain.ResourceRef{Kind: "Deployment", Namespace: "shop", Name: "db"}, "Deployment/db", true},
		{domain.ResourceRef{Kind: "Node", Name: "node-1"}, "Node/node-1", true},
		{domain.ResourceRef{Kind: "Deployment", Namespace: "shop", Name: "nope"}, "", false},
	} {
		ref := tc.ref
		if k, ok := CanonicalKind(ref.Kind); ok {
			ref.Kind = k
		}
		got, ok := Workload(b, ref)
		if ok != tc.ok || (ok && got.Kind+"/"+got.Name != tc.want) {
			t.Errorf("%+v: %+v %v", tc.ref, got, ok)
		}
	}
	for in, want := range map[string]string{"deploy": "Deployment", "PODS": "Pod", "configmaps": "ConfigMap", "Node": "Node", "netpol": "NetworkPolicy"} {
		if got, ok := CanonicalKind(in); !ok || got != want {
			t.Errorf("%s: %s %v", in, got, ok)
		}
	}
	if _, ok := CanonicalKind("apps"); ok {
		t.Fatal("apps is not a kind")
	}
}
