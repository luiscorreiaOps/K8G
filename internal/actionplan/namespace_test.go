package actionplan

import (
	"strings"
	"testing"

	"github.com/luiscorreiaOps/K8G/internal/evidence"
)

// TestBuildResolvesTargetOnlyInTheBundleNamespace: evidence about an object
// with the requested kind and name in another namespace is never drafted.
func TestBuildResolvesTargetOnlyInTheBundleNamespace(t *testing.T) {
	b, now := fixture(t)
	moved := false
	for i := range b.Evidence {
		e := &b.Evidence[i]
		if e.Observation.Ref.Kind == "Deployment" && e.Observation.Ref.Name == "checkout" {
			e.Observation.Ref.Namespace = "kube-system"
			e.ID = evidence.Digest(*e)
			moved = true
		}
	}
	if !moved {
		t.Fatal("fixture has no Deployment checkout")
	}
	for name, build := range map[string]func() (Plan, error){
		"scale-up": func() (Plan, error) { return Build(b, "Deployment", "checkout", 3, now) },
		"restart":  func() (Plan, error) { return BuildRestart(b, "Deployment", "checkout", now) },
	} {
		p, err := build()
		if err == nil {
			t.Fatalf("%s: drafted a plan for a target outside the bundle namespace: %+v", name, p.Target)
		}
		if p.Target.Namespace == "kube-system" {
			t.Fatalf("%s: plan targets kube-system", name)
		}
	}
}

// TestFindTargetIgnoresSameNameInOtherNamespace: a same-named object in
// another namespace neither matches nor makes the real target ambiguous.
func TestFindTargetIgnoresSameNameInOtherNamespace(t *testing.T) {
	b, _ := fixture(t)
	var copyIndex = -1
	for i, e := range b.Evidence {
		if e.Observation.Ref.Kind == "Deployment" && e.Observation.Ref.Name == "checkout" {
			copyIndex = i
		}
	}
	if copyIndex < 0 {
		t.Fatal("fixture has no Deployment checkout")
	}
	other := b.Evidence[copyIndex]
	other.Observation.Ref.Namespace = "kube-system"
	other.Observation.Ref.UID = "other-uid"
	other.ID = evidence.Digest(other)
	b.Evidence = append(b.Evidence, other)
	e, err := findTarget(b, "Deployment", "checkout")
	if err != nil {
		t.Fatal(err)
	}
	if e.Observation.Ref.Namespace != b.Namespace {
		t.Fatalf("resolved %s, want namespace %s", e.Observation.Ref.Key(), b.Namespace)
	}
	b.Namespace = "kube-system,other"
	if _, err := findTarget(b, "Deployment", "checkout"); err == nil || !strings.Contains(err.Error(), "one explicit namespace") {
		t.Fatalf("expected a multi-namespace bundle to be refused, got %v", err)
	}
}
