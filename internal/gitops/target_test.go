package gitops

import (
	"testing"

	"github.com/luiscorreiaOps/K8G/internal/domain"
)

func TestFindDeploymentReturnsNamespaceReplicasAndLabels(t *testing.T) {
	b := domain.Bundle{Evidence: []domain.Evidence{
		{Observation: domain.Observation{Ref: domain.ResourceRef{Kind: "Deployment", Name: "checkout", Namespace: "demo"}, Desired: 1, Labels: map[string]string{"argo-key": "argo-value"}}},
		{Observation: domain.Observation{Ref: domain.ResourceRef{Kind: "Pod", Name: "checkout-abc", Namespace: "demo"}}},
	}}
	ns, desired, labels, err := FindDeployment(b, "checkout")
	if err != nil {
		t.Fatal(err)
	}
	if ns != "demo" || desired != 1 || labels["argo-key"] != "argo-value" {
		t.Fatalf("unexpected result: ns=%q desired=%d labels=%v", ns, desired, labels)
	}
}

func TestFindDeploymentRejectsMissingOrAmbiguousTarget(t *testing.T) {
	empty := domain.Bundle{}
	if _, _, _, err := FindDeployment(empty, "checkout"); err == nil {
		t.Fatal("expected an error when the deployment was never observed")
	}
	ambiguous := domain.Bundle{Evidence: []domain.Evidence{
		{Observation: domain.Observation{Ref: domain.ResourceRef{Kind: "Deployment", Name: "checkout", Namespace: "a"}}},
		{Observation: domain.Observation{Ref: domain.ResourceRef{Kind: "Deployment", Name: "checkout", Namespace: "b"}}},
	}}
	if _, _, _, err := FindDeployment(ambiguous, "checkout"); err == nil {
		t.Fatal("expected an error when more than one Deployment matches the name")
	}
}
