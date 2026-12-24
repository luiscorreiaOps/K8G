package ask

import (
	"slices"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/sre"
)

func refNamespaces(s Subject) []string {
	var out []string
	for _, r := range s.Refs {
		if r.Namespace != "" && !slices.Contains(out, r.Namespace) {
			out = append(out, r.Namespace)
		}
	}
	slices.Sort(out)
	return out
}

// TestEverySubjectNamesItsNamespaces: each namespace a subject's text can
// carry is a ref, one per namespace of a list, so the deny-list and the
// pseudonyms see it.
func TestEverySubjectNamesItsNamespaces(t *testing.T) {
	r := domain.Report{Namespace: "demo,payments-core", Coverage: []domain.Coverage{
		{Resource: "/v1, Resource=pods", Namespace: "demo,payments-core", Status: "partial", Reason: "forbidden", IncompleteNamespaces: []string{"payments-core"}},
		{Resource: "/v1, Resource=services", Namespace: "billing", Status: "complete"},
	}}
	if got := refNamespaces(FromCoverage(r, nil)); !slices.Equal(got, []string{"billing", "demo", "payments-core"}) {
		t.Fatalf("coverage refs: %v", got)
	}
	if got := refNamespaces(FromCoverage(domain.Report{Namespace: "*"}, nil)); len(got) != 0 {
		t.Fatalf("all namespaces is not a namespace: %v", got)
	}
	inv := domain.Report{Investigation: &domain.Investigation{}}
	if got := refNamespaces(FromInvestigation(inv, "payments-core/deployment/api", domain.Bundle{})); !slices.Equal(got, []string{"payments-core"}) {
		t.Fatalf("investigation refs: %v", got)
	}
	t0 := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	c := sre.Fold("inc-1", []sre.Event{{Seq: 1, IncidentID: "inc-1", At: t0, Kind: sre.KindDetected, Origin: sre.OriginObserved, Actor: "k8g", Cluster: "c", Namespace: "demo,payments-core", Resource: "Deployment/api"}})
	if got := refNamespaces(FromCase(c)); !slices.Equal(got, []string{"demo", "payments-core"}) {
		t.Fatalf("case refs: %v", got)
	}
}
