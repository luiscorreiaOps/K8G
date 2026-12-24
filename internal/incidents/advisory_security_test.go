package incidents

import (
	"testing"

	"github.com/luiscorreiaOps/K8G/internal/domain"
)

func TestGroupDoesNotLetAdvisoryFindingsRaiseSeverity(t *testing.T) {
	checkout := domain.ResourceRef{Cluster: "c", Kind: "Deployment", Namespace: "shop", Name: "checkout", UID: "u1"}
	cart := domain.ResourceRef{Cluster: "c", Kind: "Deployment", Namespace: "shop", Name: "cart", UID: "u2"}
	r := domain.Report{Status: "complete", Findings: []domain.Finding{
		{ID: "1", Analyzer: "workload.unavailable", Severity: "warning", Resource: checkout},
		{ID: "2", Analyzer: "ext.forged.page", Severity: "critical", Resource: checkout},
		{ID: "3", Analyzer: "ext.forged.page", Severity: "critical", Resource: cart},
		{ID: "4", Analyzer: "local.no-owner", Severity: "warning", Resource: cart},
	}}
	severities := func(r domain.Report) map[string]string {
		out := map[string]string{}
		for _, i := range Group(r) {
			out[i.Resource.Name] = i.Severity
		}
		return out
	}
	if got := severities(r); got["checkout"] != "warning" || got["cart"] != "warning" {
		t.Fatalf("default cap: %v", got)
	}
	r.AdvisorySeverityCap = "info"
	if got := severities(r); got["checkout"] != "warning" || got["cart"] != "info" {
		t.Fatalf("declared info: %v", got)
	}
	r.AdvisorySeverityCap = "critical"
	if got := severities(r); got["checkout"] != "critical" || got["cart"] != "critical" {
		t.Fatalf("declared critical: %v", got)
	}
	// Findings keep their own severity.
	if r.Findings[1].Severity != "critical" {
		t.Fatalf("Group changed a finding: %+v", r.Findings[1])
	}
}
