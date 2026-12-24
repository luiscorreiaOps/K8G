package cli

import (
	"testing"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/history"
)

// The comparison table lists what the later snapshot still shows first,
// new before persisting, critical first, and what is gone last.
func TestComparisonRowsOrder(t *testing.T) {
	inc := func(name, severity string) *domain.Incident {
		return &domain.Incident{Resource: domain.ResourceRef{Kind: "Pod", Namespace: "ns", Name: name}, Severity: severity}
	}
	changes := []history.Change{
		{ID: "1", State: "not-observed-after", Before: inc("gone", "critical")},
		{ID: "2", State: "observed-in-both", Before: inc("both", "warning"), After: inc("both", "warning")},
		{ID: "3", State: "newly-observed", After: inc("new-warn", "warning")},
		{ID: "4", State: "newly-observed", After: inc("new-crit", "critical")},
		{ID: "5", State: "current-state-unknown", Before: inc("unknown", "critical")},
		{ID: "6", State: "observed-in-both", Before: inc("also", "warning"), After: inc("also", "warning")},
	}
	got := rowKeys(comparisonRows(changes), func(c history.Change) string { return changeIncident(c).Resource.Name })
	wantOrder(t, "comparison", got, []string{"new-crit", "new-warn", "also", "both", "unknown", "gone"})
	if changes[0].ID != "1" {
		t.Fatal("the input was reordered")
	}
}
