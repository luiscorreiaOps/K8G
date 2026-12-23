package analyzers

import (
	"testing"

	"github.com/luiscorreiaOps/K8G/internal/domain"
)

// Anomaly findings are added after Analyze sorts, and their IDs often sort
// before rule findings; re-sorting must keep severity first so the planner's
// primary finding is never an info finding while a warning exists.
func TestSortFindingsKeepsSeverityBeforeID(t *testing.T) {
	findings := []domain.Finding{
		{ID: "pod.crash-loop/demo/a", Severity: "warning"},
		{ID: "anomaly.restarts/demo/a", Severity: "info"},
		{ID: "node.not-ready/b", Severity: "critical"},
		{ID: "a.first/demo/a", Severity: "warning"},
	}
	SortFindings(findings)
	want := []string{"node.not-ready/b", "a.first/demo/a", "pod.crash-loop/demo/a", "anomaly.restarts/demo/a"}
	for i, id := range want {
		if findings[i].ID != id {
			t.Fatalf("position %d: got %s, want %s (full order %v)", i, findings[i].ID, id, findings)
		}
	}
}
