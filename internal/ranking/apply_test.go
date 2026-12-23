package ranking

import (
	"context"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
)

func finding(id, severity, analyzer string) domain.Finding {
	return domain.Finding{ID: id, Analyzer: analyzer, Severity: severity, Confidence: "medium", Completeness: "complete", Resource: domain.ResourceRef{Kind: "Pod", Namespace: "demo", Name: id, UID: "uid-" + id}}
}

// rankedReport has one critical, two warnings and one info anomaly
// finding, each in its own incident.
func rankedReport() domain.Report {
	r := domain.Report{Status: "complete", Findings: []domain.Finding{
		finding("a", "critical", "pod.crash-loop"),
		finding("b", "warning", "pod.pending"),
		finding("c", "warning", "behavior.ml-anomaly"),
		finding("d", "info", "behavior.ml-anomaly"),
	}}
	for _, f := range r.Findings {
		r.Incidents = append(r.Incidents, domain.Incident{ID: "inc-" + f.ID, Resource: f.Resource, Severity: f.Severity, Status: "complete", FindingRefs: []string{f.ID}, Rules: []string{f.Analyzer}})
	}
	return r
}

func ids(fs []domain.Finding) string {
	s := ""
	for _, f := range fs {
		s += f.ID
	}
	return s
}

// anomalyLover strongly prefers the forest anomaly score, so it would put
// the info anomaly above everything in a global order.
func anomalyLover() Model {
	m := Prior()
	m.Version = 3
	m.Weights[FAnomalyForestScore] = 12
	return m
}

var signals = map[string]domain.AnomalySignal{
	"c": {Detector: "mlforest", Score: 0.6},
	"d": {Detector: "mlforest", Score: 0.95},
}

func TestWithinSeverityNeverOutranksHigherSeverity(t *testing.T) {
	r := rankedReport()
	ranker := Ranker{Model: anomalyLover(), Scope: ScopeWithinSeverity, Now: time.Now()}
	scored, err := ranker.Apply(context.Background(), &r, signals)
	if err != nil {
		t.Fatal(err)
	}
	if got := ids(r.Findings); got != "acbd" {
		t.Fatalf("within-severity order %s, want acbd", got)
	}
	if r.Findings[3].Rank.Score <= r.Findings[0].Rank.Score {
		t.Fatal("the test model must score the info anomaly above the critical finding")
	}
	if len(scored) != 4 || r.Incidents[0].ID != "inc-a" || r.Incidents[1].ID != "inc-c" || r.Incidents[3].ID != "inc-d" {
		t.Fatalf("incidents must be reordered the same way: %+v", r.Incidents)
	}
	for _, f := range r.Findings {
		if f.Rank == nil || f.Rank.ModelVersion != 3 || f.Rank.Scope != ScopeWithinSeverity || len(f.Rank.Contributions) == 0 {
			t.Fatalf("finding %s lacks a complete rank: %+v", f.ID, f.Rank)
		}
	}
	if r.Findings[1].AnomalySignal == nil || r.Findings[1].AnomalySignal.Score != 0.6 || r.Findings[0].AnomalySignal != nil {
		t.Fatal("anomaly signals must be attached by finding ID only")
	}
}

func TestGlobalScopeOrdersByScore(t *testing.T) {
	r := rankedReport()
	if _, err := (Ranker{Model: anomalyLover(), Scope: ScopeGlobal, Now: time.Now()}).Apply(context.Background(), &r, signals); err != nil {
		t.Fatal(err)
	}
	if got := ids(r.Findings); got != "dcab" {
		t.Fatalf("global order %s, want dcab", got)
	}
	if r.Findings[0].Severity != "info" {
		t.Fatal("severity must be left unchanged")
	}
	planner := ReorderFindings(r.Findings, ScopeWithinSeverity)
	if planner[0].ID != "a" {
		t.Fatalf("the planner's primary finding must stay the highest severity, got %s", planner[0].ID)
	}
}

func TestPriorKeepsExistingOrderAndNothingIsDropped(t *testing.T) {
	r := rankedReport()
	r.Findings[0], r.Findings[1] = r.Findings[1], r.Findings[0] // b(warning) a(critical) c d
	if _, err := (Ranker{Model: Prior(), Scope: ScopeGlobal, Now: time.Now()}).Apply(context.Background(), &r, nil); err != nil {
		t.Fatal(err)
	}
	if got := ids(r.Findings); got != "abcd" {
		t.Fatalf("prior global order must equal severity order with input ties, got %s", got)
	}
	if len(r.Incidents) != 4 {
		t.Fatal("no incident may be dropped")
	}
}

func TestApplyUsesHistoryAndGroupsWithoutIncidents(t *testing.T) {
	r := rankedReport()
	r.Incidents = nil
	var asked []string
	history := func(_ context.Context, id string, _ domain.ResourceRef) (History, error) {
		asked = append(asked, id)
		return History{Occurrences: 10, Reopens: 1}, nil
	}
	m := Prior()
	m.Weights[FReopens] = 1
	if _, err := (Ranker{Model: m, Scope: ScopeWithinSeverity, Now: time.Now(), History: history}).Apply(context.Background(), &r, nil); err != nil {
		t.Fatal(err)
	}
	if len(asked) == 0 || r.Incidents != nil {
		t.Fatalf("incidents must be grouped for context only: asked %v, report incidents %v", asked, r.Incidents)
	}
	found := false
	for _, c := range r.Findings[0].Rank.Contributions {
		found = found || c.Feature == "recurrence.reopens"
	}
	if !found {
		t.Fatalf("history features must reach findings: %+v", r.Findings[0].Rank)
	}
}

func TestApplyRejectsUnknownScope(t *testing.T) {
	r := rankedReport()
	if _, err := (Ranker{Model: Prior(), Scope: "random"}).Apply(context.Background(), &r, nil); err == nil {
		t.Fatal("unknown scope accepted")
	}
}
