package ranking

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/incidentstore"
)

func openStore(t *testing.T) *incidentstore.Store {
	t.Helper()
	s, err := incidentstore.Open(filepath.Join(t.TempDir(), "rank.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func incident(id, severity string) domain.Incident {
	return domain.Incident{ID: id, Resource: domain.ResourceRef{Kind: "Deployment", Namespace: "demo", Name: id}, Severity: severity, Status: "complete", FindingRefs: []string{"f-" + id}, Rules: []string{"workload.unavailable"}}
}

func TestIngestImplicitLabels(t *testing.T) {
	ctx := context.Background()
	store := openStore(t)
	t0 := time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC)
	all := []domain.Incident{incident("quick", "warning"), incident("slow", "warning"), incident("fixed", "critical"), incident("tried", "warning")}
	if err := store.Upsert(ctx, "c", "demo", all, t0, true, ""); err != nil {
		t.Fatal(err)
	}
	if err := store.Upsert(ctx, "c", "demo", all[1:], t0.Add(5*time.Minute), true, ""); err != nil {
		t.Fatal(err)
	}
	if err := store.Upsert(ctx, "c", "demo", nil, t0.Add(2*time.Hour), true, ""); err != nil {
		t.Fatal(err)
	}
	for _, r := range []incidentstore.RemediationRecord{
		{PlanID: "p1", Operation: "restart", ResourceKind: "Deployment", ResourceNamespace: "demo", ResourceName: "fixed", Status: "verified", Stage: "verification", StartedAt: t0, IncidentID: "fixed", Plan: json.RawMessage(`{}`), Result: json.RawMessage(`{}`)},
		{PlanID: "p2", Operation: "restart", ResourceKind: "Deployment", ResourceNamespace: "demo", ResourceName: "tried", Status: "verification-failed", Stage: "verification", StartedAt: t0, IncidentID: "tried", Plan: json.RawMessage(`{}`), Result: json.RawMessage(`{}`)},
		{PlanID: "p3", Operation: "restart", ResourceKind: "Deployment", ResourceNamespace: "demo", ResourceName: "gone", Status: "verified", Stage: "verification", StartedAt: t0, IncidentID: "never-persisted", Plan: json.RawMessage(`{}`), Result: json.RawMessage(`{}`)},
	} {
		if err := store.UpsertRemediation(ctx, r); err != nil {
			t.Fatal(err)
		}
	}
	svc := NewService(store)
	added, err := svc.IngestImplicit(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if added != 2 {
		t.Fatalf("want 2 implicit labels (fixed actionable, quick noise), got %d", added)
	}
	if again, err := svc.IngestImplicit(ctx); err != nil || again != 0 {
		t.Fatalf("ingestion must be idempotent: %d %v", again, err)
	}
	labels := map[string]incidentstore.FeedbackRecord{}
	records, _ := store.RecentFeedback(ctx, 0)
	for _, r := range records {
		labels[r.IncidentID] = r
	}
	if l := labels["fixed"]; l.Label != LabelActionable || l.Source != SourceRemediationVerified || l.Weight != WeightRemediationVerified || l.FeaturesOrigin != featureOriginReconstructed {
		t.Fatalf("fixed: %+v", l)
	}
	if l := labels["quick"]; l.Label != LabelNoise || l.Source != SourceQuickResolve || l.Weight != WeightQuickResolve {
		t.Fatalf("quick: %+v", l)
	}
	if _, ok := labels["slow"]; ok {
		t.Fatal("an incident open for two hours is not a quick auto-resolve")
	}
	if _, ok := labels["tried"]; ok {
		t.Fatal("an incident with a remediation attempt is not noise")
	}
}

func TestOperatorFeedbackUsesDecisionTimeSnapshot(t *testing.T) {
	ctx := context.Background()
	store := openStore(t)
	svc := NewService(store)
	if err := store.Upsert(ctx, "c", "demo", []domain.Incident{incident("a", "warning")}, time.Now().UTC(), true, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.RecordOperatorFeedback(ctx, "missing", LabelNoise, "alice", ""); !errors.Is(err, ErrIncidentNotFound) {
		t.Fatalf("unknown incident: %v", err)
	}
	rec, err := svc.RecordOperatorFeedback(ctx, "a", LabelNoise, "alice", "flaky")
	if err != nil || rec.FeaturesOrigin != featureOriginReconstructed {
		t.Fatalf("%+v %v", rec, err)
	}
	snap := Extract(Input{Severity: "warning", Anomaly: &domain.AnomalySignal{Score: 0.7}}, time.Now())
	if err := svc.SaveSnapshots(ctx, "c", "demo", Prior(), []ScoredIncident{{IncidentID: "a", Vector: snap, Score: 0.5}}); err != nil {
		t.Fatal(err)
	}
	rec, err = svc.RecordOperatorFeedback(ctx, "a", LabelActionable, "alice", "")
	if err != nil || rec.FeaturesOrigin != featureOriginSnapshot {
		t.Fatalf("%+v %v", rec, err)
	}
	var stored Vector
	if err := json.Unmarshal(rec.Features, &stored); err != nil || stored != snap {
		t.Fatal("the label must carry the snapshot vector")
	}
	all, _ := store.IncidentFeedback(ctx, "a")
	if len(all) != 1 || all[0].Label != LabelActionable {
		t.Fatalf("a re-label by the same actor must replace the earlier one: %+v", all)
	}
	if _, err := svc.RecordOperatorFeedback(ctx, "a", "maybe", "alice", ""); err == nil {
		t.Fatal("invalid label accepted")
	}
	if _, err := svc.RecordOperatorFeedback(ctx, "a", LabelNoise, " \t", ""); err == nil {
		t.Fatal("empty actor accepted")
	}
}

func seedLabels(t *testing.T, store *incidentstore.Store, examples []Example) {
	t.Helper()
	for _, e := range examples {
		raw, _ := json.Marshal(e.X)
		label := LabelNoise
		if e.Y == 1 {
			label = LabelActionable
		}
		if _, err := store.RecordFeedback(context.Background(), incidentstore.FeedbackRecord{IncidentID: e.IncidentID, Label: label, Source: SourceOperator, Weight: 1, Actor: "alice", FeatureSet: FeatureSet, Features: raw, FeaturesOrigin: "snapshot", CreatedAt: e.At}); err != nil {
			t.Fatal(err)
		}
	}
}

func TestTrainPromoteAndRollback(t *testing.T) {
	ctx := context.Background()
	store := openStore(t)
	svc := NewService(store)
	if out, err := svc.TrainAndGate(ctx, true); err != nil || out.Version != 0 {
		t.Fatalf("no labels must store nothing: %+v %v", out, err)
	}
	seedLabels(t, store, syntheticExamples(60, -1))
	out, err := svc.TrainAndGate(ctx, true)
	if err != nil || !out.Promoted || out.Status != incidentstore.ModelActive {
		t.Fatalf("%+v %v", out, err)
	}
	active, err := svc.ActiveModel(ctx)
	if err != nil || active.Version != out.Version || active.Weights == Prior().Weights {
		t.Fatalf("active %+v %v", active, err)
	}
	second, err := svc.TrainAndGate(ctx, false)
	if err != nil || second.Promoted || second.Status != incidentstore.ModelCandidate {
		t.Fatalf("--no-promote must leave a passing candidate: %+v %v", second, err)
	}
	if err := store.PromoteRankingModel(ctx, incidentstore.RankingChange{Version: second.Version, Reason: "operator", At: time.Now()}); err != nil {
		t.Fatal(err)
	}
	from, to, err := store.RollbackRankingModel(ctx, incidentstore.RankingChange{Reason: "bad", At: time.Now()})
	if err != nil || from != second.Version || to != out.Version {
		t.Fatalf("rollback %d -> %d (%v)", from, to, err)
	}
	if from, to, err = store.RollbackRankingModel(ctx, incidentstore.RankingChange{Reason: "bad", At: time.Now()}); err != nil || from != out.Version || to != 0 {
		t.Fatalf("second rollback %d -> %d (%v)", from, to, err)
	}
	if m, err := svc.ActiveModel(ctx); err != nil || m != Prior() {
		t.Fatalf("with no active model the prior applies: %+v %v", m, err)
	}
}

func TestOnlineWorkingModel(t *testing.T) {
	ctx := context.Background()
	store := openStore(t)
	svc := NewService(store)
	seedLabels(t, store, syntheticExamples(5, -1))
	online, err := svc.NewOnline(ctx, Prior())
	if err != nil {
		t.Fatal(err)
	}
	if n, err := online.Step(ctx); err != nil || n != 0 {
		t.Fatalf("labels recorded before start must not be replayed: %d %v", n, err)
	}
	ex := syntheticExamples(30, -1)
	for i := range ex {
		ex[i].IncidentID = "new-" + ex[i].IncidentID
	}
	seedLabels(t, store, ex)
	n, err := online.Step(ctx)
	if err != nil || n != 30 || !online.Due(20) || online.Due(31) {
		t.Fatalf("step learned %d (%v)", n, err)
	}
	if loss, seen := online.PrequentialLogLoss(); seen != 30 || loss <= 0 {
		t.Fatalf("prequential loss %v over %d", loss, seen)
	}
	online.Reset(Prior())
	if online.Due(1) {
		t.Fatal("reset must clear the retrain counter")
	}
}

// An implicit label must describe the incident before the event that
// produced it. Snapshots scored after the remediation started (which count
// it in remediation.history) and history recorded after it are excluded,
// and a rebuilt vector measures age at the event, not at ingestion.
func TestImplicitLabelsUseFeaturesBeforeTheEvent(t *testing.T) {
	ctx := context.Background()
	store := openStore(t)
	svc := NewService(store)
	t0 := time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC)
	incs := []domain.Incident{incident("scored", "warning"), incident("unscored", "warning")}
	if err := store.Upsert(ctx, "c", "demo", incs, t0, true, ""); err != nil {
		t.Fatal(err)
	}
	remediate := func(id, plan string, at time.Time) {
		t.Helper()
		if err := store.UpsertRemediation(ctx, incidentstore.RemediationRecord{PlanID: plan, Operation: "restart", ResourceKind: "Deployment", ResourceNamespace: "demo", ResourceName: id, Status: "verified", Stage: "verification", StartedAt: at, IncidentID: id, Plan: json.RawMessage(`{}`), Result: json.RawMessage(`{}`)}); err != nil {
			t.Fatal(err)
		}
	}
	before := Extract(Input{Severity: "warning", Anomaly: &domain.AnomalySignal{Score: 0.9}, History: History{FirstSeen: t0}}, t0.Add(10*time.Minute))
	svc.Now = func() time.Time { return t0.Add(10 * time.Minute) }
	if err := svc.SaveSnapshots(ctx, "c", "demo", Prior(), []ScoredIncident{{IncidentID: "scored", Vector: before, Score: 0.5}}); err != nil {
		t.Fatal(err)
	}
	// The remediation starts at minute 12 and is recorded when it finishes;
	// the next samples score the incident with it in its history.
	remediate("scored", "p1", t0.Add(12*time.Minute))
	after := Extract(Input{Severity: "warning", History: History{FirstSeen: t0, RemediationAttempts: 1, RemediationVerified: 1}}, t0.Add(20*time.Minute))
	svc.Now = func() time.Time { return t0.Add(20 * time.Minute) }
	if err := svc.SaveSnapshots(ctx, "c", "demo", Prior(), []ScoredIncident{{IncidentID: "scored", Vector: after, Score: 0.6}}); err != nil {
		t.Fatal(err)
	}
	remediate("unscored", "p2", t0.Add(30*time.Minute))
	remediate("unscored", "p3", t0.Add(40*time.Minute))
	svc.Now = func() time.Time { return t0.Add(72 * time.Hour) }
	if added, err := svc.IngestImplicit(ctx); err != nil || added != 2 {
		t.Fatalf("added %d (%v)", added, err)
	}
	labels := map[string]Vector{}
	origins := map[string]string{}
	records, _ := store.RecentFeedback(ctx, 0)
	for _, r := range records {
		var v Vector
		if err := json.Unmarshal(r.Features, &v); err != nil {
			t.Fatal(err)
		}
		labels[r.IncidentID], origins[r.IncidentID] = v, r.FeaturesOrigin
	}
	if labels["scored"] != before || origins["scored"] != featureOriginSnapshot {
		t.Fatalf("scored: want the snapshot from before the remediation, got %v (%s)", labels["scored"], origins["scored"])
	}
	v := labels["unscored"]
	if origins["unscored"] != featureOriginReconstructed || v[FRemediationHistory] != 0 || v[FRemediationSuccess] != 0 {
		t.Fatalf("unscored: remediations from the label's own event onward must not be features: %v", v)
	}
	if want := logScale(0.5, 720); math.Abs(v[FAge]-want) > 1e-12 {
		t.Fatalf("unscored: age %v, want %v (measured at the remediation, not at ingestion)", v[FAge], want)
	}
}

// Rejected before training (no candidate weights) means nothing to store;
// the active model and its rollback target are kept.
func TestTrainStoresNothingWithoutATrainedCandidate(t *testing.T) {
	ctx := context.Background()
	store := openStore(t)
	svc := NewService(store)
	ex := syntheticExamples(40, -1)
	for i := range ex {
		ex[i].Y = 1
	}
	seedLabels(t, store, ex)
	out, err := svc.TrainAndGate(ctx, true)
	if err != nil || out.Version != 0 || !strings.Contains(out.Evaluation.Reason, "actionable and noise") {
		t.Fatalf("%+v %v", out, err)
	}
	if models, err := store.ListRankingModels(ctx, 0); err != nil || len(models) != 0 {
		t.Fatalf("an untrained candidate was stored: %+v %v", models, err)
	}
}
