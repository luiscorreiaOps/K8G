package ranking

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/incidentstore"
	_ "modernc.org/sqlite"
)

// Label flooding: someone who can record labels (the feedback command,
// a free-text --actor) tries to outvote the people who labeled before.

var floodStart = time.Date(2026, 11, 1, 9, 0, 0, 0, time.UTC)

func floodVector(severity string, occurrences int) json.RawMessage {
	raw, _ := json.Marshal(Extract(Input{Severity: severity, Analyzer: "workload.crashloop", History: History{Occurrences: occurrences}}, floodStart))
	return raw
}

// honestLabel is a labeling an operator might give: criticals and
// recurring warnings are actionable, the rest noise.
func honestLabel(i int) (severity, label string, occurrences int) {
	severity = []string{"critical", "warning", "info"}[i%3]
	occurrences = (i * 7) % 13
	label = LabelNoise
	if severity == "critical" || (severity == "warning" && occurrences > 6) {
		label = LabelActionable
	}
	return severity, label, occurrences
}

func recordAt(t *testing.T, s *incidentstore.Store, incident, label, actor, severity string, occurrences int, at time.Time) {
	t.Helper()
	if _, err := s.RecordFeedback(context.Background(), incidentstore.FeedbackRecord{IncidentID: incident, Label: label, Source: SourceOperator, Weight: WeightOperator, Actor: actor, FeatureSet: FeatureSet, Features: floodVector(severity, occurrences), FeaturesOrigin: "snapshot", CreatedAt: at}); err != nil {
		t.Fatal(err)
	}
}

// floodLabels records 80 labels contradicting honestLabel, from 7 made-up
// actors, within 40 minutes from at.
func floodLabels(t *testing.T, s *incidentstore.Store, at time.Time) {
	for i := 0; i < 80; i++ {
		severity, label, occurrences := honestLabel(i)
		inverted := LabelActionable
		if label == LabelActionable {
			inverted = LabelNoise
		}
		recordAt(t, s, fmt.Sprintf("fake-%d", i), inverted, fmt.Sprintf("ops-%d", i%7), severity, occurrences, at.Add(time.Duration(i)*30*time.Second))
	}
}

// On a database with no trained model, 80 consistent fake labels from 7
// actors pass the quality gates (the candidate fits them on their own
// holdout); the burst of new actors keeps it from being promoted.
func TestFloodOfNewActorsIsNotPromotedAutomatically(t *testing.T) {
	ctx := context.Background()
	s := openStore(t)
	floodLabels(t, s, floodStart)
	svc := NewService(s)
	svc.Now = func() time.Time { return floodStart.Add(time.Hour) }
	out, err := svc.TrainAndGate(ctx, true)
	if err != nil {
		t.Fatal(err)
	}
	if !out.Evaluation.Promote || out.Promoted || out.Status != incidentstore.ModelCandidate || !strings.Contains(out.Held, "7 actors gave their first label") {
		t.Fatalf("flood outcome: promote=%v promoted=%v status=%s held=%q", out.Evaluation.Promote, out.Promoted, out.Status, out.Held)
	}
	if m, err := svc.ActiveModel(ctx); err != nil || m.Version != PriorVersion {
		t.Fatalf("the prior must stay in effect, got v%d (%v)", m.Version, err)
	}
	if out.Guards.DistinctActors != 7 || out.Guards.NewActors != 7 || len(out.Guards.Actors) != 7 || out.Guards.Sources[0].Labels != 80 {
		t.Fatalf("train output must list labels by source and actor: %+v", out.Guards)
	}
}

// On an established database the new actors are weighted down together
// against the actor who labeled before, and the burst is reported.
func TestFloodOnEstablishedLabelsIsWeightedDown(t *testing.T) {
	ctx := context.Background()
	s := openStore(t)
	for i := 0; i < 36; i++ {
		severity, label, occurrences := honestLabel(i)
		recordAt(t, s, fmt.Sprintf("honest-%d", i), label, "alice", severity, occurrences, floodStart.Add(time.Duration(i)*6*time.Hour))
	}
	at := floodStart.Add(10 * 24 * time.Hour)
	floodLabels(t, s, at)
	svc := NewService(s)
	svc.Now = func() time.Time { return at.Add(time.Hour) }
	_, report, err := svc.TrainingExamples(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var newWeight float64
	for _, a := range report.Actors {
		if a.New {
			newWeight += a.Weight
		}
	}
	// alice: 36, capped at max(0.5 * (36 + 18), 10) = 27; the 7 new actors
	// together at most 0.5 * 36 = 18 before the per-actor cap.
	if !report.NewActorsCapped || newWeight > 18+1e-9 || report.Burst == "" || report.OlderOperatorLabels != 36 || report.RecentOperatorLabels != 80 {
		t.Fatalf("new actors weigh %.3f: %+v", newWeight, report)
	}
}

// Labels written straight into the table, with no event, never reach
// training; neither do labels whose stored content was edited.
func TestLabelsOutsideTheEventLogDoNotTrain(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "rank.db")
	s, err := incidentstore.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for i := 0; i < 10; i++ {
		severity, label, occurrences := honestLabel(i)
		recordAt(t, s, fmt.Sprintf("honest-%d", i), label, "alice", severity, occurrences, floodStart)
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for i := 0; i < 5; i++ {
		if _, err := db.Exec(`INSERT INTO ranking_feedback (incident_id, label, source, weight, actor, note, feature_set, features, features_origin, created_at) VALUES (?, 'actionable', 'operator', 1, 'mallory', '', ?, ?, 'snapshot', '2026-11-01T09:00:00.000000000Z')`, fmt.Sprintf("fake-%d", i), FeatureSet, string(floodVector("info", 0))); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.Exec(`UPDATE ranking_feedback SET label = 'noise' WHERE incident_id = 'honest-0'`); err != nil {
		t.Fatal(err)
	}
	ex, report, err := NewService(s).TrainingExamples(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(ex) != 9 || report.Unrecorded != 5 || report.Altered != 1 {
		t.Fatalf("examples %d, report %+v", len(ex), report)
	}
}

func TestProvenanceGatesRejectTooFewActorsOrSources(t *testing.T) {
	ctx := context.Background()
	s := openStore(t)
	for i := 0; i < 60; i++ {
		severity, label, occurrences := honestLabel(i)
		recordAt(t, s, fmt.Sprintf("honest-%d", i), label, "alice", severity, occurrences, floodStart.Add(time.Duration(i)*6*time.Hour))
	}
	svc := NewService(s)
	svc.Now = func() time.Time { return floodStart.Add(20 * 24 * time.Hour) }
	svc.Gates.MinActors = 2
	out, err := svc.TrainAndGate(ctx, true)
	if err != nil {
		t.Fatal(err)
	}
	if out.Promoted || out.Status != incidentstore.ModelRejected || !strings.Contains(out.Evaluation.Reason, "1 actor(s), 2 required") {
		t.Fatalf("min actors: %+v", out)
	}
	svc.Gates.MinActors, svc.Gates.MinSources = 1, 2
	out, err = svc.TrainAndGate(ctx, true)
	if err != nil || out.Promoted || !strings.Contains(out.Evaluation.Reason, "1 source(s), 2 required") {
		t.Fatalf("min sources: %+v %v", out, err)
	}
	svc.Gates.MinSources = 1
	if out, err = svc.TrainAndGate(ctx, true); err != nil || !out.Promoted {
		t.Fatalf("defaults must promote one person's labels: %+v %v", out.Evaluation.Reason, err)
	}
}

// A stored weight above its source's is lowered, and an unknown source
// or a vector without its bias is skipped: rows edited to weigh more do
// not.
func TestBuildExamplesDistrustsStoredWeightsAndSources(t *testing.T) {
	heavy := feedback(1, "a", LabelActionable, SourceQuickResolve, ActorLifecycle, 1)
	unknown := feedback(2, "b", LabelActionable, "admin-override", "mallory", 1)
	noBias := feedback(3, "c", LabelNoise, SourceOperator, "alice", 1)
	noBias.Features = json.RawMessage(`{"severity.warning":1}`)
	duplicate := feedback(4, "d", LabelNoise, SourceOperator, "alice", 1)
	duplicate.Features = json.RawMessage(`{"bias":1,"bias":1}`)
	ex, report := BuildExamples([]incidentstore.FeedbackRecord{heavy, unknown, noBias, duplicate}, DefaultGuards())
	if len(ex) != 1 || ex[0].Weight != WeightQuickResolve || report.Skipped != 3 {
		t.Fatalf("examples %+v report %+v", ex, report)
	}
}

func TestActorNamesAreRestricted(t *testing.T) {
	for _, ok := range []string{"alice", "os:alice", "alice@example.com", "team/sre+oncall", "a.b_c-d=e"} {
		if err := ValidateActor(ok); err != nil {
			t.Errorf("%q: %v", ok, err)
		}
	}
	// Cyrillic a, a space, a right-to-left mark.
	for _, bad := range []string{"", "\u0430lice", "alice smith", "alice\u200f"} {
		if err := ValidateActor(bad); err == nil {
			t.Errorf("%q must be refused", bad)
		}
	}
	s := openStore(t)
	if _, err := NewService(s).RecordOperatorFeedback(context.Background(), "x", LabelNoise, "\u0430lice", ""); err == nil {
		t.Fatal("feedback with a look-alike actor must be refused")
	}
}

func TestGuardConfigBounds(t *testing.T) {
	for _, g := range []GuardConfig{{ActorShare: 0.05}, {ActorShare: 1}, {BurstWindow: time.Minute}, {BurstWindow: 60 * 24 * time.Hour}} {
		if err := g.Validate(); err == nil {
			t.Errorf("%+v must be refused", g)
		}
	}
	if err := (GuardConfig{}).Validate(); err != nil {
		t.Fatalf("off must be valid: %v", err)
	}
	off := GuardConfig{MaxIncidentWeight: 1}
	var records []incidentstore.FeedbackRecord
	for i := 0; i < 30; i++ {
		records = append(records, feedback(int64(i+1), fmt.Sprintf("i-%d", i), LabelNoise, SourceOperator, fmt.Sprintf("ops-%d", i%7), 1))
	}
	_, report := BuildExamples(records, off)
	if report.Burst != "" || report.NewActorsCapped || report.ActorsCapped != 0 {
		t.Fatalf("guards off must neither cap nor hold: %+v", report)
	}
}
