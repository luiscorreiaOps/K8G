package incidentstore

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
)

func TestLatestOperatorNotesKeepsOnlyActionableOperatorNotes(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	t0 := time.Date(2026, 11, 2, 10, 0, 0, 0, time.UTC)
	var incs []domain.Incident
	for _, id := range []string{"fixed", "relabelled", "noise", "implicit", "silent", "newest"} {
		incs = append(incs, domain.Incident{ID: id, Resource: domain.ResourceRef{Kind: "Deployment", Namespace: "shop", Name: id}, Severity: "warning"})
	}
	if err := s.Upsert(ctx, "c1", "shop", incs, t0, false, ""); err != nil {
		t.Fatal(err)
	}
	label := func(id, label, source, actor, note string, at time.Time) {
		t.Helper()
		if _, err := s.RecordFeedback(ctx, FeedbackRecord{IncidentID: id, Label: label, Source: source, Weight: 1, Actor: actor, Note: note, FeatureSet: "f", Features: []byte("{}"), FeaturesOrigin: "snapshot", CreatedAt: at}); err != nil {
			t.Fatal(err)
		}
	}
	label("fixed", "actionable", "operator", "alice", "Raised the memory\nlimit to 512Mi\x1b[31m", t0)
	label("relabelled", "actionable", "operator", "alice", "restart fixed it", t0)
	label("relabelled", "noise", "operator", "bob", "", t0.Add(time.Hour))
	label("noise", "noise", "operator", "alice", "flapping probe, ignore", t0)
	label("implicit", "actionable", "remediation-verified", "system:remediation", "auto", t0)
	label("silent", "actionable", "operator", "alice", "", t0)
	label("newest", "actionable", "operator", "alice", "old note", t0)
	label("newest", "actionable", "operator", "bob", "token AKIA"+"ABCDEFGHIJKLMNOP rotated; "+strings.Repeat("x", 400), t0.Add(time.Minute))

	notes, err := s.LatestOperatorNotes(ctx, []string{"fixed", "relabelled", "noise", "implicit", "silent", "newest", "unknown"})
	if err != nil {
		t.Fatal(err)
	}
	if len(notes) != 2 {
		t.Fatalf("expected notes for fixed and newest only, got %+v", notes)
	}
	fixed := notes["fixed"]
	if fixed.Text != "Raised the memory limit to 512Mi[31m" || fixed.Actor != "alice" || !fixed.RecordedAt.Equal(t0) || !fixed.Unverified {
		t.Fatalf("fixed: %+v", fixed)
	}
	newest := notes["newest"]
	if newest.Actor != "bob" || strings.Contains(newest.Text, "AKIA") || !strings.Contains(newest.Text, "[redacted:aws-access-key]") || len([]rune(newest.Text)) > MaxOperatorNoteRunes {
		t.Fatalf("newest: %+v", newest)
	}

	pk, err := s.PriorKnowledge(ctx, "fixed", t0, time.Hour)
	if err != nil || pk == nil || pk.OperatorNote == nil || pk.OperatorNote.Text != fixed.Text {
		t.Fatalf("prior knowledge note: %+v %v", pk, err)
	}
	pk, err = s.PriorKnowledge(ctx, "noise", t0, time.Hour)
	if err != nil || pk == nil || pk.OperatorNote != nil {
		t.Fatalf("a noise-labelled incident must have no note: %+v %v", pk, err)
	}

	digests, err := s.IncidentDigests(ctx, "c1", "shop", 10)
	if err != nil {
		t.Fatal(err)
	}
	withNote := map[string]string{}
	for _, d := range digests {
		if d.OperatorNote != nil {
			withNote[d.ID] = d.OperatorNote.Actor
		}
	}
	if len(withNote) != 2 || withNote["fixed"] != "alice" || withNote["newest"] != "bob" {
		t.Fatalf("digest notes: %v", withNote)
	}
}
