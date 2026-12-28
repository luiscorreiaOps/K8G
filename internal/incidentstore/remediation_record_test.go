package incidentstore

import (
	"context"
	"testing"
	"time"
)

// TestADeniedReplayKeepsTheRecordOfTheRunThatChangedTheCluster pins that
// a refused second use of a plan (its nonce already consumed) does not
// overwrite the record of the attempt that ran, while a retried write of
// a real outcome still replaces the record.
func TestADeniedReplayKeepsTheRecordOfTheRunThatChangedTheCluster(t *testing.T) {
	s := openOutboxStore(t)
	ctx := context.Background()
	t0 := time.Date(2026, 12, 28, 11, 49, 0, 0, time.UTC)
	rec := RemediationRecord{PlanID: "p1", Operation: "scale-up", ResourceKind: "Deployment", ResourceNamespace: "lab", ResourceName: "app", Plan: []byte(`{}`), Result: []byte(`{}`), StartedAt: t0}

	first := rec
	first.Status, first.Stage = RemediationDenied, "cluster-guard"
	applied := rec
	applied.Status, applied.Stage = "verified", "verify"
	replay := rec
	replay.Status, replay.Stage, replay.StartedAt = RemediationDenied, "nonce", t0.Add(time.Minute)

	for _, r := range []RemediationRecord{first, applied, replay} {
		if err := s.UpsertRemediation(ctx, r); err != nil {
			t.Fatal(err)
		}
	}
	got, err := s.GetRemediation(ctx, "p1")
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != "verified" || got.Stage != "verify" || !got.StartedAt.Equal(t0) {
		t.Fatalf("record is %s/%s from %s, want the verified run from %s", got.Status, got.Stage, got.StartedAt, t0)
	}
}
