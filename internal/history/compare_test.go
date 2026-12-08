package history

import (
	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
	"testing"
	"time"
)

func snapshot(t *testing.T) domain.Bundle {
	t.Helper()
	b, err := evidence.Load("../../testdata/replay.json")
	if err != nil {
		t.Fatal(err)
	}
	return b
}
func TestCompareIdentical(t *testing.T) {
	b := snapshot(t)
	got, err := Compare(b, b)
	if err != nil || len(got.Changes) == 0 {
		t.Fatalf("%+v %v", got, err)
	}
	for _, c := range got.Changes {
		if c.State != "observed-in-both" || c.Before == nil || c.After == nil {
			t.Fatal(c)
		}
	}
}
func TestMissingDoesNotClaimRecovery(t *testing.T) {
	before := snapshot(t)
	for _, partial := range []bool{false, true} {
		after := snapshot(t)
		after.CollectedAt = after.CollectedAt.Add(time.Minute)
		after.Evidence = nil
		if partial {
			after.Coverage[0].Status = "unavailable"
		}
		got, err := Compare(before, after)
		if err != nil {
			t.Fatal(err)
		}
		want := "not-observed-after"
		if partial {
			want = "current-state-unknown"
		}
		for _, c := range got.Changes {
			if c.State != want || c.After != nil {
				t.Fatal(c)
			}
		}
	}
}
func TestNewObservationWithUnknownPriorCoverage(t *testing.T) {
	after := snapshot(t)
	for _, partial := range []bool{false, true} {
		before := snapshot(t)
		before.Evidence = nil
		before.CollectedAt = before.CollectedAt.Add(-time.Minute)
		if partial {
			before.Coverage[0].Status = "partial"
		}
		got, err := Compare(before, after)
		if err != nil {
			t.Fatal(err)
		}
		want := "newly-observed"
		if partial {
			want = "previous-state-unknown"
		}
		for _, c := range got.Changes {
			if c.State != want || c.Before != nil {
				t.Fatal(c)
			}
		}
	}
}
func TestInvalidComparisons(t *testing.T) {
	for _, kind := range []string{"cluster", "identity", "missing-identity", "scope", "time", "tamper"} {
		t.Run(kind, func(t *testing.T) {
			before, after := snapshot(t), snapshot(t)
			switch kind {
			case "cluster":
				after.Cluster = "other"
			case "identity":
				after.ClusterIdentity = "other"
			case "missing-identity":
				before.ClusterIdentity = ""
			case "scope":
				after.Namespace = "other"
			case "time":
				after.CollectedAt = before.CollectedAt.Add(-time.Second)
			case "tamper":
				after.Evidence[0].ID = "tampered"
			}
			if _, err := Compare(before, after); err == nil {
				t.Fatal("invalid comparison accepted")
			}
		})
	}
}
