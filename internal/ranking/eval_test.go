package ranking

import (
	"math"
	"testing"
	"time"
)

func near(a, b float64) bool { return math.Abs(a-b) < 1e-9 }

func TestMetricsAgainstHandComputedValues(t *testing.T) {
	scores := []float64{0.9, 0.8, 0.7, 0.6}
	labels := []float64{1, 0, 1, 0}
	// Positive/negative pairs: (0.9,0.8) (0.9,0.6) (0.7,0.6) ordered right,
	// (0.7,0.8) wrong: 3/4.
	if got := AUC(scores, labels); !near(got, 0.75) {
		t.Fatalf("AUC %v", got)
	}
	// DCG = 1/log2(2) + 1/log2(4) = 1.5; ideal = 1 + 1/log2(3).
	if got, want := NDCG(scores, labels, 10), 1.5/(1+1/math.Log2(3)); !near(got, want) {
		t.Fatalf("NDCG %v want %v", got, want)
	}
	if got := NDCG(scores, labels, 1); !near(got, 1) {
		t.Fatalf("NDCG@1 %v", got)
	}
	if got := PrecisionAt(scores, labels, 5); !near(got, 0.5) {
		t.Fatalf("P@5 over 4 items %v", got)
	}
	if got := PrecisionAt(scores, labels, 3); !near(got, 2.0/3) {
		t.Fatalf("P@3 %v", got)
	}
	// One item per bin: (|0.9-1| + |0.8-0| + |0.7-1| + |0.6-0|) / 4.
	if got := ECE(scores, labels, 10); !near(got, 0.45) {
		t.Fatalf("ECE %v", got)
	}
	m := computeMetrics(scores, labels)
	wantLogLoss := -(math.Log(0.9) + math.Log(0.2) + math.Log(0.7) + math.Log(0.4)) / 4
	if !near(m.LogLoss, round6(wantLogLoss)) || !near(m.Brier, round6((0.01+0.64+0.09+0.36)/4)) || m.Positives != 2 {
		t.Fatalf("metrics %+v", m)
	}
}

func TestAUCTiesAndDegenerateInputs(t *testing.T) {
	if got := AUC([]float64{0.5, 0.5}, []float64{1, 0}); !near(got, 0.5) {
		t.Fatalf("tied pair must count one half: %v", got)
	}
	if got := AUC([]float64{0.4, 0.5, 0.5, 0.9}, []float64{0, 1, 0, 1}); !near(got, 0.875) {
		t.Fatalf("partial tie AUC %v", got)
	}
	if got := AUC([]float64{0.1, 0.9}, []float64{1, 1}); got != 0.5 {
		t.Fatalf("single-class AUC must be 0.5, got %v", got)
	}
	if got := NDCG([]float64{0.3, 0.2}, []float64{0, 0}, 10); got != 0 {
		t.Fatalf("NDCG without positives must be 0, got %v", got)
	}
	if got := PrecisionAt(nil, nil, 5); got != 0 {
		t.Fatalf("empty precision %v", got)
	}
}

func TestRankingTiesKeepInputOrder(t *testing.T) {
	// Equal scores: the first item is ranked first, so NDCG@1 depends only
	// on its label and is reproducible.
	if got := NDCG([]float64{0.5, 0.5}, []float64{0, 1}, 1); got != 0 {
		t.Fatalf("tie order must follow input order, NDCG@1 %v", got)
	}
}

func TestTimeSplitKeepsHoldoutNewest(t *testing.T) {
	for _, tc := range []struct{ n, holdout int }{{30, 6}, {100, 20}, {8, 4}, {31, 7}} {
		ex := syntheticExamples(tc.n, -1)
		train, holdout := TimeSplit(ex)
		if len(holdout) != tc.holdout || len(train)+len(holdout) != tc.n {
			t.Fatalf("n=%d: train %d holdout %d", tc.n, len(train), len(holdout))
		}
		if !train[len(train)-1].At.Before(holdout[0].At) {
			t.Fatalf("n=%d: training split overlaps the holdout in time", tc.n)
		}
	}
}

// An incident labeled by several actors carries the same vector in each
// label. Splitting per label put copies of one incident on both sides, so
// the holdout scored vectors the model had trained on.
func TestTimeSplitKeepsAnIncidentOnOneSide(t *testing.T) {
	base := syntheticExamples(30, -1)
	var ex []Example
	for _, e := range base {
		ex = append(ex, e)
		// A second actor labels each incident a little later, and one old
		// incident is labeled again at the very end.
		second := e
		second.Actor, second.At = "b", e.At.Add(30*time.Second)
		ex = append(ex, second)
	}
	late := base[0]
	late.Actor, late.At = "c", base[len(base)-1].At.Add(time.Hour)
	ex = append(ex, late)
	train, holdout := TimeSplit(ex)
	side := map[string]string{}
	for name, split := range map[string][]Example{"train": train, "holdout": holdout} {
		for _, e := range split {
			if s, ok := side[e.IncidentID]; ok && s != name {
				t.Fatalf("incident %s is in both splits", e.IncidentID)
			}
			side[e.IncidentID] = name
		}
	}
	if side[base[0].IncidentID] != "train" {
		t.Fatal("an incident belongs to the side of its first label")
	}
	if len(holdout) != 12 || len(train) != len(ex)-12 {
		t.Fatalf("want 6 holdout incidents (12 labels), got train %d holdout %d", len(train), len(holdout))
	}
}
