package ranking

import (
	"strings"
	"testing"
)

func TestGatesRequireEnoughLabels(t *testing.T) {
	ev := EvaluateCandidate(syntheticExamples(29, -1), Prior(), DefaultTrainConfig(), DefaultGates())
	if ev.Promote || ev.TrainSize != 0 || !strings.Contains(ev.Reason, "29 labels, 30 required") {
		t.Fatalf("too few labels must not train: %+v", ev)
	}
}

func TestGatesRequireBothClasses(t *testing.T) {
	ex := syntheticExamples(40, -1)
	for i := range ex {
		ex[i].Y = 1
	}
	ev := EvaluateCandidate(ex, Prior(), DefaultTrainConfig(), DefaultGates())
	if ev.Promote || !strings.Contains(ev.Reason, "actionable and noise") {
		t.Fatalf("single-class labels must be rejected: %+v", ev)
	}
}

func TestGatesPromoteABetterCandidate(t *testing.T) {
	ev := EvaluateCandidate(syntheticExamples(60, -1), Prior(), DefaultTrainConfig(), DefaultGates())
	if !ev.Promote {
		t.Fatalf("a candidate that separates the holdout must beat the prior: %+v", ev)
	}
	if ev.TrainSize != 48 || ev.HoldoutSize != 12 || ev.CandidateMetrics.AUC <= ev.ChampionMetrics.AUC {
		t.Fatalf("unexpected evaluation %+v", ev)
	}
	if ev.Candidate == Prior() {
		t.Fatal("the stored candidate must be trained")
	}
}

func TestGatesRejectAWorseCandidate(t *testing.T) {
	// The holdout's labels are inverted relative to the training split, and
	// the champion happens to rank the holdout perfectly.
	ex := syntheticExamples(60, 48)
	champion := Prior()
	champion.Version = 4
	champion.Weights[FAnomalyForestScore] = -8
	ev := EvaluateCandidate(ex, champion, DefaultTrainConfig(), DefaultGates())
	if ev.Promote || !strings.Contains(ev.Reason, "AUC") || ev.ChampionVersion != 4 {
		t.Fatalf("a worse candidate must be rejected: %+v", ev)
	}
}

func TestGatesMarginAllowsSmallRegressions(t *testing.T) {
	ex := syntheticExamples(60, -1)
	champion := Train(ex, DefaultTrainConfig())
	strict := Gates{MinLabels: 30, Margin: 0, MinAUC: 0.6}
	ev := EvaluateCandidate(ex, champion, DefaultTrainConfig(), strict)
	// The champion saw the holdout; the candidate recipe did not. Both are
	// perfect here, so even a zero margin promotes.
	if !ev.Promote {
		t.Fatalf("equal holdout metrics must pass: %+v", ev)
	}
}

func TestGatesBounds(t *testing.T) {
	if err := DefaultGates().Validate(); err != nil {
		t.Fatal(err)
	}
	for _, g := range []Gates{{MinLabels: 5, Margin: 0.02, MinAUC: 0.6}, {MinLabels: 30, Margin: 0.5, MinAUC: 0.6}, {MinLabels: 30, Margin: -1, MinAUC: 0.6}, {MinLabels: 30, Margin: 0.02, MinAUC: 0.4}, {MinLabels: 30, Margin: 0.02, MinAUC: 1}} {
		if g.Validate() == nil {
			t.Fatalf("gates %+v accepted", g)
		}
	}
}

// Found on a live watch: recent self-resolving incidents contradicted the
// operator's labels, the candidate and the active model both scored AUC 0
// on that holdout, and "not worse than the champion" promoted the candidate.
func TestGatesRejectBelowFloorEvenWhenChampionIsEquallyBad(t *testing.T) {
	ex := syntheticExamples(60, 48)
	champion := Prior()
	champion.Version = 1
	champion.Weights[FAnomalyForestScore] = 8
	ev := EvaluateCandidate(ex, champion, DefaultTrainConfig(), DefaultGates())
	if ev.ChampionMetrics.AUC > 0.5 {
		t.Fatalf("fixture: the champion must order the holdout no better than chance, got %+v", ev.ChampionMetrics)
	}
	if ev.Promote || !strings.Contains(ev.Reason, "below the floor") {
		t.Fatalf("a candidate under the AUC floor must be rejected: %+v", ev)
	}
}

func TestGatesRequireEnoughOfEachClassInHoldout(t *testing.T) {
	ex := syntheticExamples(60, -1)
	// Keep a single noise label in the 12-example holdout.
	for i := 48; i < len(ex); i++ {
		ex[i].Y = 1
	}
	ex[50].Y = 0
	ev := EvaluateCandidate(ex, Prior(), DefaultTrainConfig(), DefaultGates())
	if ev.Promote || !strings.Contains(ev.Reason, "3 of each required") {
		t.Fatalf("a holdout with one noise label must not decide promotion: %+v", ev)
	}
}

// Three noise labels from three actors on one incident are one noise
// incident, not enough to measure the holdout's AUC.
func TestGatesCountHoldoutClassesByIncident(t *testing.T) {
	ex := syntheticExamples(60, -1)
	for i := 48; i < len(ex); i++ {
		ex[i].Y = 1
	}
	ex[50].Y = 0
	for _, actor := range []string{"b", "c"} {
		again := ex[50]
		again.Actor = actor
		ex = append(ex, again)
	}
	ev := EvaluateCandidate(ex, Prior(), DefaultTrainConfig(), DefaultGates())
	if ev.Promote || !strings.Contains(ev.Reason, "1 noise incidents, 3 of each required") {
		t.Fatalf("repeated labels of one incident must count once: %+v", ev)
	}
}
