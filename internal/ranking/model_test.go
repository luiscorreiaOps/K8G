package ranking

import (
	"fmt"
	"math"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
)

// syntheticExamples builds n chronologically ordered labels where only the
// forest anomaly score separates actionable from noise and severity is
// uninformative, so the prior ranks them no better than chance.
func syntheticExamples(n int, invertFrom int) []Example {
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	out := make([]Example, n)
	for i := range out {
		score := float64((i*37)%100) / 100
		severity := "warning"
		if i%2 == 1 {
			severity = "info"
		}
		y := 0.0
		if score > 0.5 {
			y = 1
		}
		if invertFrom >= 0 && i >= invertFrom {
			y = 1 - y
		}
		x := Extract(Input{Severity: severity, Analyzer: "behavior.ml-anomaly", Anomaly: &domain.AnomalySignal{Detector: "mlforest", Score: score}}, start)
		out[i] = Example{FeedbackID: int64(i + 1), IncidentID: fmt.Sprintf("inc-%d", i), Source: SourceOperator, Actor: "a", At: start.Add(time.Duration(i) * time.Minute), X: x, Y: y, Weight: 1}
	}
	return out
}

func TestPriorReproducesSeverityOrder(t *testing.T) {
	p := Prior()
	score := func(sev string, extra Input) float64 {
		extra.Severity = sev
		return p.Score(Extract(extra, time.Now()))
	}
	busy := Input{Confidence: "high", Analyzer: "behavior.ml-anomaly", Anomaly: &domain.AnomalySignal{Score: 1, ZScore: 9, TrendShift: true}, History: History{Occurrences: 50, Reopens: 3, RemediationAttempts: 4, RemediationVerified: 4}, BlastRadius: 30, GitOpsManaged: true}
	for _, pair := range [][2]string{{"critical", "warning"}, {"warning", "info"}} {
		if !(score(pair[0], Input{}) > score(pair[1], busy)) {
			t.Fatalf("prior must rank %s above %s regardless of other features", pair[0], pair[1])
		}
	}
	if score("warning", Input{}) != score("warning", busy) {
		t.Fatal("prior must give every item of one severity the same score")
	}
	if got := round6(score("critical", Input{})); got != 0.880797 {
		t.Fatalf("critical prior score %v", got)
	}
}

func TestTrainConvergesOnSeparableData(t *testing.T) {
	examples := syntheticExamples(60, -1)
	before := Evaluate(Prior(), examples)
	m := Train(examples, DefaultTrainConfig())
	after := Evaluate(m, examples)
	if after.AUC != 1 {
		t.Fatalf("expected a perfectly separating model, AUC %v", after.AUC)
	}
	if !(after.LogLoss < before.LogLoss) {
		t.Fatalf("log loss did not improve: %v -> %v", before.LogLoss, after.LogLoss)
	}
	if m.Weights[FAnomalyForestScore] <= 0 {
		t.Fatalf("the separating feature must get a positive weight: %v", m.Weights[FAnomalyForestScore])
	}
}

func TestTrainIsDeterministic(t *testing.T) {
	examples := syntheticExamples(80, 50)
	a := Train(examples, DefaultTrainConfig())
	b := Train(examples, DefaultTrainConfig())
	if a != b {
		t.Fatal("same examples and order must produce identical weights")
	}
	wa, _ := a.MarshalWeights()
	wb, _ := b.MarshalWeights()
	if string(wa) != string(wb) {
		t.Fatal("serialized weights differ")
	}
}

func TestTrainClipsWeights(t *testing.T) {
	cfg := DefaultTrainConfig()
	cfg.WeightBound = MinWeightBound
	cfg.LearningRate = MaxLearningRate
	cfg.Epochs = MaxEpochs
	cfg.L2 = 0
	m := Train(syntheticExamples(200, -1), cfg)
	if m.Weights[FAnomalyForestScore] != MinWeightBound {
		t.Fatalf("an unregularized separating weight must reach the bound, got %v", m.Weights[FAnomalyForestScore])
	}
	for i, w := range m.Weights {
		if math.Abs(w) > MinWeightBound {
			t.Fatalf("%s weight %v exceeds the bound", FeatureNames[i], w)
		}
	}
}

func TestTrainConfigBounds(t *testing.T) {
	if err := DefaultTrainConfig().Validate(); err != nil {
		t.Fatal(err)
	}
	for _, c := range []TrainConfig{
		{LearningRate: 0, L2: 0.01, WeightBound: 8, Epochs: 5},
		{LearningRate: 0.6, L2: 0.01, WeightBound: 8, Epochs: 5},
		{LearningRate: math.NaN(), L2: 0.01, WeightBound: 8, Epochs: 5},
		{LearningRate: 0.1, L2: 2, WeightBound: 8, Epochs: 5},
		{LearningRate: 0.1, L2: 0.01, WeightBound: 50, Epochs: 5},
		{LearningRate: 0.1, L2: 0.01, WeightBound: 8, Epochs: 0},
	} {
		if c.Validate() == nil {
			t.Fatalf("config %+v accepted", c)
		}
	}
}

func TestWeightsRoundTripAndValidation(t *testing.T) {
	m := Train(syntheticExamples(40, -1), DefaultTrainConfig())
	raw, err := m.MarshalWeights()
	if err != nil {
		t.Fatal(err)
	}
	back, err := ParseWeights(7, raw)
	if err != nil {
		t.Fatal(err)
	}
	if back.Version != 7 || back.Weights != m.Weights {
		t.Fatal("weights changed on round trip")
	}
	for _, bad := range []string{
		`{"featureSet":"other/v9","weights":{}}`,
		`{"featureSet":"` + FeatureSet + `","weights":{"made.up":1}}`,
		`{"featureSet":"` + FeatureSet + `","weights":{"bias":1000}}`,
		`not json`,
	} {
		if _, err := ParseWeights(1, []byte(bad)); err == nil {
			t.Fatalf("accepted %s", bad)
		}
	}
}

func TestExplainTopContributions(t *testing.T) {
	m := Prior()
	m.Weights[FAnomalyForestScore] = 3
	m.Weights[FGitOpsManaged] = -1
	v := Extract(Input{Severity: "warning", GitOpsManaged: true, Anomaly: &domain.AnomalySignal{Score: 0.5}}, time.Now())
	got := m.Explain(v, 2)
	if len(got) != 2 || got[0].Feature != "severity.warning" || got[1].Feature != "anomaly.forest-score" || got[1].Contribution != 1.5 {
		t.Fatalf("unexpected contributions %+v", got)
	}
	all := m.Explain(v, -1)
	if len(all) != 3 || all[2].Feature != "gitops-managed" || all[2].Contribution != -1 {
		t.Fatalf("unexpected full explanation %+v", all)
	}
	for _, c := range all {
		if c.Feature == "bias" {
			t.Fatal("bias must not be listed as a contribution")
		}
	}
}

func TestLearnerUpdateReturnsPrequentialPrediction(t *testing.T) {
	l := NewLearner(Prior(), DefaultTrainConfig())
	e := syntheticExamples(1, -1)[0]
	if p := l.Update(e); p != Prior().Score(e.X) {
		t.Fatalf("first prediction %v must be the starting model's score", p)
	}
	if l.Model().Weights == Prior().Weights {
		t.Fatal("an update must move the weights")
	}
}
