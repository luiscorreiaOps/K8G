package ranking

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"sort"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
)

// PriorVersion is the version reported for the built-in prior model.
const PriorVersion = 0

// Model is a logistic regression over Vector. Version 0 is the prior.
type Model struct {
	Version int
	Weights [NumFeatures]float64
}

// Prior returns the cold-start model. Only severity carries weight, so
// every item of one severity scores the same and a higher severity always
// scores higher: ranking with the prior reproduces severity order
// (critical 0.88, warning 0.50, info 0.12).
func Prior() Model {
	var m Model
	m.Weights[FBias] = -2
	m.Weights[FSeverityCritical] = 4
	m.Weights[FSeverityWarning] = 2
	return m
}

// Logit returns the model's log-odds for v.
func (m Model) Logit(v Vector) float64 {
	var z float64
	for i := range v {
		z += m.Weights[i] * v[i]
	}
	return z
}

// Score returns the probability that v is actionable.
func (m Model) Score(v Vector) float64 { return sigmoid(m.Logit(v)) }

// Explain returns the k largest per-feature terms of v's logit by absolute
// value (ties by feature name). The bias is left out: it is the same for
// every item and explains nothing about one.
func (m Model) Explain(v Vector, k int) []domain.RankContribution {
	out := make([]domain.RankContribution, 0, NumFeatures)
	for i := range v {
		if i == FBias || v[i] == 0 || m.Weights[i] == 0 {
			continue
		}
		out = append(out, domain.RankContribution{Feature: FeatureNames[i], Value: round6(v[i]), Contribution: round6(m.Weights[i] * v[i])})
	}
	sort.Slice(out, func(a, b int) bool {
		ca, cb := math.Abs(out[a].Contribution), math.Abs(out[b].Contribution)
		if ca != cb {
			return ca > cb
		}
		return out[a].Feature < out[b].Feature
	})
	if k >= 0 && len(out) > k {
		out = out[:k]
	}
	return out
}

// Rank builds the domain.Rank for v under scope.
func (m Model) Rank(v Vector, scope string, topK int) *domain.Rank {
	return &domain.Rank{Score: round6(m.Score(v)), ModelVersion: m.Version, Scope: scope, Contributions: m.Explain(v, topK)}
}

type weightsDocument struct {
	FeatureSet string             `json:"featureSet"`
	Weights    map[string]float64 `json:"weights"`
}

// MarshalWeights encodes the weights as a named, feature-set-tagged JSON
// document (keys sorted).
func (m Model) MarshalWeights() ([]byte, error) {
	doc := weightsDocument{FeatureSet: FeatureSet, Weights: make(map[string]float64, NumFeatures)}
	for i, w := range m.Weights {
		doc.Weights[FeatureNames[i]] = w
	}
	return json.Marshal(doc)
}

// ParseWeights decodes MarshalWeights output. A different feature set, an
// unknown, missing or repeated feature, a repeated or unknown key, trailing
// data, or a weight that is not finite or lies outside ±MaxWeightBound is an
// error, so an edited or foreign row cannot load.
func ParseWeights(version int, raw []byte) (Model, error) {
	if err := evidence.RejectDuplicates(raw); err != nil {
		return Model{}, fmt.Errorf("ranking: model weights: %w", err)
	}
	var doc weightsDocument
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(&doc); err != nil || d.More() {
		return Model{}, errors.New("ranking: invalid model weights JSON")
	}
	if doc.FeatureSet != FeatureSet {
		return Model{}, fmt.Errorf("ranking: model feature set %q is not %q", doc.FeatureSet, FeatureSet)
	}
	if len(doc.Weights) != NumFeatures {
		return Model{}, fmt.Errorf("ranking: model has %d weights, %d expected", len(doc.Weights), NumFeatures)
	}
	m := Model{Version: version}
	for name, w := range doc.Weights {
		i, ok := featureIndex[name]
		if !ok {
			return Model{}, fmt.Errorf("ranking: model has unknown feature %q", name)
		}
		if math.IsNaN(w) || math.IsInf(w, 0) || math.Abs(w) > MaxWeightBound {
			return Model{}, fmt.Errorf("ranking: model weight %q out of bounds", name)
		}
		m.Weights[i] = w
	}
	return m, nil
}

// Bounds on TrainConfig. They keep a single run from moving weights far on
// little data and keep stored models within a range ParseWeights accepts.
const (
	MinLearningRate = 0.001
	MaxLearningRate = 0.5
	MaxL2           = 1.0
	MaxEpochs       = 20
	// MinWeightBound keeps the prior's largest weight representable.
	MinWeightBound = 4.0
	MaxWeightBound = 20.0
)

// TrainConfig configures the AdaGrad learner.
type TrainConfig struct {
	// LearningRate is AdaGrad's base step size.
	LearningRate float64
	// L2 pulls weights toward the prior, not toward zero, so a model trained
	// on few labels stays close to severity order.
	L2 float64
	// WeightBound clips every weight to [-WeightBound, WeightBound].
	WeightBound float64
	// Epochs is the number of passes over the labels in time order.
	Epochs int
}

// DefaultTrainConfig returns the defaults documented in docs/ai/ranking.md.
func DefaultTrainConfig() TrainConfig {
	return TrainConfig{LearningRate: 0.3, L2: 0.001, WeightBound: 8, Epochs: 10}
}

// Validate rejects a configuration outside the documented bounds.
func (c TrainConfig) Validate() error {
	switch {
	case !(c.LearningRate >= MinLearningRate && c.LearningRate <= MaxLearningRate):
		return fmt.Errorf("ranking: learning rate must be within [%g, %g]", MinLearningRate, MaxLearningRate)
	case !(c.L2 >= 0 && c.L2 <= MaxL2):
		return fmt.Errorf("ranking: L2 must be within [0, %g]", MaxL2)
	case !(c.WeightBound >= MinWeightBound && c.WeightBound <= MaxWeightBound):
		return fmt.Errorf("ranking: weight bound must be within [%g, %g]", MinWeightBound, MaxWeightBound)
	case c.Epochs < 1 || c.Epochs > MaxEpochs:
		return fmt.Errorf("ranking: epochs must be within [1, %d]", MaxEpochs)
	}
	return nil
}

// Example is one weighted training label.
type Example struct {
	FeedbackID int64
	IncidentID string
	Source     string
	Actor      string
	At         time.Time
	X          Vector
	// Y is 1 for actionable, 0 for noise.
	Y float64
	// Weight scales the example's gradient, in (0, 1].
	Weight float64
}

// Learner is an online logistic regression trained with AdaGrad and an L2
// penalty centered on the prior. It is deterministic: the same examples in
// the same order produce the same weights.
type Learner struct {
	cfg    TrainConfig
	center [NumFeatures]float64
	w      [NumFeatures]float64
	g2     [NumFeatures]float64
}

// NewLearner starts a learner at start's weights, clipped to the bound.
func NewLearner(start Model, cfg TrainConfig) *Learner {
	l := &Learner{cfg: cfg, center: Prior().Weights, w: start.Weights}
	for i := range l.w {
		l.w[i] = math.Max(-cfg.WeightBound, math.Min(cfg.WeightBound, l.w[i]))
	}
	return l
}

const adagradEpsilon = 1e-8

// Update applies one AdaGrad step for e and returns the probability the
// model assigned to e before the step (a prequential prediction).
func (l *Learner) Update(e Example) float64 {
	var z float64
	for i := range e.X {
		z += l.w[i] * e.X[i]
	}
	p := sigmoid(z)
	residual := e.Weight * (p - e.Y)
	for i := range l.w {
		g := residual*e.X[i] + l.cfg.L2*(l.w[i]-l.center[i])
		if g == 0 {
			continue
		}
		l.g2[i] += g * g
		l.w[i] -= l.cfg.LearningRate * g / (math.Sqrt(l.g2[i]) + adagradEpsilon)
		l.w[i] = math.Max(-l.cfg.WeightBound, math.Min(l.cfg.WeightBound, l.w[i]))
	}
	return p
}

// Model returns the learner's current weights as a model with version 0;
// the store assigns versions.
func (l *Learner) Model() Model { return Model{Weights: l.w} }

// Train fits a model from the prior over examples, in the given order, for
// cfg.Epochs passes.
func Train(examples []Example, cfg TrainConfig) Model {
	l := NewLearner(Prior(), cfg)
	for epoch := 0; epoch < cfg.Epochs; epoch++ {
		for _, e := range examples {
			l.Update(e)
		}
	}
	return l.Model()
}

func sigmoid(z float64) float64 {
	if z >= 0 {
		return 1 / (1 + math.Exp(-z))
	}
	ez := math.Exp(z)
	return ez / (1 + ez)
}

func round6(x float64) float64 { return math.Round(x*1e6) / 1e6 }
