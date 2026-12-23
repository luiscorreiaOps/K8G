package ranking

import (
	"encoding/json"
	"strings"

	"github.com/luiscorreiaOps/K8G/internal/evidence"
	"github.com/luiscorreiaOps/K8G/internal/incidentstore"
)

// Label sources and their default weights. Operator labels are explicit and
// carry full weight; implicit labels are inferred from what happened to the
// incident and carry less.
const (
	SourceOperator            = "operator"
	SourceRemediationVerified = "remediation-verified"
	SourceQuickResolve        = "quick-auto-resolve"

	WeightOperator            = 1.0
	WeightRemediationVerified = 0.5
	WeightQuickResolve        = 0.2

	LabelActionable = "actionable"
	LabelNoise      = "noise"
)

// Actors recorded for implicit labels.
const (
	ActorRemediation = "system:remediation"
	ActorLifecycle   = "system:lifecycle"
)

// MaxNoteRunes and MaxActorRunes bound operator-supplied text stored with a
// label.
const (
	MaxNoteRunes  = 256
	MaxActorRunes = 128
)

// SanitizeNote collapses whitespace, redacts secret-shaped tokens, strips
// control characters and truncates to MaxNoteRunes.
func SanitizeNote(raw string) string {
	s := strings.Join(strings.Fields(raw), " ")
	s = evidence.RedactLine(s)
	s = evidence.Safe(s)
	if r := []rune(s); len(r) > MaxNoteRunes {
		s = string(r[:MaxNoteRunes])
	}
	return strings.TrimSpace(s)
}

// SanitizeActor normalizes an actor identity the same way, without
// redaction, bounded to MaxActorRunes.
func SanitizeActor(raw string) string {
	s := evidence.Safe(strings.Join(strings.Fields(raw), " "))
	if r := []rune(s); len(r) > MaxActorRunes {
		s = string(r[:MaxActorRunes])
	}
	return strings.TrimSpace(s)
}

// GuardConfig bounds how much any single incident or actor can move the
// model.
type GuardConfig struct {
	// MaxIncidentWeight caps the summed weight of one incident fingerprint's
	// labels.
	MaxIncidentWeight float64
	// ActorShare and ActorFloor cap one operator's summed weight at
	// max(ActorShare * all operator weight, ActorFloor).
	ActorShare float64
	ActorFloor float64
}

// DefaultGuards returns the defaults documented in docs/ai/ranking.md.
func DefaultGuards() GuardConfig {
	return GuardConfig{MaxIncidentWeight: 1, ActorShare: 0.5, ActorFloor: 100}
}

// GuardReport counts what BuildExamples dropped or scaled.
type GuardReport struct {
	Skipped          int `json:"skipped"`
	Overridden       int `json:"overridden"`
	IncidentsCapped  int `json:"incidentsCapped"`
	ActorsCapped     int `json:"actorsCapped"`
	EffectiveLabels  int `json:"effectiveLabels"`
	ActionableLabels int `json:"actionableLabels"`
}

// BuildExamples turns stored labels (in chronological order) into weighted
// training examples, applying the guards in order:
//
//  1. labels with another feature set or an unreadable vector are skipped;
//  2. an incident with any operator label keeps only its operator labels;
//  3. one incident's labels are scaled to sum to at most MaxIncidentWeight;
//  4. one operator's labels are scaled to sum to at most the actor cap.
//
// The returned examples keep the input order.
func BuildExamples(records []incidentstore.FeedbackRecord, g GuardConfig) ([]Example, GuardReport) {
	var report GuardReport
	explicit := map[string]bool{}
	for _, r := range records {
		if r.Source == SourceOperator {
			explicit[r.IncidentID] = true
		}
	}
	examples := make([]Example, 0, len(records))
	for _, r := range records {
		var x Vector
		if r.FeatureSet != FeatureSet || json.Unmarshal(r.Features, &x) != nil || (r.Label != LabelActionable && r.Label != LabelNoise) {
			report.Skipped++
			continue
		}
		if r.Source != SourceOperator && explicit[r.IncidentID] {
			report.Overridden++
			continue
		}
		w := r.Weight
		if !(w > 0) {
			report.Skipped++
			continue
		}
		if w > 1 {
			w = 1
		}
		y := 0.0
		if r.Label == LabelActionable {
			y = 1
		}
		examples = append(examples, Example{FeedbackID: r.ID, IncidentID: r.IncidentID, Source: r.Source, Actor: r.Actor, At: r.CreatedAt, X: x, Y: y, Weight: w})
	}
	perIncident := map[string]float64{}
	for _, e := range examples {
		perIncident[e.IncidentID] += e.Weight
	}
	incidentScale := map[string]float64{}
	for id, sum := range perIncident {
		if g.MaxIncidentWeight > 0 && sum > g.MaxIncidentWeight {
			incidentScale[id] = g.MaxIncidentWeight / sum
			report.IncidentsCapped++
		}
	}
	for i := range examples {
		if s, ok := incidentScale[examples[i].IncidentID]; ok {
			examples[i].Weight *= s
		}
	}
	perActor := map[string]float64{}
	var operatorTotal float64
	for _, e := range examples {
		if e.Source == SourceOperator {
			perActor[e.Actor] += e.Weight
			operatorTotal += e.Weight
		}
	}
	actorCap := g.ActorShare * operatorTotal
	if actorCap < g.ActorFloor {
		actorCap = g.ActorFloor
	}
	actorScale := map[string]float64{}
	for actor, sum := range perActor {
		if actorCap > 0 && sum > actorCap {
			actorScale[actor] = actorCap / sum
			report.ActorsCapped++
		}
	}
	for i := range examples {
		if examples[i].Source != SourceOperator {
			continue
		}
		if s, ok := actorScale[examples[i].Actor]; ok {
			examples[i].Weight *= s
		}
	}
	report.EffectiveLabels = len(examples)
	for _, e := range examples {
		if e.Y == 1 {
			report.ActionableLabels++
		}
	}
	return examples, report
}
