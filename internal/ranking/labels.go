package ranking

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"sort"
	"strings"
	"time"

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

// ValidateActor accepts an actor identity made of ASCII letters, digits and
// . _ @ : + - / =, so look-alike characters cannot imitate another actor.
// An actor is still a claim: the event log records the operating-system
// user that ran the command beside it.
func ValidateActor(actor string) error {
	if actor == "" {
		return errors.New("an actor identity is required")
	}
	for _, r := range actor {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("._@:+-/=", r)) {
			return fmt.Errorf("actor %q may contain only ASCII letters, digits and . _ @ : + - / =", actor)
		}
	}
	return nil
}

// sourceWeights are the only label sources training reads, with the most
// weight a label of each may carry; a stored weight above it is lowered.
var sourceWeights = map[string]float64{
	SourceOperator:            WeightOperator,
	SourceRemediationVerified: WeightRemediationVerified,
	SourceQuickResolve:        WeightQuickResolve,
}

// GuardConfig bounds how much any single incident or actor can move the
// model.
type GuardConfig struct {
	// MaxIncidentWeight caps the summed weight of one incident fingerprint's
	// labels.
	MaxIncidentWeight float64
	// ActorShare caps, when operator labels come from two or more actors,
	// each actor's summed weight at ActorShare of all operator weight (an
	// actor below actorFloor is never scaled), and
	// caps the actors first seen within BurstWindow together at ActorShare
	// of the weight of the actors seen before it. 0 turns both caps off.
	ActorShare float64
	// BurstWindow is the window before the newest operator label that
	// counts as recent: actors whose first label is recent are new. More
	// recent operator labels than older ones, or at least BurstNewActors
	// new actors, are a burst, which holds automatic promotion. 0 turns
	// both off.
	BurstWindow time.Duration
}

// BurstNewActors is how many actors giving their first label within the
// burst window make a burst on their own, even with no older labels to
// compare with: a team starting together, or made-up actor names.
const BurstNewActors = 3

// actorFloor is the operator weight below which one actor is never scaled
// by the per-actor cap: with a handful of labels, one person giving most
// of them is normal.
const actorFloor = 10

// Bounds on GuardConfig.
const (
	MinActorShare  = 0.1
	MaxActorShare  = 0.9
	MinBurstWindow = time.Hour
	MaxBurstWindow = 30 * 24 * time.Hour
	// maxActorSummaries bounds the actors listed in a GuardReport.
	maxActorSummaries = 20
)

// DefaultGuards returns the defaults documented in docs/ai/ranking.md.
func DefaultGuards() GuardConfig {
	return GuardConfig{MaxIncidentWeight: 1, ActorShare: 0.5, BurstWindow: 24 * time.Hour}
}

// Validate rejects guards outside the documented bounds; 0 is off.
func (g GuardConfig) Validate() error {
	if g.ActorShare != 0 && !(g.ActorShare >= MinActorShare && g.ActorShare <= MaxActorShare) {
		return fmt.Errorf("ranking: actor share must be off or within [%g, %g]", MinActorShare, MaxActorShare)
	}
	if g.BurstWindow != 0 && (g.BurstWindow < MinBurstWindow || g.BurstWindow > MaxBurstWindow) {
		return fmt.Errorf("ranking: burst window must be off or within [%s, %s]", MinBurstWindow, MaxBurstWindow)
	}
	return nil
}

// SourceSummary counts the effective labels of one source.
type SourceSummary struct {
	Source string  `json:"source"`
	Labels int     `json:"labels"`
	Weight float64 `json:"weight"`
}

// ActorSummary counts the effective operator labels of one actor.
type ActorSummary struct {
	Actor  string  `json:"actor"`
	Labels int     `json:"labels"`
	Weight float64 `json:"weight"`
	// New is set for an actor whose first label is within the burst window.
	New bool `json:"new,omitempty"`
}

// GuardReport counts what BuildExamples dropped or scaled and where the
// labels came from.
type GuardReport struct {
	Skipped         int `json:"skipped"`
	Overridden      int `json:"overridden"`
	IncidentsCapped int `json:"incidentsCapped"`
	ActorsCapped    int `json:"actorsCapped"`
	// NewActorsCapped is set when the actors first seen within the burst
	// window were scaled down together.
	NewActorsCapped bool `json:"newActorsCapped,omitempty"`
	// Unrecorded and Altered count stored labels left out because the
	// ranking event log has no event for them or a different content.
	Unrecorded       int `json:"unrecorded"`
	Altered          int `json:"altered"`
	EffectiveLabels  int `json:"effectiveLabels"`
	ActionableLabels int `json:"actionableLabels"`
	DistinctSources  int `json:"distinctSources"`
	DistinctActors   int `json:"distinctActors"`
	NewActors        int `json:"newActors"`
	// RecentOperatorLabels were recorded within the burst window before
	// the newest operator label, OlderOperatorLabels before it.
	RecentOperatorLabels int `json:"recentOperatorLabels"`
	OlderOperatorLabels  int `json:"olderOperatorLabels"`
	// Burst explains why automatic promotion is held; empty when it is not.
	Burst   string          `json:"burst,omitempty"`
	Sources []SourceSummary `json:"sources"`
	// Actors lists operator actors by effective label count, at most
	// maxActorSummaries; ActorsOmitted counts the rest.
	Actors        []ActorSummary `json:"actors"`
	ActorsOmitted int            `json:"actorsOmitted,omitempty"`
}

// BuildExamples turns stored labels (in chronological order) into weighted
// training examples, applying the guards in order:
//
//  1. labels with another feature set, an unreadable vector, an unknown
//     source or no weight are skipped; a weight above its source's is
//     lowered to it;
//  2. an incident with any operator label keeps only its operator labels;
//  3. one incident's labels are scaled to sum to at most MaxIncidentWeight;
//  4. operator actors first seen within BurstWindow are scaled together to
//     at most ActorShare of the weight of the actors seen before;
//  5. with two or more operator actors, each is scaled to at most
//     ActorShare of all operator weight, or actorFloor if that is more.
//
// The returned examples keep the input order.
func BuildExamples(records []incidentstore.FeedbackRecord, g GuardConfig) ([]Example, GuardReport) {
	report := GuardReport{Sources: []SourceSummary{}, Actors: []ActorSummary{}}
	explicit := map[string]bool{}
	for _, r := range records {
		if r.Source == SourceOperator {
			explicit[r.IncidentID] = true
		}
	}
	examples := make([]Example, 0, len(records))
	for _, r := range records {
		var x Vector
		maxWeight, known := sourceWeights[r.Source]
		if !known || r.FeatureSet != FeatureSet || json.Unmarshal(r.Features, &x) != nil || x[FBias] != 1 || (r.Label != LabelActionable && r.Label != LabelNoise) {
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
		w = math.Min(w, maxWeight)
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
	newActors := capNewActors(examples, g, &report)
	capActors(examples, g, &report)
	report.EffectiveLabels = len(examples)
	summarize(examples, newActors, &report)
	return examples, report
}

// capNewActors applies guard 4 and records recent and older operator
// labels and the burst. It returns the new actors.
func capNewActors(examples []Example, g GuardConfig, report *GuardReport) map[string]bool {
	newActors := map[string]bool{}
	if g.BurstWindow <= 0 {
		return newActors
	}
	var newest time.Time
	first := map[string]time.Time{}
	for _, e := range examples {
		if e.Source != SourceOperator {
			continue
		}
		if e.At.After(newest) {
			newest = e.At
		}
		if f, ok := first[e.Actor]; !ok || e.At.Before(f) {
			first[e.Actor] = e.At
		}
	}
	if newest.IsZero() {
		return newActors
	}
	cutoff := newest.Add(-g.BurstWindow)
	for actor, f := range first {
		if f.After(cutoff) {
			newActors[actor] = true
		}
	}
	var newWeight, establishedWeight float64
	for _, e := range examples {
		if e.Source != SourceOperator {
			continue
		}
		if e.At.After(cutoff) {
			report.RecentOperatorLabels++
		} else {
			report.OlderOperatorLabels++
		}
		if newActors[e.Actor] {
			newWeight += e.Weight
		} else {
			establishedWeight += e.Weight
		}
	}
	switch {
	case report.OlderOperatorLabels > 0 && report.RecentOperatorLabels > report.OlderOperatorLabels:
		report.Burst = fmt.Sprintf("%d of %d operator labels were recorded in the %s before the newest one", report.RecentOperatorLabels, report.RecentOperatorLabels+report.OlderOperatorLabels, g.BurstWindow)
	case len(newActors) >= BurstNewActors:
		report.Burst = fmt.Sprintf("%d actors gave their first label in the %s before the newest one", len(newActors), g.BurstWindow)
	}
	if g.ActorShare > 0 && establishedWeight > 0 && newWeight > g.ActorShare*establishedWeight {
		scale := g.ActorShare * establishedWeight / newWeight
		for i := range examples {
			if examples[i].Source == SourceOperator && newActors[examples[i].Actor] {
				examples[i].Weight *= scale
			}
		}
		report.NewActorsCapped = true
	}
	return newActors
}

// capActors applies guard 5.
func capActors(examples []Example, g GuardConfig, report *GuardReport) {
	if g.ActorShare <= 0 {
		return
	}
	perActor := map[string]float64{}
	var operatorTotal float64
	for _, e := range examples {
		if e.Source == SourceOperator {
			perActor[e.Actor] += e.Weight
			operatorTotal += e.Weight
		}
	}
	if len(perActor) < 2 {
		return
	}
	actorCap := math.Max(g.ActorShare*operatorTotal, actorFloor)
	actorScale := map[string]float64{}
	for actor, sum := range perActor {
		if sum > actorCap {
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
}

func summarize(examples []Example, newActors map[string]bool, report *GuardReport) {
	sources := map[string]*SourceSummary{}
	actors := map[string]*ActorSummary{}
	for _, e := range examples {
		if e.Y == 1 {
			report.ActionableLabels++
		}
		s := sources[e.Source]
		if s == nil {
			s = &SourceSummary{Source: e.Source}
			sources[e.Source] = s
		}
		s.Labels++
		s.Weight += e.Weight
		if e.Source != SourceOperator {
			continue
		}
		a := actors[e.Actor]
		if a == nil {
			a = &ActorSummary{Actor: e.Actor, New: newActors[e.Actor]}
			actors[e.Actor] = a
		}
		a.Labels++
		a.Weight += e.Weight
	}
	for _, s := range sources {
		s.Weight = round6(s.Weight)
		report.Sources = append(report.Sources, *s)
	}
	sort.Slice(report.Sources, func(i, j int) bool { return report.Sources[i].Source < report.Sources[j].Source })
	for _, a := range actors {
		a.Weight = round6(a.Weight)
		report.Actors = append(report.Actors, *a)
		if a.New {
			report.NewActors++
		}
	}
	sort.Slice(report.Actors, func(i, j int) bool {
		if report.Actors[i].Labels != report.Actors[j].Labels {
			return report.Actors[i].Labels > report.Actors[j].Labels
		}
		return report.Actors[i].Actor < report.Actors[j].Actor
	})
	report.DistinctSources, report.DistinctActors = len(report.Sources), len(report.Actors)
	if len(report.Actors) > maxActorSummaries {
		report.ActorsOmitted = len(report.Actors) - maxActorSummaries
		report.Actors = report.Actors[:maxActorSummaries]
	}
}
