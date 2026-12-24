package ranking

import "fmt"

// Gates are the champion/challenger promotion conditions.
type Gates struct {
	// MinLabels is the minimum number of effective labels (after guards).
	MinLabels int
	// Margin is how much worse than the champion, in AUC and in NDCG@10, a
	// candidate may be on the holdout and still be promoted.
	Margin float64
	// MinAUC is an absolute floor on the candidate's holdout AUC. Without
	// it a candidate that orders the holdout worse than chance would be
	// promoted whenever the champion is equally bad on the same labels.
	MinAUC float64
	// MinActors is the fewest distinct operator actors the operator labels
	// must come from, when there are any; MinSources the fewest distinct
	// label sources. A candidate below either is stored as rejected. 1 asks
	// nothing more than one source or actor.
	MinActors  int
	MinSources int
}

// Bounds on Gates.
const (
	MinMinLabels = 10
	MaxMinLabels = 5000
	MaxMargin    = 0.1
	// MinMinAUC keeps the floor at least at chance level.
	MinMinAUC = 0.5
	MaxMinAUC = 0.95
	// MaxMinActors and MaxMinSources bound the provenance gates; there are
	// three label sources.
	MaxMinActors  = 20
	MaxMinSources = 3
	// MinHoldoutPerClass is the fewest distinct incidents with an
	// actionable label and with a noise label the holdout must each contain
	// for its AUC to mean anything.
	MinHoldoutPerClass = 3
)

// DefaultGates returns the defaults documented in docs/ai/ranking.md.
func DefaultGates() Gates {
	return Gates{MinLabels: 30, Margin: 0.02, MinAUC: 0.6, MinActors: 1, MinSources: 1}
}

// Validate rejects gates outside the documented bounds.
func (g Gates) Validate() error {
	if g.MinLabels < MinMinLabels || g.MinLabels > MaxMinLabels {
		return fmt.Errorf("ranking: minimum labels must be within [%d, %d]", MinMinLabels, MaxMinLabels)
	}
	if !(g.Margin >= 0 && g.Margin <= MaxMargin) {
		return fmt.Errorf("ranking: promotion margin must be within [0, %g]", MaxMargin)
	}
	if !(g.MinAUC >= MinMinAUC && g.MinAUC <= MaxMinAUC) {
		return fmt.Errorf("ranking: minimum holdout AUC must be within [%g, %g]", MinMinAUC, MaxMinAUC)
	}
	if g.MinActors < 1 || g.MinActors > MaxMinActors {
		return fmt.Errorf("ranking: minimum actors must be within [1, %d]", MaxMinActors)
	}
	if g.MinSources < 1 || g.MinSources > MaxMinSources {
		return fmt.Errorf("ranking: minimum label sources must be within [1, %d]", MaxMinSources)
	}
	return nil
}

// provenance returns why the labels' origin does not meet MinActors or
// MinSources; empty when it does.
func (g Gates) provenance(r GuardReport) string {
	switch {
	case r.DistinctActors > 0 && r.DistinctActors < g.MinActors:
		return fmt.Sprintf("operator labels come from %d actor(s), %d required", r.DistinctActors, g.MinActors)
	case r.DistinctSources < g.MinSources:
		return fmt.Sprintf("labels come from %d source(s), %d required", r.DistinctSources, g.MinSources)
	}
	return ""
}

// Evaluation is the outcome of training and gating one candidate.
type Evaluation struct {
	// Candidate is trained on every example; it is what gets stored.
	Candidate Model `json:"-"`
	// CandidateMetrics come from the same recipe trained on the
	// chronological training split and scored on the holdout.
	CandidateMetrics Metrics `json:"candidate"`
	// ChampionMetrics score the current champion on the same holdout.
	ChampionMetrics Metrics `json:"champion"`
	ChampionVersion int     `json:"championVersion"`
	Labels          int     `json:"labels"`
	TrainSize       int     `json:"trainSize"`
	HoldoutSize     int     `json:"holdoutSize"`
	Promote         bool    `json:"promote"`
	Reason          string  `json:"reason"`
	// trained is set once Candidate holds trained weights; an evaluation
	// stopped earlier has nothing worth storing.
	trained bool
}

// EvaluateCandidate trains a candidate from examples (chronological order)
// and decides whether it may replace champion. The champion is the active
// model, or the prior when none is active. A candidate is promoted only if
// there are at least MinLabels examples, both classes appear in the
// training split, the holdout holds at least MinHoldoutPerClass distinct
// incidents of each class, its holdout AUC reaches MinAUC, and its holdout AUC and
// NDCG@10 are each no more than Margin below the champion's.
//
// The champion may have been trained on labels now in the holdout, which
// favors it; the gate errs toward keeping the current model.
func EvaluateCandidate(examples []Example, champion Model, cfg TrainConfig, g Gates) Evaluation {
	ev := Evaluation{Labels: len(examples), ChampionVersion: champion.Version}
	if len(examples) < g.MinLabels {
		ev.Reason = fmt.Sprintf("%d labels, %d required", len(examples), g.MinLabels)
		return ev
	}
	train, holdout := TimeSplit(examples)
	ev.TrainSize, ev.HoldoutSize = len(train), len(holdout)
	if !bothClasses(train) {
		ev.Reason = "training split must contain actionable and noise labels"
		return ev
	}
	if pos, neg := incidentClassCounts(holdout); pos < MinHoldoutPerClass || neg < MinHoldoutPerClass {
		ev.Reason = fmt.Sprintf("holdout has %d actionable and %d noise incidents, %d of each required", pos, neg, MinHoldoutPerClass)
		return ev
	}
	ev.Candidate = Train(examples, cfg)
	ev.trained = true
	ev.CandidateMetrics = Evaluate(Train(train, cfg), holdout)
	ev.ChampionMetrics = Evaluate(champion, holdout)
	c, h := ev.CandidateMetrics, ev.ChampionMetrics
	switch {
	case c.AUC < g.MinAUC:
		ev.Reason = fmt.Sprintf("holdout AUC %.4f is below the floor %.4f", c.AUC, g.MinAUC)
	case c.AUC < h.AUC-g.Margin:
		ev.Reason = fmt.Sprintf("holdout AUC %.4f is below champion %.4f by more than %.4f", c.AUC, h.AUC, g.Margin)
	case c.NDCG10 < h.NDCG10-g.Margin:
		ev.Reason = fmt.Sprintf("holdout NDCG@10 %.4f is below champion %.4f by more than %.4f", c.NDCG10, h.NDCG10, g.Margin)
	default:
		ev.Promote = true
		ev.Reason = fmt.Sprintf("holdout AUC %.4f (champion %.4f), NDCG@10 %.4f (champion %.4f)", c.AUC, h.AUC, c.NDCG10, h.NDCG10)
	}
	return ev
}

// incidentClassCounts counts distinct incidents with an actionable label and
// with a noise label; an incident labeled both ways counts in each. An
// example without an incident ID counts on its own.
func incidentClassCounts(examples []Example) (pos, neg int) {
	type key struct {
		incident string
		y        float64
	}
	seen := map[key]bool{}
	for _, e := range examples {
		if e.IncidentID != "" {
			k := key{e.IncidentID, e.Y}
			if seen[k] {
				continue
			}
			seen[k] = true
		}
		if e.Y == 1 {
			pos++
		} else {
			neg++
		}
	}
	return pos, neg
}

func bothClasses(examples []Example) bool {
	var pos, neg bool
	for _, e := range examples {
		if e.Y == 1 {
			pos = true
		} else {
			neg = true
		}
	}
	return pos && neg
}
