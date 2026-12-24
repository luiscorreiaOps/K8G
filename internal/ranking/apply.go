package ranking

import (
	"context"
	"fmt"
	"sort"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/graph"
	"github.com/luiscorreiaOps/K8G/internal/incidents"
)

// Ranking scopes. Within-severity (the default) reorders items only among
// equal severities, so severity order is preserved; global orders by score
// alone and is an explicit operator choice.
const (
	ScopeWithinSeverity = "within-severity"
	ScopeGlobal         = "global"
)

// ValidScope reports whether s is a supported scope.
func ValidScope(s string) bool { return s == ScopeWithinSeverity || s == ScopeGlobal }

// DefaultTopK is the number of contributions attached to each Rank.
const DefaultTopK = 3

// maxBlastRadiusIncidents bounds graph traversals per report; incidents
// beyond it get a zero blast-radius feature.
const maxBlastRadiusIncidents = 200

// HistoryLookup returns persisted history for an incident; nil means none.
type HistoryLookup func(ctx context.Context, incidentID string, root domain.ResourceRef) (History, error)

// Ranker scores a report with one model.
type Ranker struct {
	Model   Model
	Scope   string
	TopK    int
	Now     time.Time
	History HistoryLookup
}

// ScoredIncident is one of the report's incidents with the vector it was
// scored with, for feature snapshots.
type ScoredIncident struct {
	IncidentID string
	Vector     Vector
	Score      float64
}

// Apply attaches signals (by Finding ID) and a Rank to every finding and
// incident in report, then reorders them by scope. Severity is never
// changed and nothing is removed. When the report has no incidents
// (scan, investigate), incidents are grouped internally for context only.
func (r Ranker) Apply(ctx context.Context, report *domain.Report, signals map[string]domain.AnomalySignal) ([]ScoredIncident, error) {
	if !ValidScope(r.Scope) {
		return nil, fmt.Errorf("ranking: unknown scope %q", r.Scope)
	}
	topK := r.TopK
	if topK <= 0 {
		topK = DefaultTopK
	}
	for i := range report.Findings {
		if s, ok := signals[report.Findings[i].ID]; ok {
			signal := s
			report.Findings[i].AnomalySignal = &signal
		}
	}
	groups := report.Incidents
	if len(groups) == 0 {
		groups = incidents.Group(*report)
	}
	findingIndex := make(map[string]int, len(report.Findings))
	for i, f := range report.Findings {
		findingIndex[f.ID] = i
	}
	type incidentContext struct {
		history   History
		blast     int
		uncertain bool
		input     Input
	}
	byFinding := make(map[string]*incidentContext, len(report.Findings))
	contexts := make([]*incidentContext, len(groups))
	for gi, inc := range groups {
		c := &incidentContext{}
		if r.History != nil {
			h, err := r.History(ctx, inc.ID, inc.Resource)
			if err != nil {
				return nil, err
			}
			c.history = h
		}
		if gi < maxBlastRadiusIncidents {
			br := graph.CalculateBlastRadius(report.Topology, inc.Resource.Key(), report.Coverage)
			c.blast, c.uncertain = br.TotalCount, br.Uncertain
		}
		in := Input{Severity: inc.Severity, Completeness: inc.Status, Resource: inc.Resource, History: c.history, BlastRadius: c.blast, BlastUncertain: c.uncertain, IncidentFindings: len(inc.FindingRefs)}
		var primary *domain.Finding
		for _, id := range inc.FindingRefs {
			fi, ok := findingIndex[id]
			if !ok {
				continue
			}
			f := &report.Findings[fi]
			byFinding[id] = c
			if confidenceValue(f.Confidence) > confidenceValue(in.Confidence) || in.Confidence == "" {
				in.Confidence = f.Confidence
			}
			in.GitOpsManaged = in.GitOpsManaged || f.GitOpsManaged
			in.Anomaly = strongerSignal(in.Anomaly, f.AnomalySignal)
			// The primary finding names the incident's analyzer feature:
			// advisory severities count at most at the advisory cap.
			fs, ps := domain.EffectiveSeverity(*f, report.AdvisorySeverityCap), ""
			if primary != nil {
				ps = domain.EffectiveSeverity(*primary, report.AdvisorySeverityCap)
			}
			if primary == nil || severityOrder(fs) < severityOrder(ps) || severityOrder(fs) == severityOrder(ps) && f.ID < primary.ID {
				primary = f
			}
		}
		if primary != nil {
			in.Analyzer = primary.Analyzer
		} else if len(inc.Rules) > 0 {
			in.Analyzer = inc.Rules[0]
		}
		c.input = in
		contexts[gi] = c
	}
	for i := range report.Findings {
		f := &report.Findings[i]
		// An advisory finding's severity counts at most at the report's
		// advisory cap, as in incidents (domain.EffectiveSeverity).
		in := Input{Severity: domain.EffectiveSeverity(*f, report.AdvisorySeverityCap), Confidence: f.Confidence, Completeness: f.Completeness, Analyzer: f.Analyzer, Resource: f.Resource, GitOpsManaged: f.GitOpsManaged, Anomaly: f.AnomalySignal}
		if c := byFinding[f.ID]; c != nil {
			in.History, in.BlastRadius, in.BlastUncertain, in.IncidentFindings = c.history, c.blast, c.uncertain, c.input.IncidentFindings
		}
		f.Rank = r.Model.Rank(Extract(in, r.Now), r.Scope, topK)
	}
	var scored []ScoredIncident
	if len(report.Incidents) > 0 {
		for i := range report.Incidents {
			v := Extract(contexts[i].input, r.Now)
			report.Incidents[i].Rank = r.Model.Rank(v, r.Scope, topK)
			scored = append(scored, ScoredIncident{IncidentID: report.Incidents[i].ID, Vector: v, Score: report.Incidents[i].Rank.Score})
		}
	}
	findingOrder := orderBy(len(report.Findings), r.Scope, func(i int) (string, float64) {
		return report.Findings[i].Severity, report.Findings[i].Rank.Score
	})
	report.Findings = permute(report.Findings, findingOrder)
	incidentOrder := orderBy(len(report.Incidents), r.Scope, func(i int) (string, float64) {
		return report.Incidents[i].Severity, report.Incidents[i].Rank.Score
	})
	report.Incidents = permute(report.Incidents, incidentOrder)
	return scored, nil
}

// Order sorts n items by scope: within-severity by severity, then score
// descending; global by score descending, then severity. Remaining ties keep
// the input order.
func orderBy(n int, scope string, key func(int) (string, float64)) []int {
	idx := make([]int, n)
	for i := range idx {
		idx[i] = i
	}
	sort.SliceStable(idx, func(a, b int) bool {
		sa, xa := key(idx[a])
		sb, xb := key(idx[b])
		ra, rb := severityOrder(sa), severityOrder(sb)
		if scope == ScopeGlobal {
			if xa != xb {
				return xa > xb
			}
			return ra < rb
		}
		if ra != rb {
			return ra < rb
		}
		return xa > xb
	})
	return idx
}

func permute[T any](items []T, order []int) []T {
	if len(items) == 0 {
		return items
	}
	out := make([]T, len(items))
	for i, j := range order {
		out[i] = items[j]
	}
	return out
}

func severityOrder(s string) int {
	switch s {
	case "critical":
		return 0
	case "warning":
		return 1
	case "info":
		return 2
	}
	return 3
}

// ReorderFindings orders findings by scope using their existing Rank
// scores (zero when unranked), keeping input order for ties. Callers that
// hand findings to the planner, which treats Findings[0] as the primary
// finding, reorder within severity first so a global ranking never makes a
// lower-severity finding primary.
func ReorderFindings(findings []domain.Finding, scope string) []domain.Finding {
	order := orderBy(len(findings), scope, func(i int) (string, float64) {
		var score float64
		if findings[i].Rank != nil {
			score = findings[i].Rank.Score
		}
		return findings[i].Severity, score
	})
	return permute(findings, order)
}
