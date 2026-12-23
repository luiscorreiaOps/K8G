package console

import (
	"context"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/analyzers"
	"github.com/luiscorreiaOps/K8G/internal/changes"
	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/graph"
	"github.com/luiscorreiaOps/K8G/internal/incidents"
	"github.com/luiscorreiaOps/K8G/internal/planner"
)

// Analyze builds a Snapshot from a collected bundle, as scan does:
// findings, incidents and topology.
func Analyze(b domain.Bundle, took time.Duration, notes []string) *Snapshot {
	r := analyzers.Analyze(b)
	r.Incidents = incidents.Group(r)
	return &Snapshot{Bundle: b, Report: r, Took: took, Notes: notes}
}

// Investigate runs the deterministic, bounded investigation of target on
// snap, as investigate does without a model or external probes.
func Investigate(ctx context.Context, snap *Snapshot, target string) (domain.Report, error) {
	all := snap.Report.Findings
	r := snap.Report
	r.Incidents = nil
	r, ref, err := graph.Scope(r, target)
	if err != nil {
		return domain.Report{}, err
	}
	inv, err := planner.RunBounded(ctx, snap.Bundle, r, nil, 2)
	if err != nil {
		return domain.Report{}, err
	}
	r.Investigation = &inv
	r.Investigation.RecentChanges = changes.ForTarget(snap.Bundle, r.Topology, all, ref.Key(), changes.DefaultWindow)
	return r, nil
}
