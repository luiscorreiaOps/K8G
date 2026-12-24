package incidentreport

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/luiscorreiaOps/K8G/internal/incidentstore"
	"github.com/luiscorreiaOps/K8G/internal/sre"
)

// Load reads the Input for incident id from store: the incident row (an
// error wrapping sql.ErrNoRows when it does not exist), its newest
// MaxInvestigations investigations, its newest MaxRemediations remediation
// attempts, its ranking labels and its case when a person recorded
// something on it (a case with only K8G's observed events restates what
// the incident record already says).
func Load(ctx context.Context, store *incidentstore.Store, id string) (Input, error) {
	var in Input
	var err error
	if in.Record, err = store.Get(ctx, id); err != nil {
		return in, err
	}
	if in.Investigations, err = store.InvestigationHistory(ctx, id, MaxInvestigations); err != nil {
		return in, fmt.Errorf("cannot read investigation history: %w", err)
	}
	if in.Remediations, err = store.ListRemediations(ctx, incidentstore.RemediationFilter{IncidentID: id, Limit: MaxRemediations}); err != nil {
		return in, fmt.Errorf("cannot read remediations: %w", err)
	}
	if in.Feedback, err = store.IncidentFeedback(ctx, id); err != nil {
		return in, fmt.Errorf("cannot read ranking labels: %w", err)
	}
	c, err := sre.LoadCase(ctx, store, id)
	switch {
	case errors.Is(err, sre.ErrInvalidIncidentID), errors.Is(err, sre.ErrNoCase):
	case err != nil:
		return in, fmt.Errorf("cannot read the case: %w", err)
	case slices.ContainsFunc(c.Timeline, func(e sre.Event) bool { return !e.Observed() }):
		in.Case = &c
	}
	return in, nil
}
