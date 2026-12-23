package incidentreport

import (
	"context"
	"fmt"

	"github.com/luiscorreiaOps/K8G/internal/incidentstore"
)

// Load reads the Input for incident id from store: the incident row (an
// error wrapping sql.ErrNoRows when it does not exist), its newest
// MaxInvestigations investigations, its newest MaxRemediations remediation
// attempts and its ranking labels.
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
	return in, nil
}
