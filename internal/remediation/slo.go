package remediation

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/observability/prometheus"
)

// maxSLOsPerTarget/maxSLONameLength/maxSLOQueryLength validate SLOs in the
// hand-editable policy file.
const maxSLOsPerTarget = 10
const maxSLONameLength = 100
const maxSLOQueryLength = 500

var validSLOCompare = map[string]bool{"gte": true, "gt": true, "lte": true, "lt": true, "eq": true}

// SLO is an operator-declared objective checked after rollout health is
// stable, since rollout health does not prove the service recovered. Query
// is evaluated once against Clients.Metrics and its single sample is
// compared to Threshold using Compare.
type SLO struct {
	Name      string  `json:"name"`
	Query     string  `json:"query"`
	Compare   string  `json:"compare"`
	Threshold float64 `json:"threshold"`
}

func (s SLO) validate() error {
	if s.Name == "" || len(s.Name) > maxSLONameLength {
		return errors.New("slo name must be non-empty and at most " + fmt.Sprint(maxSLONameLength) + " characters")
	}
	if s.Query == "" || len(s.Query) > maxSLOQueryLength {
		return errors.New("slo query must be non-empty and at most " + fmt.Sprint(maxSLOQueryLength) + " characters")
	}
	if !validSLOCompare[s.Compare] {
		return errors.New("slo compare must be one of gte/gt/lte/lt/eq")
	}
	return nil
}

// SLOQuerier is the read-only query surface checkSLOs needs; it is
// satisfied by *prometheus.Client.
type SLOQuerier interface {
	Query(ctx context.Context, query string, at time.Time) (prometheus.Result, error)
}

// checkSLOs evaluates every declared SLO after rollout verification. A
// target without SLOs is unaffected; a target with SLOs but no metrics
// backend fails closed.
func checkSLOs(ctx context.Context, querier SLOQuerier, slos []SLO) error {
	if len(slos) == 0 {
		return nil
	}
	if querier == nil {
		return errors.New("target declares SLOs but no metrics backend is configured")
	}
	for _, s := range slos {
		value, err := querySLOValue(ctx, querier, s.Query)
		if err != nil {
			return fmt.Errorf("slo %q: %w", s.Name, err)
		}
		if !sloHolds(s.Compare, value, s.Threshold) {
			return fmt.Errorf("slo %q not met: observed %v, want %s %v", s.Name, value, s.Compare, s.Threshold)
		}
	}
	return nil
}

func querySLOValue(ctx context.Context, querier SLOQuerier, query string) (float64, error) {
	res, err := querier.Query(ctx, query, time.Now())
	if err != nil {
		return 0, err
	}
	switch {
	case res.Scalar != nil:
		return res.Scalar.Float, nil
	case len(res.Series) == 1 && len(res.Series[0].Samples) > 0:
		return res.Series[0].Samples[len(res.Series[0].Samples)-1].Float, nil
	default:
		return 0, errors.New("query must return exactly one scalar or single-series sample")
	}
}

func sloHolds(compare string, value, threshold float64) bool {
	switch compare {
	case "gte":
		return value >= threshold
	case "gt":
		return value > threshold
	case "lte":
		return value <= threshold
	case "lt":
		return value < threshold
	case "eq":
		return value == threshold
	default:
		return false
	}
}
