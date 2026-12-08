// Package history compares explicit snapshots without inferring recovery from
// missing evidence. It owns no background processes or persistent state.
package history

import (
	"errors"
	"sort"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/analyzers"
	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
	"github.com/luiscorreiaOps/K8G/internal/incidents"
)

type Change struct {
	ID     string           `json:"id"`
	State  string           `json:"state"`
	Before *domain.Incident `json:"before,omitempty"`
	After  *domain.Incident `json:"after,omitempty"`
}
type Comparison struct {
	SchemaVersion string    `json:"schemaVersion"`
	Cluster       string    `json:"cluster"`
	Namespace     string    `json:"namespace"`
	BeforeAt      time.Time `json:"beforeAt"`
	AfterAt       time.Time `json:"afterAt"`
	BeforeStatus  string    `json:"beforeStatus"`
	AfterStatus   string    `json:"afterStatus"`
	Changes       []Change  `json:"changes"`
	Limitations   []string  `json:"limitations"`
}

func Compare(before, after domain.Bundle) (Comparison, error) {
	var result Comparison
	if err := evidence.Validate(before); err != nil {
		return result, err
	}
	if err := evidence.Validate(after); err != nil {
		return result, err
	}
	if before.ClusterIdentity == "" || before.ClusterIdentity != after.ClusterIdentity || before.Cluster != after.Cluster || before.Namespace != after.Namespace {
		return result, errors.New("snapshots must have the same nonempty cluster identity and namespace scope")
	}
	if after.CollectedAt.Before(before.CollectedAt) {
		return result, errors.New("after snapshot predates before snapshot")
	}
	br, ar := analyzers.Analyze(before), analyzers.Analyze(after)
	result = Comparison{SchemaVersion: domain.Version, Cluster: before.Cluster, Namespace: before.Namespace, BeforeAt: before.CollectedAt, AfterAt: after.CollectedAt, BeforeStatus: br.Status, AfterStatus: ar.Status, Changes: []Change{}, Limitations: []string{"Not observed does not mean resolved; deleted resources and expired events may disappear.", "Comparison describes two snapshots, not an incident duration or causal sequence.", "Cluster identity is endpoint/CA based, not an immutable Kubernetes cluster UID."}}
	old, new := map[string]domain.Incident{}, map[string]domain.Incident{}
	ids := map[string]bool{}
	for _, i := range incidents.Group(br) {
		old[i.ID] = i
		ids[i.ID] = true
	}
	for _, i := range incidents.Group(ar) {
		new[i.ID] = i
		ids[i.ID] = true
	}
	for id := range ids {
		b, bok := old[id]
		a, aok := new[id]
		c := Change{ID: id}
		if bok {
			c.Before = &b
		}
		if aok {
			c.After = &a
		}
		switch {
		case bok && aok:
			c.State = "observed-in-both"
		case aok:
			c.State = "newly-observed"
			if br.Status != "complete" {
				c.State = "previous-state-unknown"
			}
		default:
			c.State = "not-observed-after"
			if ar.Status != "complete" {
				c.State = "current-state-unknown"
			}
		}
		result.Changes = append(result.Changes, c)
	}
	sort.Slice(result.Changes, func(i, j int) bool { return result.Changes[i].ID < result.Changes[j].ID })
	return result, nil
}
