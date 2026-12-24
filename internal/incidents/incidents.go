// Package incidents groups snapshot findings by unambiguous ownership, not causality.
package incidents

import (
	"github.com/luiscorreiaOps/K8G/internal/domain"
	"sort"
	"time"
)

// Group preserves root UID identity while excluding ephemeral descendant names.
// Missing, cyclic, ambiguous or cross-scope ownership never merges resources.
// An incident's severity is domain.IncidentSeverity of its findings with
// r.AdvisorySeverityCap: advisory findings (external analyzers and local
// rules) never raise it above its built-in findings unless the operator
// declared the cap critical.
func Group(r domain.Report) []domain.Incident {
	observations := map[string]domain.Evidence{}
	regarding := map[string]domain.ResourceRef{}
	for _, e := range r.Evidence {
		observations[e.ID] = e
		if e.Observation.Regarding != nil {
			regarding[e.Observation.Ref.Key()] = *e.Observation.Regarding
		}
	}
	nodes := map[string]domain.ResourceRef{}
	parents := map[string][]string{}
	for _, n := range r.Topology.Nodes {
		nodes[n.ID] = n.Resource
	}
	for _, e := range r.Topology.Edges {
		if e.Relation != "owns" {
			continue
		}
		a, aok := nodes[e.From]
		b, bok := nodes[e.To]
		if aok && bok && a.Cluster == b.Cluster && a.Namespace == b.Namespace && a.UID != "" && b.UID != "" {
			parents[e.To] = append(parents[e.To], e.From)
		}
	}
	root := func(ref domain.ResourceRef) domain.ResourceRef {
		cur := ref.Key()
		seen := map[string]bool{}
		for {
			if seen[cur] {
				return ref
			}
			seen[cur] = true
			ps := unique(parents[cur])
			if len(ps) == 0 {
				if n, ok := nodes[cur]; ok {
					return n
				}
				return ref
			}
			if len(ps) != 1 {
				return ref
			}
			cur = ps[0]
		}
	}
	groups := map[string]*domain.Incident{}
	members := map[string][]domain.Finding{}
	for _, f := range r.Findings {
		resource := f.Resource
		if ref, ok := regarding[resource.Key()]; ok && resource.Kind == "Event" && ref.UID != "" && ref.Cluster == resource.Cluster && ref.Namespace == resource.Namespace {
			if _, exists := nodes[ref.Key()]; exists {
				resource = ref
			}
		}
		owner := root(resource)
		// ResourceVersion is deliberately excluded by Key; root UID is retained.
		id := domain.Hash([]string{"ownership-v1", owner.Key()})
		g := groups[id]
		if g == nil {
			owner.ResourceVersion = ""
			g = &domain.Incident{ID: id, Resource: owner, Status: r.Status, FindingRefs: []string{}, EvidenceRefs: []string{}, Rules: []string{}, Correlation: "shared-declared-owner-not-causal-proof"}
			groups[id] = g
		}
		members[id] = append(members[id], f)
		g.FindingRefs = append(g.FindingRefs, f.ID)
		g.EvidenceRefs = append(g.EvidenceRefs, f.EvidenceRefs...)
		g.Rules = append(g.Rules, f.Analyzer)
	}
	result := []domain.Incident{}
	for id, g := range groups {
		g.Severity = domain.IncidentSeverity(members[id], r.AdvisorySeverityCap)
		g.FindingRefs = unique(g.FindingRefs)
		g.EvidenceRefs = unique(g.EvidenceRefs)
		g.Rules = unique(g.Rules)
		for _, id := range g.EvidenceRefs {
			e, ok := observations[id]
			if !ok {
				continue
			}
			observation := domain.IncidentObservation{EvidenceID: id, ObservedAt: e.ObservedAt, Resource: e.Observation.Ref}
			if t, err := time.Parse(time.RFC3339Nano, e.Observation.EventTime); err == nil {
				observation.EventTime = t.UTC().Format(time.RFC3339Nano)
			}
			g.Timeline = append(g.Timeline, observation)
		}
		sort.Slice(g.Timeline, func(i, j int) bool {
			a, b := g.Timeline[i], g.Timeline[j]
			if a.ObservedAt.Equal(b.ObservedAt) {
				return a.EvidenceID < b.EvidenceID
			}
			return a.ObservedAt.Before(b.ObservedAt)
		})
		result = append(result, *g)
	}
	sort.Slice(result, func(i, j int) bool { return result[i].ID < result[j].ID })
	return result
}

func unique(items []string) []string {
	set := map[string]bool{}
	for _, s := range items {
		set[s] = true
	}
	result := []string{}
	for s := range set {
		result = append(result, s)
	}
	sort.Strings(result)
	return result
}
