package graph

import (
	"sort"

	"github.com/luiscorreiaOps/K8G/internal/domain"
)

func Matches(selector, labels map[string]string) bool {
	if len(selector) == 0 {
		return false
	}
	for k, v := range selector {
		if labels[k] != v {
			return false
		}
	}
	return true
}
func Build(b domain.Bundle) domain.Graph {
	g := domain.Graph{Nodes: []domain.Node{}, Edges: []domain.Edge{}}
	nodes := map[string]domain.Node{}
	edges := map[string]bool{}
	add := func(r domain.ResourceRef, observed bool) {
		id := r.Key()
		if old, ok := nodes[id]; !ok || !old.Observed {
			nodes[id] = domain.Node{ID: id, Resource: r, Observed: observed}
		}
	}
	edge := func(from, to domain.ResourceRef, relation string, e domain.Evidence) {
		add(from, false)
		add(to, false)
		key := from.Key() + to.Key() + relation
		if edges[key] {
			return
		}
		edges[key] = true
		g.Edges = append(g.Edges, domain.Edge{From: from.Key(), To: to.Key(), Relation: relation, EvidenceRefs: []string{e.ID}, Confidence: "declared", ObservedAt: e.ObservedAt})
	}
	for _, e := range b.Evidence {
		add(e.Observation.Ref, true)
	}
	// Node name -> its real collected ResourceRef (with UID), so a Pod's
	// schedules_on edge lands on the same graph node as the Node's own
	// evidence instead of a UID-less synthetic stand-in that Key() treats
	// as a different node entirely.
	nodeRefByName := map[string]domain.ResourceRef{}
	for _, e := range b.Evidence {
		if r := e.Observation.Ref; r.Kind == "Node" {
			nodeRefByName[r.Name] = r
		}
	}
	// Same idea as nodeRefByName, for PersistentVolume -- also
	// cluster-scoped, also referenced by name only (PVC's own
	// spec.volumeName) from a namespaced resource.
	pvRefByName := map[string]domain.ResourceRef{}
	for _, e := range b.Evidence {
		if r := e.Observation.Ref; r.Kind == "PersistentVolume" {
			pvRefByName[r.Name] = r
		}
	}
	for _, e := range b.Evidence {
		o := e.Observation
		if o.Ref.Kind == "HorizontalPodAutoscaler" && o.HPATargetRef != nil {
			target := *o.HPATargetRef
			var matched domain.ResourceRef
			matches := 0
			for _, candidate := range b.Evidence {
				r := candidate.Observation.Ref
				if r.Cluster == target.Cluster && r.Namespace == target.Namespace && r.Kind == target.Kind && r.Name == target.Name && (target.APIVersion == "" || r.APIVersion == target.APIVersion) {
					matched = r
					matches++
				}
			}
			// Use the observed UID only when the target is unambiguous in this
			// snapshot. Otherwise retain a UID-less declared reference rather
			// than linking the HPA to a similarly named object of another UID.
			if matches == 1 {
				target = matched
			}
			edge(o.Ref, target, "scales", e)
		}
		for _, owner := range o.Owners {
			edge(owner, o.Ref, "owns", e)
		}
		if o.Ref.Kind == "Pod" && o.Node != "" {
			nodeRef, ok := nodeRefByName[o.Node]
			if !ok {
				nodeRef = domain.ResourceRef{Cluster: b.Cluster, APIVersion: "v1", Kind: "Node", Name: o.Node}
			}
			edge(o.Ref, nodeRef, "schedules_on", e)
		}
		if o.Ref.Kind == "Service" {
			for _, p := range b.Evidence {
				if p.Observation.Ref.Kind == "Pod" && p.Observation.Ref.Namespace == o.Ref.Namespace && Matches(o.Selector, p.Observation.Labels) {
					edge(o.Ref, p.Observation.Ref, "selects", e)
				}
			}
		}
		if o.Ref.Kind == "EndpointSlice" {
			for _, s := range b.Evidence {
				r := s.Observation.Ref
				if r.Kind == "Service" && r.Namespace == o.Ref.Namespace && r.Name == o.ServiceName {
					edge(r, o.Ref, "routes_to", e)
				}
			}
		}
		if o.Ref.Kind == "Ingress" {
			for _, s := range b.Evidence {
				r := s.Observation.Ref
				if r.Kind != "Service" || r.Namespace != o.Ref.Namespace {
					continue
				}
				for _, name := range o.IngressBackendServices {
					if r.Name == name {
						edge(o.Ref, r, "routes_to", e)
					}
				}
			}
		}
		if o.Ref.Kind == "Pod" {
			for _, name := range o.PVCNames {
				pvcRef := domain.ResourceRef{Cluster: b.Cluster, APIVersion: "v1", Kind: "PersistentVolumeClaim", Namespace: o.Ref.Namespace, Name: name}
				for _, s := range b.Evidence {
					if r := s.Observation.Ref; r.Kind == "PersistentVolumeClaim" && r.Namespace == o.Ref.Namespace && r.Name == name {
						pvcRef = r
						break
					}
				}
				edge(o.Ref, pvcRef, "mounts", e)
			}
		}
		if o.Ref.Kind == "HTTPRoute" || o.Ref.Kind == "GRPCRoute" {
			for _, pr := range o.RouteParentRefs {
				gwRef := pr
				for _, s := range b.Evidence {
					if r := s.Observation.Ref; r.Kind == "Gateway" && r.Namespace == pr.Namespace && r.Name == pr.Name {
						gwRef = r
						break
					}
				}
				edge(o.Ref, gwRef, "attaches_to", e)
			}
			for _, br := range o.RouteBackendRefs {
				svcRef := br
				for _, s := range b.Evidence {
					if r := s.Observation.Ref; r.Kind == "Service" && r.Namespace == br.Namespace && r.Name == br.Name {
						svcRef = r
						break
					}
				}
				edge(o.Ref, svcRef, "routes_to", e)
			}
		}
		if o.Ref.Kind == "PersistentVolumeClaim" && o.VolumeName != "" {
			pvRef, ok := pvRefByName[o.VolumeName]
			if !ok {
				pvRef = domain.ResourceRef{Cluster: b.Cluster, APIVersion: "v1", Kind: "PersistentVolume", Name: o.VolumeName}
			}
			edge(o.Ref, pvRef, "binds", e)
		}
	}
	for _, n := range nodes {
		g.Nodes = append(g.Nodes, n)
	}
	sort.Slice(g.Nodes, func(i, j int) bool { return g.Nodes[i].ID < g.Nodes[j].ID })
	sort.Slice(g.Edges, func(i, j int) bool {
		a, c := g.Edges[i], g.Edges[j]
		return a.From+a.Relation+a.To < c.From+c.Relation+c.To
	})
	return g
}

// Related includes descendants through explicit owner and Service selector edges only.
func Related(g domain.Graph, root string) map[string]bool {
	found := map[string]bool{root: true}
	queue := []string{root}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		for _, e := range g.Edges {
			if e.From == cur && (e.Relation == "owns" || e.Relation == "selects" || e.Relation == "routes_to") && !found[e.To] {
				found[e.To] = true
				queue = append(queue, e.To)
			}
		}
	}
	return found
}

// Neighbors returns the resources directly connected to root by ANY edge,
// in EITHER direction, under any known relation ("owns", "selects",
// "routes_to", "schedules_on") -- unlike Related (which only walks a
// fixed set of OUTGOING relations, multiple hops deep, to find
// descendants for blast-radius purposes), Neighbors is a single-hop,
// relation-agnostic, bidirectional "what else is directly relevant to
// this one resource" query: an investigation's own target Pod's owning
// ReplicaSet/Deployment, the Node it is scheduled on, and any Service
// selecting it are all one call away, none of them reachable through
// Related starting at that same Pod (a Pod has no outgoing "owns"/
// "selects"/"routes_to" edges of its own). root itself is never
// included in the result.
func Neighbors(g domain.Graph, root string) map[string]bool {
	out := map[string]bool{}
	for _, e := range g.Edges {
		if e.From == root && e.To != root {
			out[e.To] = true
		}
		if e.To == root && e.From != root {
			out[e.From] = true
		}
	}
	return out
}
