package graph

import (
	"errors"
	"sort"
	"strings"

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
	x := NewIndex(b)
	// Map Node name to the collected ResourceRef (with UID) so a Pod's
	// schedules_on edge reaches the observed Node; Key() treats a UID-less
	// ref as a different node.
	nodeRefByName := map[string]domain.ResourceRef{}
	for _, e := range b.Evidence {
		if r := e.Observation.Ref; r.Kind == "Node" {
			nodeRefByName[r.Name] = r
		}
	}
	// PVCs reference PersistentVolumes by name only (spec.volumeName).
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
			for _, candidate := range x.In(target.Kind, target.Namespace) {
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
			for _, p := range x.In("Pod", o.Ref.Namespace) {
				if Matches(o.Selector, p.Observation.Labels) {
					edge(o.Ref, p.Observation.Ref, "selects", e)
				}
			}
		}
		if o.Ref.Kind == "EndpointSlice" {
			for _, s := range x.In("Service", o.Ref.Namespace) {
				r := s.Observation.Ref
				if r.Name == o.ServiceName {
					edge(r, o.Ref, "routes_to", e)
				}
			}
		}
		if o.Ref.Kind == "Ingress" {
			for _, s := range x.In("Service", o.Ref.Namespace) {
				r := s.Observation.Ref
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
				for _, s := range x.In("PersistentVolumeClaim", o.Ref.Namespace) {
					if r := s.Observation.Ref; r.Name == name {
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
				for _, s := range x.In("Gateway", pr.Namespace) {
					if r := s.Observation.Ref; r.Name == pr.Name {
						gwRef = r
						break
					}
				}
				edge(o.Ref, gwRef, "attaches_to", e)
			}
			for _, br := range o.RouteBackendRefs {
				svcRef := br
				for _, s := range x.In("Service", br.Namespace) {
					if r := s.Observation.Ref; r.Name == br.Name {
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

// Neighbors returns the resources connected to root by a single edge of
// any relation, in either direction, excluding root. Unlike Related, it
// finds a Pod's owner, Node and selecting Services.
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

// Scope narrows r to target ([namespace/]kind/name): its Findings become
// those about the observed target and the resources it relates to. A kind/name
// matching more than one namespace is ambiguous.
func Scope(r domain.Report, target string) (domain.Report, domain.ResourceRef, error) {
	namespace, kind, name, err := domain.ParseTarget(target)
	if err != nil {
		return r, domain.ResourceRef{}, err
	}
	id, ref := "", domain.ResourceRef{}
	for _, n := range r.Topology.Nodes {
		if n.Observed && strings.EqualFold(n.Resource.Kind, kind) && n.Resource.Name == name && (namespace == "" || n.Resource.Namespace == namespace) {
			if id != "" {
				return r, ref, errors.New("ambiguous target; name it as namespace/kind/name")
			}
			id, ref = n.ID, n.Resource
		}
	}
	if id == "" {
		return r, ref, errors.New("target not observed in available evidence")
	}
	related := Related(r.Topology, id)
	findings := []domain.Finding{}
	for _, f := range r.Findings {
		if related[f.Resource.Key()] {
			findings = append(findings, f)
		}
	}
	r.Findings = findings
	return r, ref, nil
}

// Index finds a bundle's evidence by kind, or by kind and namespace, in
// collected order, so that a check over every Service or Ingress does not
// pass over the whole bundle for each one.
type Index struct {
	byKind map[string][]*domain.Evidence
	byNS   map[[2]string][]*domain.Evidence
}

// NewIndex indexes b. The index points into b.Evidence, which must not
// change while it is used.
func NewIndex(b domain.Bundle) *Index {
	x := &Index{byKind: map[string][]*domain.Evidence{}, byNS: map[[2]string][]*domain.Evidence{}}
	for i := range b.Evidence {
		e := &b.Evidence[i]
		r := e.Observation.Ref
		x.byKind[r.Kind] = append(x.byKind[r.Kind], e)
		k := [2]string{r.Kind, r.Namespace}
		x.byNS[k] = append(x.byNS[k], e)
	}
	return x
}

// Of returns the evidence of kind, in any namespace.
func (x *Index) Of(kind string) []*domain.Evidence { return x.byKind[kind] }

// In returns the evidence of kind in namespace.
func (x *Index) In(kind, namespace string) []*domain.Evidence {
	return x.byNS[[2]string{kind, namespace}]
}
