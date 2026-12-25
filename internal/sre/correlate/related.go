package correlate

import (
	"sort"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/changes"
	"github.com/luiscorreiaOps/K8G/internal/domain"
)

// MaxRelated bounds Related and CorrelateEach.
const MaxRelated = 8

// Candidate is one resource worth correlating a Selection with, and why
// it was picked.
type Candidate struct {
	Ref domain.ResourceRef `json:"ref"`
	// Why is the fixed reason: "node of failing members", "read by
	// members", "selects members" or "no ready endpoints".
	Why string `json:"why"`
	// Members is how many members it touches (0 for a Service with no
	// ready endpoints in the members' namespace).
	Members int `json:"members"`
}

// Candidate reasons.
const (
	WhyNode       = "node of failing members"
	WhyReadBy     = "read by members"
	WhySelects    = "selects members"
	WhyNoEndpoint = "no ready endpoints"
)

// Related lists, deterministically and at most MaxRelated, the resources
// a Selection is worth correlating with when nobody named one: the Nodes
// where its failing members run (most first, at most 2), the ConfigMaps,
// Secrets (by name) and PVCs the members read (most read first, at most
// 3), the Services selecting them (at most 2), and Services of the
// members' namespaces whose EndpointSlices report no ready endpoint (a
// possible dependency that is down; at most 2). It picks; Correlate
// decides what holds.
func Related(b domain.Bundle, r domain.Report, s Selection) []Candidate {
	x := newIndex(b, r)
	return x.related(x.members(s))
}

func (x *index) related(pos []int) []Candidate {
	type tally struct {
		ref domain.ResourceRef
		n   int
	}
	count := func(m map[string]*tally, ref domain.ResourceRef) {
		k := nameID(ref.Kind, ref.Namespace, ref.Name)
		if t, ok := m[k]; ok {
			t.n++
			return
		}
		m[k] = &tally{ref: ref, n: 1}
	}
	top := func(m map[string]*tally, max int) []tally {
		var out []tally
		for _, t := range m {
			out = append(out, *t)
		}
		sort.Slice(out, func(i, j int) bool {
			if out[i].n != out[j].n {
				return out[i].n > out[j].n
			}
			return lessRef(out[i].ref, out[j].ref)
		})
		if len(out) > max {
			out = out[:max]
		}
		return out
	}
	nodes, reads, services := map[string]*tally{}, map[string]*tally{}, map[string]*tally{}
	namespaces := map[string]bool{}
	for _, i := range pos {
		o := x.obs(i)
		if o.Ref.Kind != "Pod" {
			continue
		}
		namespaces[o.Ref.Namespace] = true
		if o.Node != "" && x.facts(i).failing {
			count(nodes, domain.ResourceRef{Kind: "Node", Name: o.Node})
		}
		for _, n := range distinct(o.ConfigMapNames) {
			count(reads, domain.ResourceRef{Kind: "ConfigMap", Namespace: o.Ref.Namespace, Name: n})
		}
		for _, n := range distinct(o.SecretNames) {
			count(reads, domain.ResourceRef{Kind: "Secret", Namespace: o.Ref.Namespace, Name: n})
		}
		for _, n := range distinct(o.PVCNames) {
			count(reads, domain.ResourceRef{Kind: "PersistentVolumeClaim", Namespace: o.Ref.Namespace, Name: n})
		}
	}
	var down []domain.ResourceRef
	nsList := make([]string, 0, len(namespaces))
	for ns := range namespaces {
		nsList = append(nsList, ns)
	}
	sort.Strings(nsList)
	for _, ns := range nsList {
		ready := map[string]int{}
		sliced := map[string]bool{}
		for _, i := range x.byKindNS("EndpointSlice", ns) {
			e := x.obs(i)
			sliced[e.ServiceName] = true
			ready[e.ServiceName] += e.ReadyEndpoints
		}
		for _, i := range x.byKindNS("Service", ns) {
			svc := x.obs(i)
			if len(svc.Selector) == 0 {
				continue
			}
			selects := 0
			for _, p := range pos {
				if po := x.obs(p); po.Ref.Kind == "Pod" && po.Ref.Namespace == ns && subset(svc.Selector, po.Labels) {
					selects++
				}
			}
			if selects > 0 {
				services[nameID("Service", ns, svc.Ref.Name)] = &tally{ref: svc.Ref, n: selects}
			} else if sliced[svc.Ref.Name] && ready[svc.Ref.Name] == 0 {
				down = append(down, svc.Ref)
			}
		}
	}
	out := []Candidate{}
	for _, t := range top(nodes, 2) {
		out = append(out, Candidate{Ref: safeRef(t.ref), Why: WhyNode, Members: t.n})
	}
	for _, t := range top(reads, 3) {
		out = append(out, Candidate{Ref: safeRef(t.ref), Why: WhyReadBy, Members: t.n})
	}
	for _, t := range top(services, 2) {
		out = append(out, Candidate{Ref: safeRef(t.ref), Why: WhySelects, Members: t.n})
	}
	sort.Slice(down, func(i, j int) bool { return lessRef(down[i], down[j]) })
	for i, ref := range down {
		if i == 2 {
			break
		}
		out = append(out, Candidate{Ref: safeRef(ref), Why: WhyNoEndpoint})
	}
	if len(out) > MaxRelated {
		out = out[:MaxRelated]
	}
	return out
}

// CorrelateEach correlates s with each resource of with (at most
// MaxRelated; the rest are ignored) over one index of the snapshot, in
// order, skipping those that cannot be resolved. It returns ErrEmpty when
// no member is in the snapshot.
func CorrelateEach(b domain.Bundle, r domain.Report, s Selection, with []domain.ResourceRef, window time.Duration) ([]Correlation, error) {
	if err := changes.ValidateWindow(window); err != nil {
		return nil, invalid("%s", err.Error())
	}
	if len(with) > MaxRelated {
		with = with[:MaxRelated]
	}
	x := newIndex(b, r)
	if len(x.members(s)) == 0 {
		return nil, ErrEmpty
	}
	out := []Correlation{}
	for _, w := range with {
		c, err := x.correlate(s, w, window)
		if err != nil {
			continue
		}
		out = append(out, c)
	}
	return out, nil
}
