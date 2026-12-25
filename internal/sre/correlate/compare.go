package correlate

import (
	"fmt"
	"math"
	"sort"
	"strings"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
)

// Comparison bases.
const (
	// BasisOwner compares with the rest of the members' ownership roots
	// (the Deployments, StatefulSets, ... they belong to).
	BasisOwner = "owner"
	// BasisNamespace compares with the rest of the members' namespaces,
	// used when a member has no owner.
	BasisNamespace = "namespace"
)

// Bounds of a Comparison.
const (
	maxDifferences = 40
	// notableShare is the difference in share that marks a value notable.
	notableShare = 0.2
)

// Difference is one value of one dimension, counted on both sides.
type Difference struct {
	// Dimension is an open enum: status, phase, node, zone, version,
	// image, finding, event.
	Dimension     string  `json:"dimension"`
	Value         string  `json:"value"`
	Selected      int     `json:"selected"`
	Rest          int     `json:"rest"`
	SelectedShare float64 `json:"selectedShare"`
	RestShare     float64 `json:"restShare"`
	// Notable is true when the shares differ by 0.2 or more.
	Notable bool `json:"notable"`
}

// RestartStats are restarts per member on one side.
type RestartStats struct {
	Mean float64 `json:"mean"`
	Max  int64   `json:"max"`
	// Members is how many restarted at least once.
	Members int `json:"members"`
}

// Comparison sets a Selection against the rest of the same owners or
// namespaces: what differs, with counts on both sides. It describes
// differences, not their cause.
type Comparison struct {
	Basis string `json:"basis"`
	// Scope names the owners or namespaces compared within.
	Scope []string `json:"scope"`
	// Kinds are the member kinds compared (the rest has the same kinds).
	Kinds    []string `json:"kinds"`
	Selected int      `json:"selected"`
	Rest     int      `json:"rest"`
	// Excluded counts the members the query matched but the selection did
	// not keep (its limit): they are on neither side, so the rest never
	// holds a member of the selection.
	Excluded    int          `json:"excluded,omitempty"`
	Differences []Difference `json:"differences"`
	// Truncated is true when more differences than listed were found;
	// notable ones are kept first.
	Truncated        bool         `json:"truncated,omitempty"`
	SelectedRestarts RestartStats `json:"selectedRestarts"`
	RestRestarts     RestartStats `json:"restRestarts"`
	Notes            []string     `json:"notes,omitempty"`
}

// Compare sets s against the rest of its members' ownership roots, or of
// their namespaces when a member has no owner: statuses, phases, nodes,
// zones, versions, images, finding rules and Event reasons, each counted
// on both sides with its share, and restarts per member. When s was cut
// to its limit, the members it matched but did not keep are left out of
// the rest (Excluded) and a note says so.
func Compare(b domain.Bundle, r domain.Report, s Selection) Comparison {
	x := newIndex(b, r)
	pos := x.members(s)
	if !s.Truncated {
		return x.compare(pos, nil)
	}
	kept := map[int]bool{}
	for _, i := range pos {
		kept[i] = true
	}
	cq, err := x.compile(s.Query)
	if err != nil {
		c := x.compare(pos, nil)
		c.Notes = append(c.Notes, fmt.Sprintf("The selection was cut to %d of %d matching members by its limit, and the others could not be found again: the rest may include some of them.", len(s.Members), s.Total))
		return c
	}
	hits, _, _ := x.match(cq)
	var dropped []int
	for _, i := range hits {
		if !kept[i] {
			dropped = append(dropped, i)
		}
	}
	c := x.compare(pos, dropped)
	c.Excluded = len(dropped)
	c.Notes = append(c.Notes, fmt.Sprintf("The selection was cut to %d of %d matching members by its limit: the comparison sets those %d against the rest, and the other %d matching members are on neither side.", len(pos), len(pos)+len(dropped), len(pos), len(dropped)))
	return c
}

// compare sets the members at pos against the rest of their scope;
// excluded are positions on neither side.
func (x *index) compare(pos, excluded []int) Comparison {
	c := Comparison{Basis: BasisOwner, Scope: []string{}, Kinds: []string{}, Differences: []Difference{}}
	in := map[int]bool{}
	for _, i := range excluded {
		in[i] = true
	}
	kinds := map[string]bool{}
	roots := map[string]domain.ResourceRef{}
	namespaces := map[string]bool{}
	for _, i := range pos {
		in[i] = true
		o := x.obs(i)
		kinds[o.Ref.Kind] = true
		namespaces[o.Ref.Namespace] = true
		root, owned := x.root(i)
		if !owned {
			c.Basis = BasisNamespace
		}
		roots[refID(root)] = root
	}
	for k := range kinds {
		c.Kinds = append(c.Kinds, evidence.Safe(k))
	}
	sort.Strings(c.Kinds)
	if c.Basis == BasisOwner {
		for _, r := range roots {
			c.Scope = append(c.Scope, refLabel(r))
		}
	} else {
		for n := range namespaces {
			c.Scope = append(c.Scope, "namespace "+evidence.Safe(n))
		}
	}
	sort.Strings(c.Scope)
	var rest []int
	for i := range x.b.Evidence {
		if in[i] {
			continue
		}
		o := x.obs(i)
		if !kinds[o.Ref.Kind] || !namespaces[o.Ref.Namespace] {
			continue
		}
		if c.Basis == BasisOwner {
			root, owned := x.root(i)
			if !owned {
				continue
			}
			if _, ok := roots[refID(root)]; !ok {
				continue
			}
		}
		rest = append(rest, i)
	}
	c.Selected, c.Rest = len(pos), len(rest)
	sel, oth := x.profile(pos), x.profile(rest)
	c.SelectedRestarts, c.RestRestarts = sel.restarts, oth.restarts
	if len(rest) == 0 {
		c.Notes = append(c.Notes, "The selection is the whole "+c.Basis+" scope: there is nothing else to compare with.")
	}
	for _, d := range []string{"status", "phase", "node", "zone", "version", "image", "finding", "event"} {
		values := map[string]bool{}
		for v := range sel.dims[d] {
			values[v] = true
		}
		for v := range oth.dims[d] {
			values[v] = true
		}
		for v := range values {
			a, b := sel.dims[d][v], oth.dims[d][v]
			diff := Difference{Dimension: d, Value: evidence.Safe(v), Selected: a, Rest: b, SelectedShare: share(a, len(pos)), RestShare: share(b, len(rest))}
			diff.Notable = len(rest) > 0 && math.Abs(diff.SelectedShare-diff.RestShare) >= notableShare
			c.Differences = append(c.Differences, diff)
		}
	}
	sort.Slice(c.Differences, func(i, j int) bool {
		a, b := c.Differences[i], c.Differences[j]
		if a.Notable != b.Notable {
			return a.Notable
		}
		da, db := math.Abs(a.SelectedShare-a.RestShare), math.Abs(b.SelectedShare-b.RestShare)
		if da != db {
			return da > db
		}
		if a.Dimension != b.Dimension {
			return a.Dimension < b.Dimension
		}
		return a.Value < b.Value
	})
	if len(c.Differences) > maxDifferences {
		c.Differences, c.Truncated = c.Differences[:maxDifferences], true
	}
	return c
}

func share(n, of int) float64 {
	if of == 0 {
		return 0
	}
	return math.Round(float64(n)/float64(of)*1000) / 1000
}

// sideProfile counts members per value of each dimension; a member counts
// once per value.
type sideProfile struct {
	dims     map[string]counter
	restarts RestartStats
}

func (x *index) profile(pos []int) sideProfile {
	p := sideProfile{dims: map[string]counter{}}
	for _, d := range []string{"status", "phase", "node", "zone", "version", "image", "finding", "event"} {
		p.dims[d] = counter{}
	}
	var sum int64
	for _, i := range pos {
		m := x.info(i)
		for _, st := range Statuses {
			if m.facts.is(st) {
				p.dims["status"][st]++
			}
		}
		if m.ref.Kind == "Pod" {
			p.dims["phase"][orUnknown(m.phase)]++
			p.dims["node"][orValue(m.node, "(not scheduled)")]++
			if m.zone != "" {
				p.dims["zone"][m.zone]++
			}
			p.dims["version"][m.version]++
			for _, img := range m.images {
				p.dims["image"][img]++
			}
		}
		for _, v := range distinct(m.rules) {
			p.dims["finding"][v]++
		}
		for _, v := range distinct(m.reasons) {
			p.dims["event"][v]++
		}
		sum += m.facts.restarts
		if m.facts.restarts > 0 {
			p.restarts.Members++
		}
		if m.facts.restarts > p.restarts.Max {
			p.restarts.Max = m.facts.restarts
		}
	}
	if len(pos) > 0 {
		p.restarts.Mean = math.Round(float64(sum)/float64(len(pos))*100) / 100
	}
	return p
}

func distinct(xs []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, x := range xs {
		if x != "" && !seen[x] {
			seen[x] = true
			out = append(out, x)
		}
	}
	return out
}

func orUnknown(s string) string { return orValue(s, "unknown") }

func orValue(s, def string) string {
	if strings.TrimSpace(s) == "" {
		return def
	}
	return s
}

// Text is a one-line description of a Difference for people.
func (d Difference) Text() string {
	return fmt.Sprintf("%s %s: %d selected (%.0f%%), %d rest (%.0f%%)", d.Dimension, d.Value, d.Selected, d.SelectedShare*100, d.Rest, d.RestShare*100)
}
