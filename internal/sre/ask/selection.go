package ask

import (
	"fmt"
	"strings"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/sre/correlate"
)

// Kinds of the selection and workload questions.
const (
	// KindSelection is a set of resources picked with correlate.Select and
	// related to one other resource (FromSelection).
	KindSelection Kind = "selection"
	// KindWorkload is one workload and its Pods (FromWhyDown), or its
	// rightsizing report (internal/sre/rightsize, FromRightsize).
	KindWorkload Kind = "workload"
)

// The selection and workload questions are appended to the catalog here,
// after the questions of catalog.go, so their order is stable.
func init() {
	catalog = append(catalog,
		Question{Kind: KindSelection, ID: "correlation", Label: "How do these resources relate to the other one?", MaxLines: 10,
			Ask: "From the relations and timing in the data, say how the selected resources relate to the other resource: which relations hold for most of them (give the counts as written), what the timing shows (as 'N minutes before', as given) and what the data cannot show. Relations and timing are not proof of cause; say so where it matters. Cite evidence labels. End with one read-only check. Name a resource only as written in the data's resources list."},
		Question{Kind: KindWorkload, ID: "why-down", Label: "Why is this app down or failing?", MaxLines: 10,
			Ask: "Why is this app down or failing? Answer from the data only, in this order: (1) the most likely cause, citing evidence labels such as [E1]; (2) one line starting 'Points to:' with the one resource that cause points to, written exactly as in the data's resources list (Kind/namespace/name, or Kind/name for a Node); (3) up to two alternatives, each with its evidence; (4) one read-only check that would confirm or rule out the cause. Relations and timing are not proof of cause. When the data does not show a cause, say so and what is missing."},
		Question{Kind: KindWorkload, ID: "rightsize", Label: "Why these resource settings?", MaxLines: 10,
			Ask: "Explain this workload's recommended CPU and memory requests, limits and autoscaling from its computed facts only: what the usage shows, why each value, how far its confidence goes and what to watch after a person applies it. Say when the data does not support a value, and do not propose values that are not in the data."},
	)
}

// Bounds of the selection and workload subjects.
const (
	maxResources = 24
	maxRelations = 12
)

// FromSelection is a selection's data: its size and summary, and its
// correlation with one other resource (relations with their counts,
// timing, what was checked and what is not observable). The members'
// names are not listed beyond the relations' samples.
func FromSelection(sel correlate.Selection, sum correlate.Summary, c correlate.Correlation, b domain.Bundle) Subject {
	target := fmt.Sprintf("%d selected resources and %s", sel.Total, refText(c.With))
	s := newSubject(KindSelection, target, "selection/"+refText(c.With)+fmt.Sprintf("/%d", sel.Total), b)
	s.Refs = append(s.Refs, c.With)
	s.resource(c.With)
	s.fact("selected", fmt.Sprintf("%d resources (%d kept)", sel.Total, len(sel.Members)))
	s.fact("other resource", refText(c.With))
	s.fact("statuses", countText(sum.Statuses))
	s.fact("nodes", countText(sum.Nodes))
	s.fact("window", c.Window)
	if c.FailingMembers > 0 {
		s.fact("failing", fmt.Sprintf("%d of %d have a dated failure signal, first at %s, last at %s", c.FailingMembers, c.Members, c.FirstFailureAt, c.LastFailureAt))
	}
	s.fact("basis", c.Basis)
	if len(c.WithState) > 0 {
		s.fact("other resource state", strings.Join(c.WithState, "; "))
	}
	for _, f := range c.WithFindings {
		s.Findings = appendBounded(s.Findings, maxFindings, f.Severity+" "+f.Rule+" on the other resource "+s.cites(f.EvidenceRefs))
	}
	for _, f := range sum.Findings {
		s.Findings = appendBounded(s.Findings, maxFindings, fmt.Sprintf("%s %s on %d selected resources %s", f.Severity, f.Rule, f.Members, s.cites(firstN(f.EvidenceRefs, 1))))
	}
	s.relations(c)
	if c.NoRelation {
		s.Lists = appendBounded(s.Lists, maxLists, "no relation found between the selection and "+refText(c.With))
	}
	return *s
}

// relations adds c's relations (with up to two cited evidence items
// each), what was checked and what is not observable.
func (s *Subject) relations(c correlate.Correlation) {
	n := 0
	for _, r := range c.Relations {
		if n == maxRelations {
			break
		}
		n++
		s.Refs = append(s.Refs, r.Sample[:min(2, len(r.Sample))]...)
		s.Lists = appendBounded(s.Lists, maxLists, fmt.Sprintf("%s relation %s with %s (%s): %s %s", r.Type, r.Kind, refText(c.With), r.Coverage, r.Summary, s.cites(firstN(r.EvidenceRefs, 2))))
	}
	for _, ch := range c.Checked {
		s.Lists = appendBounded(s.Lists, maxLists, "checked: "+ch)
	}
	for _, no := range c.NotObservable {
		s.Lists = appendBounded(s.Lists, maxLists, "not observable: "+no)
	}
}

// resource lists r among the resources an answer may point to.
func (s *Subject) resource(r domain.ResourceRef) {
	if r.Kind == "" || r.Name == "" || len(s.Resources) >= maxResources {
		return
	}
	name := clean(resourceName(r))
	for _, have := range s.Resources {
		if have == name {
			return
		}
	}
	s.Resources = append(s.Resources, name)
	s.Refs = append(s.Refs, r)
}

func countText(cs []correlate.Count) string {
	var parts []string
	for i, c := range cs {
		if i == 6 {
			parts = append(parts, fmt.Sprintf("+%d more", len(cs)-6))
			break
		}
		if c.Members > 0 {
			parts = append(parts, fmt.Sprintf("%s %d", c.Value, c.Members))
		}
	}
	return strings.Join(parts, ", ")
}

func firstN(xs []string, n int) []string {
	if len(xs) > n {
		return xs[:n]
	}
	return xs
}
