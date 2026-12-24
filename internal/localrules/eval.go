package localrules

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/analyzers"
	"github.com/luiscorreiaOps/K8G/internal/domain"
)

// Result is what one evaluation pass found, before it is merged into a
// report.
type Result struct {
	Findings []domain.Finding
	// Expired lists rules not evaluated because they expired.
	Expired []string
	// PinnedElsewhere lists rules not evaluated because they are pinned to
	// another cluster than the bundle's; unpinned rules still run.
	PinnedElsewhere []string
	// OtherCluster is true when every rule is pinned to another cluster, so
	// no rule was evaluated.
	OtherCluster bool
	// Capped counts findings dropped by MaxFindingsByRule or MaxFindings.
	Capped int
	// Fired counts findings per rule ID.
	Fired map[string]int
}

// Evaluate runs every unexpired rule pinned to the bundle's cluster, or to
// none, over the bundle's evidence. completeness is the report status
// recorded on each finding.
func (s *Set) Evaluate(b domain.Bundle, completeness string, now time.Time) Result {
	res := Result{Fired: map[string]int{}}
	if s == nil {
		return res
	}
	var active []compiled
	for _, r := range s.rules {
		// b.Cluster is the cluster's identity (the SHA-256 of its API
		// endpoint and CA); b.ClusterIdentity only names how it was derived.
		if r.cluster != "" && r.cluster != b.Cluster {
			res.PinnedElsewhere = append(res.PinnedElsewhere, r.ID)
			continue
		}
		if !now.Before(r.expires) {
			res.Expired = append(res.Expired, r.ID)
			continue
		}
		active = append(active, r)
	}
	res.OtherCluster = len(s.rules) > 0 && len(res.PinnedElsewhere) == len(s.rules)
	if len(active) == 0 {
		return res
	}
	seen := map[string]bool{}
	for _, e := range b.Evidence {
		ref := e.Observation.Ref
		var doc map[string]any
		for _, r := range active {
			if r.Match.Kind != ref.Kind || (r.Match.APIVersion != "" && r.Match.APIVersion != ref.APIVersion) || (r.namespaces != nil && !r.namespaces[ref.Namespace]) {
				continue
			}
			if doc == nil {
				doc = document(e.Observation)
			}
			if !all(r.when, doc, e.Observation.Labels) {
				continue
			}
			id := domain.Hash([]string{r.ID, ref.Key()})
			if seen[id] {
				continue
			}
			if res.Fired[r.ID] >= MaxFindingsByRule || len(res.Findings) >= MaxFindings {
				res.Capped++
				continue
			}
			seen[id] = true
			res.Fired[r.ID]++
			res.Findings = append(res.Findings, domain.Finding{
				ID: id, Analyzer: r.ID, AnalyzerVersion: r.version, Severity: r.Severity, Resource: ref,
				EvidenceRefs: []string{e.ID}, Confidence: "low", Explanation: r.Explanation,
				NextSteps: append([]string{}, r.NextSteps...), Completeness: completeness,
				GitOpsManaged: domain.GitOpsManagedFromHashedLabels(e.Observation.Labels),
				Advisory:      true,
			})
		}
	}
	return res
}

// Apply evaluates s on b and merges the result into rep: findings are
// added (never replacing or changing built-in ones) and the report says
// where they come from, which rules expired or are pinned to another
// cluster, and how many findings were capped.
func (s *Set) Apply(b domain.Bundle, rep *domain.Report, now time.Time) Result {
	if s == nil || rep == nil {
		return Result{}
	}
	res := s.Evaluate(b, rep.Status, now)
	short := s.Digest[:12]
	if res.OtherCluster {
		rep.Limitations = append(rep.Limitations, fmt.Sprintf("Local rules %s were written for another cluster, so none was evaluated.", short))
		return res
	}
	if len(res.PinnedElsewhere) > 0 {
		rep.Limitations = append(rep.Limitations, fmt.Sprintf("Local rule(s) %s are pinned to another cluster and were not evaluated.", strings.Join(res.PinnedElsewhere, ", ")))
	}
	if len(res.Expired) > 0 {
		rep.Limitations = append(rep.Limitations, fmt.Sprintf("Local rule(s) %s expired and were not evaluated; renew or remove them.", strings.Join(res.Expired, ", ")))
	}
	if res.Capped > 0 {
		rep.Limitations = append(rep.Limitations, fmt.Sprintf("Local rules: %d finding(s) over the limit of %d per rule and %d per pass were dropped.", res.Capped, MaxFindingsByRule, MaxFindings))
	}
	if len(res.Findings) > 0 {
		rep.Findings = append(rep.Findings, res.Findings...)
		rep.Limitations = append(rep.Limitations, "Findings whose analyzer starts with \"local.\" come from this cluster's local rules ("+short+"); they are advisory: never sent to models and never select typed runbooks or remediation operations.")
		analyzers.SortFindings(rep.Findings)
	}
	return res
}

// document is the observation as the generic JSON tree the rule paths
// address, with the bundle's JSON names. Labels are left out: they are
// tested by hash through cond.label.
func document(o domain.Observation) map[string]any {
	o.Labels, o.Selector = nil, nil
	raw, err := json.Marshal(o)
	if err != nil {
		return map[string]any{}
	}
	var doc map[string]any
	if json.Unmarshal(raw, &doc) != nil {
		return map[string]any{}
	}
	return doc
}

func all(conds []cond, doc map[string]any, labels map[string]string) bool {
	for _, c := range conds {
		if !c.holds(doc, labels) {
			return false
		}
	}
	return true
}

func (c cond) holds(doc map[string]any, labels map[string]string) bool {
	var values []any
	if c.label != "" {
		if v, ok := labels[c.label]; ok {
			values = []any{v}
		}
	} else {
		values = collect(doc, c.path)
	}
	switch c.op {
	case OpExists:
		return len(values) > 0
	case OpAbsent:
		return len(values) == 0
	case OpNe:
		return !anyValue(values, func(s string, _ float64, _ bool) bool { return s == c.str })
	case OpNotIn:
		return !anyValue(values, func(s string, _ float64, _ bool) bool { return c.strs[s] })
	case OpEq:
		return anyValue(values, func(s string, _ float64, _ bool) bool { return s == c.str })
	case OpIn:
		return anyValue(values, func(s string, _ float64, _ bool) bool { return c.strs[s] })
	case OpPrefix:
		return anyValue(values, func(s string, _ float64, _ bool) bool { return strings.HasPrefix(s, c.str) })
	case OpGt, OpGte, OpLt, OpLte:
		return anyValue(values, func(_ string, n float64, isNum bool) bool {
			if !isNum {
				return false
			}
			switch c.op {
			case OpGt:
				return n > c.number
			case OpGte:
				return n >= c.number
			case OpLt:
				return n < c.number
			}
			return n <= c.number
		})
	case OpAny:
		for _, v := range values {
			if m, ok := v.(map[string]any); ok && all(c.where, m, nil) {
				return true
			}
		}
	}
	return false
}

// collect returns the non-empty values at path. A list segment visits
// every element; a list at the end of a path without "[]" is one value
// only when it is not empty.
func collect(node any, path []segment) []any {
	if len(path) == 0 {
		if empty(node) {
			return nil
		}
		return []any{node}
	}
	m, ok := node.(map[string]any)
	if !ok {
		return nil
	}
	next, ok := m[path[0].name]
	if !ok {
		return nil
	}
	if !path[0].list {
		return collect(next, path[1:])
	}
	list, ok := next.([]any)
	if !ok {
		return nil
	}
	var out []any
	for _, el := range list {
		out = append(out, collect(el, path[1:])...)
	}
	return out
}

func empty(v any) bool {
	switch x := v.(type) {
	case nil:
		return true
	case string:
		return x == ""
	case bool:
		return !x
	case float64:
		return x == 0
	case []any:
		return len(x) == 0
	case map[string]any:
		return len(x) == 0
	}
	return false
}

// anyValue reports whether a scalar value satisfies f, given as its
// canonical text and, for numbers, its value.
func anyValue(values []any, f func(s string, n float64, isNum bool) bool) bool {
	for _, v := range values {
		switch x := v.(type) {
		case string:
			if f(x, 0, false) {
				return true
			}
		case bool:
			if f(strconv.FormatBool(x), 0, false) {
				return true
			}
		case float64:
			if f(strconv.FormatFloat(x, 'f', -1, 64), x, true) {
				return true
			}
		}
	}
	return false
}
