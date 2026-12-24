package domain

import (
	"cmp"
	"slices"
	"strings"
)

// The orders below are how people read lists of findings, incidents and
// coverage: the most urgent first, then the largest, then by name, so the
// same snapshot always prints the same way. They return sorted copies; a
// report's own slices keep the order the engine produced.

// SeverityRank orders severities: critical, warning, info, then anything
// else.
func SeverityRank(s string) int {
	switch s {
	case "critical":
		return 0
	case "warning":
		return 1
	case "info":
		return 2
	}
	return 3
}

// CoverageRank orders coverage states: failed, partial, unavailable, then
// complete.
func CoverageRank(status string) int {
	switch status {
	case "failed":
		return 0
	case "partial":
		return 1
	case "complete":
		return 3
	}
	return 2
}

// sortKey orders resources by namespace and name before kind, so a
// workload sits next to its Pods (demo/checkout, demo/checkout-7d9-x).
func (r ResourceRef) sortKey() string {
	return r.Namespace + "\x00" + r.Name + "\x00" + r.Kind
}

// ranked reports whether a learned priority already ordered the list
// (--ranking): its order, within severity or global, is kept.
func ranked[T any](xs []T, rank func(T) *Rank) bool {
	return slices.ContainsFunc(xs, func(x T) bool { return rank(x) != nil })
}

// SortedFindings orders findings by severity, then resource (namespace,
// name, kind) and analyzer.
// A list ordered by a learned priority keeps its order.
func SortedFindings(fs []Finding) []Finding {
	out := slices.Clone(fs)
	if ranked(out, func(f Finding) *Rank { return f.Rank }) {
		return out
	}
	slices.SortStableFunc(out, func(a, b Finding) int {
		return cmp.Or(
			cmp.Compare(SeverityRank(a.Severity), SeverityRank(b.Severity)),
			strings.Compare(a.Resource.sortKey(), b.Resource.sortKey()),
			strings.Compare(a.Analyzer, b.Analyzer),
		)
	})
	return out
}

// SortedIncidents orders incidents by severity, then how many findings
// they group (more first), then workload. A list ordered by a learned
// priority keeps its order.
func SortedIncidents(is []Incident) []Incident {
	out := slices.Clone(is)
	if ranked(out, func(i Incident) *Rank { return i.Rank }) {
		return out
	}
	slices.SortStableFunc(out, func(a, b Incident) int {
		return cmp.Or(
			cmp.Compare(SeverityRank(a.Severity), SeverityRank(b.Severity)),
			cmp.Compare(len(b.FindingRefs), len(a.FindingRefs)),
			strings.Compare(a.Resource.sortKey(), b.Resource.sortKey()),
		)
	})
	return out
}

// SortedCoverage orders coverage rows by state (failed first), then by
// resource name.
func SortedCoverage(cs []Coverage) []Coverage {
	out := slices.Clone(cs)
	slices.SortStableFunc(out, func(a, b Coverage) int {
		return cmp.Or(
			cmp.Compare(CoverageRank(a.Status), CoverageRank(b.Status)),
			strings.Compare(ResourceLabel(a.Resource), ResourceLabel(b.Resource)),
		)
	})
	return out
}

// ResourceLabel turns a coverage resource ("apps/v1, Resource=deployments")
// into kubectl's short form ("deployments.apps"; core resources keep the
// bare name).
func ResourceLabel(r string) string {
	gv, res, ok := strings.Cut(r, ", Resource=")
	if !ok {
		return r
	}
	group, _, found := strings.Cut(gv, "/")
	if !found || group == "" {
		return res
	}
	return res + "." + group
}

// FindingGroup is one resource and its findings.
type FindingGroup struct {
	Resource ResourceRef
	Findings []Finding
}

// GroupedFindings lists each resource once with its findings: resources by
// their worst severity, then namespace, name and kind; a resource's
// findings by severity, then analyzer. A list ordered by a learned
// priority keeps that order: resources by their highest-ranked finding,
// findings as ranked.
func GroupedFindings(fs []Finding) []FindingGroup {
	isRanked := ranked(fs, func(f Finding) *Rank { return f.Rank })
	if !isRanked {
		fs = SortedFindings(fs)
	}
	var groups []FindingGroup
	at := map[string]int{}
	for _, f := range fs {
		i, ok := at[f.Resource.sortKey()]
		if !ok {
			i = len(groups)
			at[f.Resource.sortKey()] = i
			groups = append(groups, FindingGroup{Resource: f.Resource})
		}
		groups[i].Findings = append(groups[i].Findings, f)
	}
	if !isRanked {
		slices.SortStableFunc(groups, func(a, b FindingGroup) int {
			return cmp.Or(
				cmp.Compare(SeverityRank(a.Findings[0].Severity), SeverityRank(b.Findings[0].Severity)),
				strings.Compare(a.Resource.sortKey(), b.Resource.sortKey()),
			)
		})
	}
	return groups
}
