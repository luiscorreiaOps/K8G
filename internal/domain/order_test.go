package domain

import (
	"strings"
	"testing"
)

func TestSortedFindings(t *testing.T) {
	in := []Finding{
		{Severity: "info", Resource: ResourceRef{Kind: "Pod", Name: "a"}, Analyzer: "x"},
		{Severity: "warning", Resource: ResourceRef{Kind: "Pod", Name: "b"}, Analyzer: "y"},
		{Severity: "critical", Resource: ResourceRef{Kind: "Pod", Name: "z"}, Analyzer: "x"},
		{Severity: "warning", Resource: ResourceRef{Kind: "Pod", Name: "a"}, Analyzer: "z"},
		{Severity: "warning", Resource: ResourceRef{Kind: "Pod", Name: "a"}, Analyzer: "b"},
	}
	var got []string
	for _, f := range SortedFindings(in) {
		got = append(got, f.Severity+":"+f.Resource.Name+":"+f.Analyzer)
	}
	if want := "critical:z:x warning:a:b warning:a:z warning:b:y info:a:x"; strings.Join(got, " ") != want {
		t.Fatalf("got %v, want %s", got, want)
	}
	if in[0].Severity != "info" {
		t.Fatal("the input slice changed")
	}
	// --ranking global may put an info finding first; that order stays.
	ranked := SortedFindings([]Finding{{Severity: "info", Resource: ResourceRef{Name: "a"}, Rank: &Rank{Score: 0.9}}, {Severity: "critical", Resource: ResourceRef{Name: "b"}, Rank: &Rank{Score: 0.2}}})
	if ranked[0].Resource.Name != "a" {
		t.Fatal("an order set by --ranking must be kept")
	}
}

func TestSortedIncidents(t *testing.T) {
	in := []Incident{
		{Severity: "warning", Resource: ResourceRef{Name: "b"}, FindingRefs: make([]string, 1)},
		{Severity: "warning", Resource: ResourceRef{Name: "c"}, FindingRefs: make([]string, 3)},
		{Severity: "critical", Resource: ResourceRef{Name: "d"}, FindingRefs: make([]string, 1)},
		{Severity: "warning", Resource: ResourceRef{Name: "a"}, FindingRefs: make([]string, 1)},
	}
	var got []string
	for _, i := range SortedIncidents(in) {
		got = append(got, i.Resource.Name)
	}
	if strings.Join(got, "") != "dcab" {
		t.Fatalf("got %v", got)
	}
}

func TestSortedCoverageAndLabels(t *testing.T) {
	in := []Coverage{
		{Resource: "/v1, Resource=pods", Status: "complete"},
		{Resource: "apps/v1, Resource=deployments", Status: "complete"},
		{Resource: "/v1, Resource=events", Status: "partial"},
		{Resource: "batch/v1, Resource=jobs", Status: "failed"},
		{Resource: "/v1, Resource=configmaps", Status: "complete"},
	}
	var got []string
	for _, c := range SortedCoverage(in) {
		got = append(got, ResourceLabel(c.Resource))
	}
	if want := "jobs.batch events configmaps deployments.apps pods"; strings.Join(got, " ") != want {
		t.Fatalf("got %v, want %s", got, want)
	}
	if ResourceLabel("custom") != "custom" {
		t.Fatal("an unparsed name must stay as it is")
	}
}

// Each resource is listed once: resources by worst severity, then by
// namespace and name (a workload next to its Pods), findings by severity.
func TestGroupedFindings(t *testing.T) {
	ref := func(kind, name string) ResourceRef { return ResourceRef{Kind: kind, Namespace: "demo", Name: name} }
	fs := []Finding{
		{Severity: "info", Analyzer: "pod.requests", Resource: ref("Pod", "oom")},
		{Severity: "warning", Analyzer: "svc.none", Resource: ref("Service", "api")},
		{Severity: "warning", Analyzer: "pod.oom", Resource: ref("Pod", "oom")},
		{Severity: "warning", Analyzer: "pod.crash", Resource: ref("Pod", "checkout-7d9")},
		{Severity: "warning", Analyzer: "workload.unavailable", Resource: ref("Deployment", "checkout")},
		{Severity: "info", Analyzer: "pod.requests", Resource: ref("Pod", "aaa")},
		{Severity: "critical", Analyzer: "node.down", Resource: ResourceRef{Kind: "Node", Name: "n1"}},
	}
	var got []string
	for _, g := range GroupedFindings(fs) {
		var rules []string
		for _, f := range g.Findings {
			rules = append(rules, f.Analyzer)
		}
		got = append(got, g.Resource.Name+":"+strings.Join(rules, ","))
	}
	want := []string{"n1:node.down", "api:svc.none", "checkout:workload.unavailable", "checkout-7d9:pod.crash", "oom:pod.oom,pod.requests", "aaa:pod.requests"}
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Fatalf("groups\n got %v\nwant %v", got, want)
	}
	// A learned priority order is kept: resources by their first finding.
	ranked := []Finding{
		{Severity: "info", Analyzer: "b", Resource: ref("Pod", "z"), Rank: &Rank{Score: 0.9}},
		{Severity: "critical", Analyzer: "a", Resource: ref("Pod", "a"), Rank: &Rank{Score: 0.5}},
		{Severity: "warning", Analyzer: "c", Resource: ref("Pod", "z"), Rank: &Rank{Score: 0.1}},
	}
	g := GroupedFindings(ranked)
	if len(g) != 2 || g[0].Resource.Name != "z" || len(g[0].Findings) != 2 || g[0].Findings[1].Analyzer != "c" {
		t.Fatalf("ranked groups %+v", g)
	}
}
