package cli

import (
	"bytes"
	"strings"
	"testing"

	"github.com/luiscorreiaOps/K8G/internal/domain"
)

// Hypotheses rank by confidence when an adaptive run scored them, then by
// the strength of their state; open candidates and probes are ordered too.
func TestInvestigationViewOrder(t *testing.T) {
	pod := domain.ResourceRef{Kind: "Pod", Namespace: "ns", Name: "p"}
	unranked := []domain.Hypothesis{
		{ID: "1", Category: "probe-failure", Resource: pod, State: "contradicted"},
		{ID: "2", Category: "image-pull", Resource: pod, State: "supporting-event-observed"},
		{ID: "3", Category: "oom-killed", Resource: pod, State: "independently-confirmed"},
		{ID: "4", Category: "evicted", Resource: pod, State: "supporting-event-observed"},
	}
	wantOrder(t, "unranked", rowKeys(hypothesisRows(unranked), func(h domain.Hypothesis) string { return h.Category }), []string{"oom-killed", "evicted", "image-pull", "probe-failure"})
	ranked := []domain.Hypothesis{
		{ID: "1", Category: "low", Resource: pod, State: "independently-confirmed", Confidence: 0.4, Role: "correlation"},
		{ID: "2", Category: "high", Resource: pod, State: "supporting-event-observed", Confidence: 0.9, Role: "probable-cause"},
	}
	wantOrder(t, "ranked", rowKeys(hypothesisRows(ranked), func(h domain.Hypothesis) string { return h.Category }), []string{"high", "low"})

	inv := &domain.Investigation{
		Hypotheses: []domain.Hypothesis{
			{Category: "zeta", Resource: pod, State: "insufficient-evidence"},
			{Category: "alpha", Resource: pod, State: "insufficient-evidence"},
		},
		ExternalProbes: []domain.ExternalProbeResult{{Probe: "logs", Lines: []string{"x"}}, {Probe: "metrics", Err: "timeout"}},
	}
	var w bytes.Buffer
	renderInvestigation(&w, inv)
	for _, want := range []string{"(not ruled out): alpha, zeta\n", "External probes: metrics failed (timeout); logs 1 line(s)\n"} {
		if !strings.Contains(w.String(), want) {
			t.Fatalf("missing %q in\n%s", want, w.String())
		}
	}
}
