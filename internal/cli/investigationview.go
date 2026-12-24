package cli

import (
	"cmp"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
)

// renderInvestigation prints the investigation for people: the runbook and
// how it was chosen, the steps that ran, the ranked hypotheses and short
// summaries of the optional parts. Every field stays in -o json and -o yaml.
func renderInvestigation(w io.Writer, inv *domain.Investigation) {
	fmt.Fprintln(w, "\n=== Investigation ===")
	switch {
	case inv.RunbookID != "" && inv.RunbookMatchTrigger != "":
		fmt.Fprintf(w, "Runbook: %s v%s, approximate match via trigger %s (score %.2f)\n", inv.RunbookID, inv.RunbookVersion, inv.RunbookMatchTrigger, inv.RunbookMatchScore)
	case inv.RunbookID != "":
		variant := ""
		if inv.RunbookVariant != "" {
			variant = ", variant " + inv.RunbookVariant
		}
		fmt.Fprintf(w, "Runbook: %s v%s%s\n", inv.RunbookID, inv.RunbookVersion, variant)
	case inv.RunbookGenericFallback:
		fmt.Fprintln(w, "Runbook: none for this rule; generic events, status and topology steps")
	default:
		fmt.Fprintln(w, "Runbook: none")
	}
	decision := fmt.Sprintf("Decision: %s, selection %s, %d of %d step(s), stopped: %s", inv.DecisionSource, inv.Selection, len(inv.Steps), inv.MaxSteps, inv.StopReason)
	if inv.Calls > 0 {
		decision += fmt.Sprintf(", %d model call(s)", inv.Calls)
	}
	if inv.FallbackReason != "" {
		decision += ", fallback: " + inv.FallbackReason
	}
	fmt.Fprintln(w, decision)
	if len(inv.Steps) > 0 {
		fmt.Fprintln(w, "STEP\tQUERY\tSTATUS\tOBSERVATIONS")
		for i, s := range inv.Steps {
			fmt.Fprintf(w, "%d\t%s\t%s\t%d\n", i+1, s.ID, s.Status, len(s.EvidenceRefs))
		}
	}
	if len(inv.Hypotheses) > 0 {
		more := ""
		if inv.HypothesesTruncated {
			more = "; more were found than listed"
		}
		// Candidates without any evidence are named once instead of one
		// row per resource; with many replicas they would bury the rows
		// that carry a signal. -o json keeps every row.
		var shown []domain.Hypothesis
		var open []string
		openSeen := map[string]bool{}
		for _, h := range inv.Hypotheses {
			if h.State == "insufficient-evidence" && h.Role == "" {
				if !openSeen[h.Category] {
					openSeen[h.Category] = true
					open = append(open, evidence.Safe(h.Category))
				}
				continue
			}
			shown = append(shown, h)
		}
		slices.Sort(open)
		fmt.Fprintf(w, "Hypotheses (ranked by evidence, not proven causes%s):\n", more)
		if len(shown) > 0 {
			fmt.Fprintln(w, "HYPOTHESIS\tRESOURCE\tSTATE\tCONFIDENCE\tROLE")
		}
		for _, h := range hypothesisRows(shown) {
			// Only adaptive runs rank hypotheses; unranked ones show "-".
			confidence, role := "-", "-"
			if h.Role != "" {
				confidence, role = fmt.Sprintf("%.2f", h.Confidence), h.Role
			}
			fmt.Fprintf(w, "%s\t%s/%s/%s\t%s\t%s\t%s\n", evidence.Safe(h.Category), evidence.Safe(h.Resource.Kind), evidence.Safe(h.Resource.Namespace), evidence.Safe(h.Resource.Name), h.State, confidence, role)
		}
		if len(open) > 0 {
			fmt.Fprintf(w, "Candidates without evidence yet (not ruled out): %s\n", strings.Join(open, ", "))
		}
	}
	if br := inv.BlastRadius; br != nil && (br.TotalCount > 0 || len(br.Related) > 0) {
		line := fmt.Sprintf("Blast radius: %d related resource(s), %d of %d observed", len(br.Related), br.ObservedCount, br.TotalCount)
		if br.Uncertain {
			line += "; may be larger (unobserved or partially collected resources)"
		}
		fmt.Fprintln(w, line)
	}
	if len(inv.ExternalProbes) > 0 {
		var parts []string
		// Failed probes first, then by name.
		probes := sortedRows(inv.ExternalProbes, func(a, b domain.ExternalProbeResult) int {
			return cmp.Or(cmp.Compare(probeRank(a), probeRank(b)), cmp.Compare(a.Probe, b.Probe))
		})
		for _, p := range probes {
			if p.Err != "" {
				parts = append(parts, fmt.Sprintf("%s failed (%s)", evidence.Safe(p.Probe), evidence.Safe(p.Err)))
			} else {
				parts = append(parts, fmt.Sprintf("%s %d line(s)", evidence.Safe(p.Probe), len(p.Lines)))
			}
		}
		fmt.Fprintf(w, "External probes: %s\n", strings.Join(parts, "; "))
	}
	if d := inv.ConnectivityPathDiagnosis; d != nil {
		fmt.Fprintln(w, "Connectivity path: diagnosed (details in -o json)")
	}
	if n := len(inv.ConcurrentIncidents); n > 0 {
		fmt.Fprintf(w, "Concurrent incidents: %d (association, not cause)\n", n)
	}
	if n := len(inv.SimilarIncidents); n > 0 {
		fmt.Fprintf(w, "Similar past incidents: %d\n", n)
	}
	if n := len(inv.TraceCorrelatedEdges); n > 0 {
		fmt.Fprintf(w, "Trace-correlated calls: %d\n", n)
	}
	fmt.Fprintln(w, "Every investigation field, with evidence references: -o json")
}

// hypothesisStateOrder ranks hypothesis states by the strength of the
// evidence for them; a contradicted hypothesis is the least likely cause.
var hypothesisStateOrder = []string{"independently-confirmed", "supporting-event-observed", "event-time-unusable", "insufficient-evidence", "contradicted"}

// hypothesisRows orders hypotheses for the table: by confidence when an
// adaptive run ranked them, then by state, category and resource.
func hypothesisRows(hyps []domain.Hypothesis) []domain.Hypothesis {
	confidence := func(h domain.Hypothesis) float64 {
		if h.Role == "" {
			return 0
		}
		return h.Confidence
	}
	return sortedRows(hyps, func(a, b domain.Hypothesis) int {
		return cmp.Or(
			cmp.Compare(confidence(b), confidence(a)),
			cmp.Compare(rankOf(a.State, hypothesisStateOrder...), rankOf(b.State, hypothesisStateOrder...)),
			cmp.Compare(a.Category, b.Category),
			cmp.Compare(a.Resource.Key(), b.Resource.Key()),
			cmp.Compare(a.ID, b.ID),
		)
	})
}

func probeRank(p domain.ExternalProbeResult) int {
	if p.Err != "" {
		return 0
	}
	return 1
}
