package cli

import (
	"cmp"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
	"github.com/luiscorreiaOps/K8G/internal/history"
	"github.com/luiscorreiaOps/K8G/internal/tui"
	"github.com/spf13/cobra"
	"sigs.k8s.io/yaml"
)

func compareCommand(out io.Writer, output *string, requireComplete *bool, failOn *string) *cobra.Command {
	var before, after string
	cmd := &cobra.Command{Use: "compare", Short: "Compare two local evidence snapshots without inferring recovery", Long: `Compares two saved evidence files of the same cluster and namespace
and lists each incident as newly observed, observed in both, or not
observed in the later one. Use it to check what a fix or a rollout
changed, with snapshots from scan --export or watch --store-dir.

An incident that is no longer observed is not proof that it is
resolved: deleted objects and expired events also disappear. When a
snapshot was only partly collected, the state is reported as unknown.
Both files are only read; nothing is collected.

Exit codes: 3 with --require-complete when either snapshot is partial,
6 with --fail-on when an incident in the later snapshot reaches that
severity.`,
		Example: `# Compare snapshots taken before and after a rollout
k8g compare --before before.json --after after.json
# Exit 6 if the later snapshot still has a critical incident
k8g compare --before before.json --after after.json --fail-on critical
# Print the comparison as JSON
k8g compare --before before.json --after after.json -o json`, Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
			if before == "" || after == "" {
				return fail(2, "compare requires --before and --after")
			}
			b, err := evidence.Load(before)
			if err != nil {
				return fail(1, "cannot read before snapshot: "+err.Error())
			}
			a, err := evidence.Load(after)
			if err != nil {
				return fail(1, "cannot read after snapshot: "+err.Error())
			}
			result, err := history.Compare(b, a)
			if err != nil {
				return fail(2, err.Error())
			}
			if err := renderComparison(out, result, *output); err != nil {
				return fail(1, "cannot write comparison")
			}
			if *requireComplete && (result.BeforeStatus != "complete" || result.AfterStatus != "complete") {
				return fail(3, "comparison includes partial collection")
			}
			for _, c := range result.Changes {
				if c.After != nil && (*failOn == "warning" || *failOn == "critical" && c.After.Severity == "critical") {
					return fail(6, "finding threshold triggered")
				}
			}
			return nil
		}}
	cmd.Flags().StringVar(&before, "before", "", "Earlier evidence file (required)")
	cmd.Flags().StringVar(&after, "after", "", "Later evidence file of the same cluster and namespaces (required)")
	return cmd
}

func renderComparison(out io.Writer, r history.Comparison, format string) error {
	if format == "json" {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(r)
	}
	if format == "yaml" {
		raw, err := json.Marshal(r)
		if err != nil {
			return err
		}
		raw, err = yaml.JSONToYAML(raw)
		if err != nil {
			return err
		}
		_, err = out.Write(raw)
		return err
	}
	return renderComparisonText(out, r)
}

// changeStateTitles name the comparison's sections, in changeStateOrder.
var changeStateTitles = map[string]string{
	"newly-observed":         "New in the later snapshot",
	"previous-state-unknown": "In the later snapshot, earlier state unknown",
	"observed-in-both":       "In both snapshots",
	"current-state-unknown":  "Earlier only, current state unknown",
	"not-observed-after":     "Not seen in the later snapshot",
}

// renderComparisonText lists incidents by what happened to them, each
// resource with its rules and, when they changed, which rules are new and
// which are gone.
func renderComparisonText(out io.Writer, r history.Comparison) error {
	v := newReportView(out)
	v.title("compare", "", "before "+evidence.Safe(r.BeforeStatus), "after "+evidence.Safe(r.AfterStatus))
	g := v.caps.G()
	rows := comparisonRows(r.Changes)
	count := map[string]int{}
	for _, c := range rows {
		count[c.State]++
	}
	state := ""
	for _, c := range rows {
		if c.State != state {
			state = c.State
			title := changeStateTitles[state]
			if title == "" {
				title = evidence.Safe(state)
			}
			v.heading(fmt.Sprintf("%s (%d)", title, count[state]))
		}
		i := changeIncident(c)
		var before, after []string
		if c.Before != nil {
			before = c.Before.Rules
		}
		if c.After != nil {
			after = c.After.Rules
		}
		// Incidents still present take their severity's color; the others
		// are dim.
		role := tui.Meta
		if c.After != nil {
			_, role = v.severityMark(c.After.Severity)
		}
		v.line("   " + v.caps.Paint(role, g.Dot) + " " + v.resource(i.Resource) + v.caps.Paint(tui.Meta, "  "+evidence.Safe(i.Severity)))
		rules := after
		if c.After == nil {
			rules = before
		}
		v.field(5, 5, "rules", evidence.Safe(strings.Join(rules, ", ")))
		if c.Before != nil && c.After != nil {
			if added := ruleDiff(after, before); len(added) > 0 {
				v.field(5, 5, "new", evidence.Safe(strings.Join(added, ", ")))
			}
			if gone := ruleDiff(before, after); len(gone) > 0 {
				v.field(5, 5, "gone", evidence.Safe(strings.Join(gone, ", ")))
			}
		}
	}
	if len(rows) == 0 {
		v.heading("Incidents")
		v.line("   " + v.caps.Paint(tui.Meta, "No incidents in either snapshot."))
	}
	v.line("\n" + v.caps.Paint(tui.Meta, " "+strings.Repeat(g.Rule, doctorRuleWidth(v.width))))
	var parts []string
	for _, s := range changeStateOrder {
		if n := count[s]; n > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", n, strings.ReplaceAll(s, "-", " ")))
		}
	}
	if len(parts) == 0 {
		parts = append(parts, "no incidents")
	}
	v.line(" " + strings.Join(parts, "   "))
	v.line(" " + v.caps.Paint(tui.Meta, "Not observed does not mean resolved; partial coverage leaves state unknown."))
	return v.flush(out)
}

// ruleDiff is the rules of a that are not in b, in a's order.
func ruleDiff(a, b []string) []string {
	var out []string
	for _, r := range a {
		if !slices.Contains(b, r) {
			out = append(out, r)
		}
	}
	return out
}

// changeIncident is the latest observation of a change's incident.
func changeIncident(c history.Change) *domain.Incident {
	if c.After != nil {
		return c.After
	}
	return c.Before
}

var changeStateOrder = []string{"newly-observed", "previous-state-unknown", "observed-in-both", "current-state-unknown", "not-observed-after"}

// comparisonRows orders a comparison for the table: incidents present in
// the later snapshot first (new, then of unknown history, then
// persisting), then those whose current state is unknown, then those no
// longer observed; within a state critical first, then by resource.
func comparisonRows(changes []history.Change) []history.Change {
	return sortedRows(changes, func(a, b history.Change) int {
		ia, ib := changeIncident(a), changeIncident(b)
		return cmp.Or(
			cmp.Compare(rankOf(a.State, changeStateOrder...), rankOf(b.State, changeStateOrder...)),
			cmp.Compare(domain.SeverityRank(ia.Severity), domain.SeverityRank(ib.Severity)),
			cmp.Compare(ia.Resource.Kind, ib.Resource.Kind),
			cmp.Compare(ia.Resource.Namespace, ib.Resource.Namespace),
			cmp.Compare(ia.Resource.Name, ib.Resource.Name),
			cmp.Compare(a.ID, b.ID),
		)
	})
}
