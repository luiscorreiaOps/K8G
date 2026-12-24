package cli

import (
	"cmp"
	"fmt"
	"io"
	"text/tabwriter"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
	"github.com/luiscorreiaOps/K8G/internal/localrules"
	"github.com/spf13/cobra"
)

// maxGateBundles bounds the bundles one gate run loads.
const maxGateBundles = 200

// rulesCommand is "k8g rules": checking a cluster's local declarative
// rules before they are used with --local-rules.
func rulesCommand(out io.Writer, output *string) *cobra.Command {
	root := &cobra.Command{Use: "rules", Short: "Check local declarative rules (--local-rules) against saved evidence before using them",
		Long: `Test local rules before you use them. A local rule teaches K8G about
one cluster without a release: a naming convention, a dependency that
must be ready first, a configuration problem that keeps coming back. It
compares fields of the evidence K8G already collects and, when they
match, adds an advisory finding with your team's explanation and next
steps.

Rules are data, not code: they run no scripts or regular expressions, see
no Secret, log or Event text, report at most warning, and never hide or
change a built-in finding or raise an incident above its built-in
severity. Once a rules file passes 'k8g rules check',
pass it with --local-rules to scan, diagnose, investigate, replay,
incidents or watch.

See docs/local-rules.md.`,
		Example: `# Save evidence while the problem happens, and again when healthy
k8g scan -n shop --export broken-1.json
k8g scan -n shop --export ok-1.json
# Check the rules fire on the problem and stay quiet when healthy
k8g rules check --file rules.json --positive broken-1.json \
  --positive broken-2.json --healthy ok-1.json
# Use the rules in a scan
k8g scan -n shop --local-rules rules.json`}
	var file string
	var positive, healthy []string
	var minPositive int
	check := &cobra.Command{Use: "check", Short: "Validate a rules file and replay it over saved evidence",
		Long: `Validate a local rules file and replay every rule over saved evidence
bundles (from --export or the Evidence Vault). A rule passes when it fires
in at least --min-positive of the --positive bundles (snapshots taken
while the problem happened) and in none of the --healthy ones.

The report lists each rule with where it fired. The command exits with
code 3 when any rule fails, so it can gate a CI pipeline. It only reads
the files; nothing is sent anywhere.

See docs/local-rules.md.`,
		Example: `# Check rules against two broken snapshots and one healthy snapshot
k8g rules check --file rules.json --positive broken-1.json \
  --positive broken-2.json --healthy ok-1.json
# Accept a rule that fires in one of three problem snapshots, as JSON
k8g rules check --file rules.json --min-positive 1 --positive a.json \
  --positive b.json --positive c.json --healthy ok-1.json -o json`,
		Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
			if file == "" {
				return fail(2, "requires --file")
			}
			if len(positive)+len(healthy) > maxGateBundles {
				return fail(2, fmt.Sprintf("at most %d bundles", maxGateBundles))
			}
			if minPositive < 1 || minPositive > maxGateBundles {
				return fail(2, "--min-positive must be 1..200")
			}
			now := time.Now()
			s, err := localrules.Load(file, now)
			if err != nil {
				return fail(2, "invalid rules file: "+err.Error())
			}
			load := loadGateBundles
			pos, err := load(positive)
			if err != nil {
				return err
			}
			ok, err := load(healthy)
			if err != nil {
				return err
			}
			g := s.Check(pos, ok, minPositive, now)
			if err := renderGate(out, g, len(pos), len(ok), *output); err != nil {
				return err
			}
			if !g.Passed {
				failed := 0
				for _, r := range g.Rules {
					if !r.Passed {
						failed++
					}
				}
				return fail(3, fmt.Sprintf("%d of %d rule(s) did not pass the replay gate", failed, len(g.Rules)))
			}
			return nil
		}}
	check.Flags().StringVar(&file, "file", "", "Rules file to check ("+localrules.SchemaVersion+")")
	check.Flags().StringArrayVar(&positive, "positive", nil, "Repeatable: a saved bundle (--export or Evidence Vault) taken while the problem happened")
	check.Flags().StringArrayVar(&healthy, "healthy", nil, "Repeatable: a saved bundle of the cluster working normally; a rule that fires in one fails")
	check.Flags().IntVar(&minPositive, "min-positive", 2, "How many --positive bundles each rule must fire in (1..200)")
	root.AddCommand(check)
	return root
}

// renderGate prints a replay gate as json, yaml or a table whose STATUS
// cells are single tokens (ok or fail) that the terminal tint colors.
func renderGate(out io.Writer, g localrules.Gate, positives, healthy int, format string) error {
	switch format {
	case "json", "yaml":
		return writeStructured(out, format, g)
	}
	w := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, "RULE\tPOSITIVE\tHEALTHY\tFINDINGS\tSTATUS\tREASON")
	passed := 0
	for _, r := range gateRows(g.Rules) {
		status, reason := "ok", "-"
		if r.Passed {
			passed++
		} else {
			status, reason = "fail", r.Reason
		}
		fmt.Fprintf(w, "%s\t%d/%d\t%d/%d\t%d\t%s\t%s\n", r.ID, r.PositiveBundles, r.Positives, r.HealthyBundles, r.Healthy, r.Findings, status, reason)
	}
	if err := w.Flush(); err != nil {
		return err
	}
	_, err := fmt.Fprintf(out, "\nRules %s: %d of %d rule(s) passed; each must fire in at least %d of %d positive bundle(s) and in none of %d healthy bundle(s)\n", g.Digest[:12], passed, len(g.Rules), g.MinPositive, positives, healthy)
	return err
}

// loadGateBundles loads the saved bundles of a replay gate.
func loadGateBundles(paths []string) ([]domain.Bundle, error) {
	var out []domain.Bundle
	for _, p := range paths {
		b, err := evidence.Load(p)
		if err != nil {
			return nil, fail(2, "cannot load bundle "+p+": "+err.Error())
		}
		out = append(out, b)
	}
	return out, nil
}

// gateRows lists the rules that passed the gate first, as doctor lists
// working checks, then failed ones; by rule ID within each.
func gateRows(rules []localrules.RuleGate) []localrules.RuleGate {
	rank := func(r localrules.RuleGate) int {
		if r.Passed {
			return 0
		}
		return 1
	}
	return sortedRows(rules, func(a, b localrules.RuleGate) int {
		return cmp.Or(cmp.Compare(rank(a), rank(b)), cmp.Compare(a.ID, b.ID))
	})
}
