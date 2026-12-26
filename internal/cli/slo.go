package cli

import (
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	"github.com/luiscorreiaOps/K8G/internal/config"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
	"github.com/luiscorreiaOps/K8G/internal/sre"
	"github.com/luiscorreiaOps/K8G/internal/tui"
)

// sloCommand is 'k8g slo': service level objectives declared in --config
// or --sre-file, measured from Prometheus or from the cases of --db.
func sloCommand(out io.Writer, output *string, cfg *config.Config) *cobra.Command {
	flags := &sreFlags{}
	root := &cobra.Command{Use: "slo", Short: "Service level objectives: attainment, error budget, burn rates and alerts",
		Long: `Measure declared service level objectives. An SLO is declared, never
inferred: its objective (99.9), its window (a rolling 28d or 30d, or
calendar-month) and its SLI:

  ratio      good (or bad) events over total events, from two PromQL
             queries you write;
  latency    the share of steps whose latency query is at or under a
             threshold;
  incidents  the share of time a scope had no open incident episode, from
             the cases of --db.

For each SLO, status shows the attainment, the error budget (allowed,
consumed, remaining), burn rates over 5m to 3d, the multiwindow alert
states (computed here, sent nowhere), when the budget runs out at the
current burn, and how much of each window had data. A step without data
is a gap: unknown, never good.

Declarations live in --sre-file or in the sre section of --config, never
the same ones in both. PromQL comes only from them. K8G reads Prometheus
read-only and never writes to the cluster. See docs/sre.md.`,
		Example: `# Check the declarations
k8g slo validate --sre-file sre.yaml
# Every SLO now
k8g slo status --sre-file sre.yaml --prometheus-url https://prometheus:9090 --db k8g.db
# One SLO, as JSON
k8g slo status checkout-availability --sre-file sre.yaml -o json
# In CI or cron: exit 6 when a budget is spent or a page alert fires
k8g slo check --sre-file sre.yaml --fail-on exhausted,page`}
	flags.register(root)
	root.AddCommand(sloListCommand(out, output, cfg, flags), sloValidateCommand(out, output, cfg, flags), sloStatusCommand(out, output, cfg, flags), sloCheckCommand(out, output, cfg, flags))
	root.AddCommand(sloReportCommand(out, output, cfg, flags), sloSetCommand(out, output, cfg, flags), sloRemoveCommand(out, output, cfg, flags), showCommand(out, output, cfg, flags, sre.KindSLO))
	return root
}

func sloListCommand(out io.Writer, output *string, cfg *config.Config, flags *sreFlags) *cobra.Command {
	return &cobra.Command{Use: "list", Short: "List the declared SLOs",
		Long:    `Lists the declared SLOs with their objective, window and SLI. Nothing is read but the declarations.`,
		Example: `k8g slo list --sre-file sre.yaml`,
		Args:    cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
			d, err := flags.declarations(cfg)
			if err != nil {
				return err
			}
			if *output == "json" || *output == "yaml" {
				return writeStructured(out, *output, struct {
					SLOs []sre.SLO `json:"slos"`
				}{append([]sre.SLO{}, d.SLOs...)})
			}
			v := newReportView(out)
			v.title("slo list", "", fmt.Sprintf("%d %s", len(d.SLOs), pluralWord(len(d.SLOs), "SLO", "SLOs")))
			if len(d.SLOs) == 0 {
				v.wrapped(3, 2, tui.Meta, "No SLO is declared. Add slos to --sre-file or to the sre section of --config (docs/sre.md).")
				return v.flush(out)
			}
			v.block(func(w io.Writer) {
				fmt.Fprintln(w, "NAME\tOBJECTIVE\tWINDOW\tSLI\tSTEP\tSERVICE")
				for _, s := range d.SLOs {
					fmt.Fprintf(w, "%s\t%g%%\t%s\t%s\t%s\t%s\n", s.Name, s.Objective, s.Window, s.SLI.Kind(), stepWord(s), dash(s.Service))
				}
			})
			return v.flush(out)
		}}
}

func sloValidateCommand(out io.Writer, output *string, cfg *config.Config, flags *sreFlags) *cobra.Command {
	return &cobra.Command{Use: "validate", Short: "Check the SLO and SLA declarations, reading nothing else",
		Long: `Checks every declaration field by field: names, objectives (below
100%), windows, steps, queries (bounded, with $window and no other
variable), thresholds, scopes, and that each SLA names declared SLOs
and is not stricter than them unless declared so. Unknown fields,
duplicates and a declaration in both --config and --sre-file are errors.
It reads no Prometheus and no database. Exit 2 when invalid.`,
		Example: `k8g slo validate --sre-file sre.yaml`,
		Args:    cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
			d, err := flags.declarations(cfg)
			if err != nil {
				return err
			}
			res := struct {
				Valid    bool     `json:"valid"`
				SLOs     int      `json:"slos"`
				SLAs     int      `json:"slas"`
				Warnings []string `json:"warnings"`
			}{true, len(d.SLOs), len(d.SLAs), stepWarnings(d.SLOs)}
			if *output == "json" || *output == "yaml" {
				return writeStructured(out, *output, res)
			}
			v := newReportView(out)
			g := v.caps.G()
			v.title(cmd.Parent().Name()+" validate", v.caps.Paint(tui.OK, g.Check+" valid"), fmt.Sprintf("%d %s", res.SLOs, pluralWord(res.SLOs, "SLO", "SLOs")), fmt.Sprintf("%d %s", res.SLAs, pluralWord(res.SLAs, "SLA", "SLAs")))
			renderStepWarnings(v, res.Warnings)
			return v.flush(out)
		}}
}

func sloStatusCommand(out io.Writer, output *string, cfg *config.Config, flags *sreFlags) *cobra.Command {
	return &cobra.Command{Use: "status [NAME...]", Short: "Attainment, error budget, burn rates, alerts, forecast and coverage",
		Long: `Reads each SLO's SLI and shows its attainment over the window, the error
budget, burn rates over 5m, 30m, 1h, 2h, 6h, 1d and 3d, the multiwindow
alert states (1h and 5m, 6h and 30m page; 1d and 2h, 3d and 6h ticket),
the forecast of when the budget runs out at the 1h burn, and the share of
each window that had data. The formulas are in docs/sre.md.`,
		Example: `k8g slo status --sre-file sre.yaml --prometheus-url https://prometheus:9090
k8g slo status checkout-availability --sre-file sre.yaml -o json
# As of the end of November
k8g slo status --sre-file sre.yaml --db k8g.db --at 2026-12-01T00:00:00Z`,
		RunE: func(cmd *cobra.Command, args []string) error {
			rep, err := runSLOs(cmd, cfg, flags, args)
			if err != nil {
				return err
			}
			if *output == "json" || *output == "yaml" {
				return writeStructured(out, *output, rep)
			}
			return renderSLOReport(out, rep, len(args) == 1)
		}}
}

// runSLOs evaluates the SLOs named.
func runSLOs(cmd *cobra.Command, cfg *config.Config, flags *sreFlags, names []string) (sre.SLOReport, error) {
	return runSLOsChecked(cmd, cfg, flags, names, nil)
}

// runSLOsChecked is runSLOs with a precheck that sees the SLOs before
// anything is read and may refuse them.
func runSLOsChecked(cmd *cobra.Command, cfg *config.Config, flags *sreFlags, names []string, precheck func([]sre.SLO) error) (sre.SLOReport, error) {
	now, err := flags.now()
	if err != nil {
		return sre.SLOReport{}, err
	}
	d, err := flags.declarations(cfg)
	if err != nil {
		return sre.SLOReport{}, err
	}
	slos, err := selectSLOs(d, names)
	if err != nil {
		return sre.SLOReport{}, err
	}
	if precheck != nil {
		if err := precheck(slos); err != nil {
			return sre.SLOReport{}, err
		}
	}
	rt := flags.runtime(cmd, cfg, d)
	defer rt.close()
	if err := rt.needs(slos, false); err != nil {
		return sre.SLOReport{}, err
	}
	rep := rt.evaluateSLOs(cmd.Context(), slos, now)
	logFor(cmd, "sre").Debugf("%s evaluated %d SLO(s) as of %s", actor(), len(rep.SLOs), now.Format("2006-01-02T15:04:05Z"))
	return rep, nil
}

// sloPolicies are the conditions 'k8g slo check --fail-on' takes.
var sloPolicies = []string{"exhausted", "page", "ticket", "at-risk", "no-data", "low-coverage"}

func sloCheckCommand(out io.Writer, output *string, cfg *config.Config, flags *sreFlags) *cobra.Command {
	var failOn []string
	var minCoverage float64
	cmd := &cobra.Command{Use: "check [NAME...]", Short: "Exit 6 when an SLO meets a --fail-on condition, for CI or cron",
		Long: `Evaluates the SLOs like status and exits 6 when one of them meets a
--fail-on condition:

  exhausted     the error budget is spent;
  page          a page alert fires (1h and 5m, or 6h and 30m);
  ticket        a ticket alert fires (1d and 2h, or 3d and 6h);
  at-risk       any alert fires;
  no-data       the window has no data or no traffic, or the read failed
                (not period-start: a calendar month's first step, or
                its first hour without traffic yet);
  low-coverage  less of the window than --min-coverage had data.

Exit 0 otherwise. Nothing is sent anywhere.`,
		Example: `k8g slo check --sre-file sre.yaml --fail-on exhausted,page
k8g slo check checkout-availability --sre-file sre.yaml --fail-on exhausted,no-data,low-coverage --min-coverage 95`,
		RunE: func(cmd *cobra.Command, args []string) error {
			for _, p := range failOn {
				if !slices.Contains(sloPolicies, p) {
					return fail(2, "--fail-on takes "+strings.Join(sloPolicies, ", "))
				}
			}
			if minCoverage < 0 || minCoverage > 100 {
				return fail(2, "--min-coverage is a percent from 0 to 100")
			}
			rep, err := runSLOsChecked(cmd, cfg, flags, args, func(slos []sre.SLO) error { return alertPoliciesCanFire(slos, failOn) })
			if err != nil {
				return err
			}
			type verdict struct {
				Name    string   `json:"name"`
				State   string   `json:"state"`
				Matched []string `json:"matched"`
			}
			res := struct {
				SchemaVersion string        `json:"schemaVersion"`
				Fails         bool          `json:"fails"`
				FailOn        []string      `json:"failOn"`
				Results       []verdict     `json:"results"`
				Report        sre.SLOReport `json:"report"`
			}{SchemaVersion: "k8g.slo-check/v1alpha1", FailOn: failOn, Report: rep, Results: []verdict{}}
			for _, s := range rep.SLOs {
				vd := verdict{Name: s.Name, State: s.State, Matched: []string{}}
				for _, p := range failOn {
					if sloMatches(s, p, minCoverage) {
						vd.Matched = append(vd.Matched, p)
					}
				}
				res.Fails = res.Fails || len(vd.Matched) > 0
				res.Results = append(res.Results, vd)
			}
			if *output == "json" || *output == "yaml" {
				if err := writeStructured(out, *output, res); err != nil {
					return err
				}
			} else {
				v := newReportView(out)
				g := v.caps.G()
				state := v.caps.Paint(tui.OK, g.Check+" pass")
				if res.Fails {
					state = v.caps.Paint(tui.Critical, g.Cross+" fail")
				}
				v.title("slo check", state, "fail on "+strings.Join(failOn, ", "))
				v.block(func(w io.Writer) {
					fmt.Fprintln(w, "SLO\tSTATE\tMATCHED")
					for _, r := range res.Results {
						fmt.Fprintf(w, "%s\t%s\t%s\n", r.Name, r.State, dash(strings.Join(r.Matched, ", ")))
					}
				})
				renderStepWarnings(v, reportStepWarnings(rep))
				if err := v.flush(out); err != nil {
					return err
				}
			}
			if res.Fails {
				return fail(6, "an SLO meets a --fail-on condition")
			}
			return nil
		}}
	cmd.Flags().StringSliceVar(&failOn, "fail-on", []string{"exhausted", "page"}, "Conditions that exit 6: "+strings.Join(sloPolicies, ", "))
	cmd.Flags().Float64Var(&minCoverage, "min-coverage", 90, "Percent of the window that must have data, for low-coverage")
	return cmd
}

// alertPolicies are the --fail-on conditions met by an alert firing, and
// the severity each needs ("" for any).
var alertPolicies = map[string]string{"page": "page", "ticket": "ticket", "at-risk": ""}

// alertPoliciesCanFire refuses, before anything is read, a --fail-on
// alert condition that an SLO's step makes impossible: with a 1h step no
// page alert is ever evaluated, so 'check --fail-on page' would pass
// forever. A step that leaves only some alerts of a severity unevaluable
// is a warning (stepWarnings), not an error.
func alertPoliciesCanFire(slos []sre.SLO, failOn []string) error {
	for _, p := range failOn {
		sev, ok := alertPolicies[p]
		if !ok {
			continue
		}
		for _, s := range slos {
			if !s.CanFire(sev) {
				return fail(2, fmt.Sprintf("--fail-on %s can never match slo %q: its step %s does not divide the windows of any %s alert; declare a step of 1m or 5m, or leave %s out", p, evidence.Safe(s.Name), stepWord(s), alertWord(sev), p))
			}
		}
	}
	return nil
}

func alertWord(severity string) string {
	if severity == "" {
		return "burn"
	}
	return severity
}

// stepWarnings are the SLOs' StepWarning texts.
func stepWarnings(slos []sre.SLO) []string {
	out := []string{}
	for _, s := range slos {
		if w := s.StepWarning(); w != "" {
			out = append(out, w)
		}
	}
	return out
}

// reportStepWarnings are the step warnings of an evaluated report, from
// its unevaluable alerts.
func reportStepWarnings(rep sre.SLOReport) []string {
	var out []string
	for _, s := range rep.SLOs {
		var names []string
		for _, a := range s.Alerts {
			if a.State == sre.AlertUnevaluable {
				names = append(names, a.Name)
			}
		}
		if len(names) > 0 {
			out = append(out, fmt.Sprintf("slo %q: its step %s cannot evaluate %s; a step of 1m or 5m serves every alert", evidence.Safe(s.Name), s.Step, strings.Join(names, ", ")))
		}
	}
	return out
}

func renderStepWarnings(v *reportView, warnings []string) {
	if len(warnings) == 0 {
		return
	}
	v.heading("Warnings")
	for _, w := range warnings {
		v.wrapped(3, 2, tui.Warning, w)
	}
}

func sloMatches(s sre.SLOStatus, policy string, minCoverage float64) bool {
	firing := func(sev string) bool {
		for _, a := range s.Alerts {
			if a.State == sre.AlertFiring && (sev == "" || a.Severity == sev) {
				return true
			}
		}
		return false
	}
	switch policy {
	case "exhausted":
		return s.State == sre.StateExhausted
	case "page":
		return firing("page")
	case "ticket":
		return firing("ticket")
	case "at-risk":
		return firing("")
	case "no-data":
		return s.State == sre.StateNoData
	case "low-coverage":
		return s.Coverage.Percent < minCoverage
	}
	return false
}

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return evidence.Safe(s)
}

func stepWord(s sre.SLO) string {
	d := s.SLI.Step()
	if d%3600_000_000_000 == 0 {
		return fmt.Sprintf("%dh", int(d.Hours()))
	}
	return fmt.Sprintf("%dm", int(d.Minutes()))
}

func pct(p *float64, digits int) string {
	if p == nil {
		return "-"
	}
	return fmt.Sprintf("%.*f%%", digits, *p)
}

func num(p *float64) string {
	if p == nil {
		return "-"
	}
	return fmt.Sprintf("%.2f", *p)
}

func sloStateRole(state string) tui.Role {
	switch state {
	case sre.StateOK, sre.SLAMet:
		return tui.OK
	case sre.StateAtRisk:
		return tui.Warning
	case sre.StateExhausted, sre.SLABreached:
		return tui.Critical
	}
	return tui.Meta
}

// amount writes a quantity of the SLI's unit.
func amount(v float64, unit string) string {
	if unit == "seconds" {
		return humanSeconds(v)
	}
	return fmt.Sprintf("%.0f events", v)
}

func humanSeconds(s float64) string {
	neg := s < 0
	if neg {
		s = -s
	}
	var t string
	switch {
	case s >= 86400:
		t = fmt.Sprintf("%.1fd", s/86400)
	case s >= 3600:
		t = fmt.Sprintf("%.1fh", s/3600)
	case s >= 60:
		t = fmt.Sprintf("%.1fm", s/60)
	default:
		t = fmt.Sprintf("%.0fs", s)
	}
	if neg {
		return "-" + t
	}
	return t
}

func renderSLOReport(out io.Writer, rep sre.SLOReport, detail bool) error {
	v := newReportView(out)
	v.title("slo status", "as of "+rep.EvaluatedAt.Format("2006-01-02 15:04 UTC"), fmt.Sprintf("%d %s", len(rep.SLOs), pluralWord(len(rep.SLOs), "SLO", "SLOs")))
	v.block(func(w io.Writer) {
		fmt.Fprintln(w, "SLO\tOBJECTIVE\tWINDOW\tATTAINMENT\tBUDGET LEFT\tBURN 1H\tCOVERAGE\tSTATE")
		for _, s := range rep.SLOs {
			burn := "-"
			for _, b := range s.BurnRates {
				if b.Window == "1h" {
					burn = num(b.BurnRate)
				}
			}
			fmt.Fprintf(w, "%s\t%g%%\t%s\t%s\t%s\t%s\t%.1f%%\t%s\n", s.Name, s.Objective, s.Window, pct(s.AttainmentPercent, 3), pct(s.Budget.RemainingPercent, 1), burn, s.Coverage.Percent, s.State)
		}
	})
	for _, s := range rep.SLOs {
		if s.Error != "" {
			v.wrapped(3, 2, tui.Warning, s.Name+": "+s.Error)
		}
	}
	renderStepWarnings(v, reportStepWarnings(rep))
	if detail && len(rep.SLOs) == 1 {
		renderSLODetail(v, rep.SLOs[0])
	}
	v.heading("Limits")
	for _, l := range rep.Limits {
		v.wrapped(3, 2, tui.Meta, l)
	}
	return v.flush(out)
}

func renderSLODetail(v *reportView, s sre.SLOStatus) {
	v.heading(s.Name)
	v.field(3, 12, "state", v.caps.Paint(sloStateRole(s.State), s.State))
	v.field(3, 12, "sli", s.SLI+", step "+s.Step)
	v.field(3, 12, "window", s.WindowStart.Format("2006-01-02 15:04")+" to "+s.WindowEnd.Format("2006-01-02 15:04 UTC"))
	v.field(3, 12, "measured", fmt.Sprintf("%s good of %s (%s bad)", amount(s.Good, s.Unit), amount(s.Total, s.Unit), amount(s.Bad, s.Unit)))
	b := s.Budget
	v.field(3, 12, "budget", fmt.Sprintf("%s allowed (%.4g of total), %s consumed (%s), %s left (%s)", amount(b.Allowed, s.Unit), b.Fraction, amount(b.Consumed, s.Unit), pct(b.ConsumedPercent, 1), amount(b.Remaining, s.Unit), pct(b.RemainingPercent, 1)))
	f := s.Forecast
	fc := f.State + ": " + f.Reason
	if f.ExhaustsAt != nil {
		fc = "runs out " + f.ExhaustsAt.Format("2006-01-02 15:04 UTC") + " (" + humanSeconds(*f.SecondsLeft) + "), " + f.Reason
	}
	v.field(3, 12, "forecast", fc)
	v.field(3, 12, "coverage", fmt.Sprintf("%.2f%% of the window had data; %d %s", s.Coverage.Percent, s.Coverage.GapCount, pluralWord(s.Coverage.GapCount, "gap", "gaps")))
	for _, g := range s.Coverage.Gaps {
		v.wrapped(17, 2, tui.Meta, "gap "+g.From.Format("2006-01-02 15:04")+" to "+g.To.Format("2006-01-02 15:04 UTC"))
	}
	q := s.Quality
	if parts := qualityParts(q); len(parts) > 0 {
		v.field(3, 12, "data", strings.Join(parts, ", "))
	}
	if q.UnknownCluster {
		v.wrapped(17, 2, tui.Warning, sre.UnknownClusterNote+".")
	}
	v.heading("Burn rates")
	v.block(func(w io.Writer) {
		fmt.Fprintln(w, "WINDOW\tERROR RATIO\tBURN RATE\tCOVERAGE\tNOTE")
		for _, br := range s.BurnRates {
			ratio := "-"
			if br.ErrorRatio != nil {
				ratio = fmt.Sprintf("%.6f", *br.ErrorRatio)
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%.1f%%\t%s\n", br.Window, ratio, num(br.BurnRate), br.CoveragePercent, dash(br.Unavailable))
		}
	})
	v.heading("Alerts (computed, sent nowhere)")
	v.block(func(w io.Writer) {
		fmt.Fprintln(w, "ALERT\tSEVERITY\tWINDOWS\tTHRESHOLD\tLONG\tSHORT\tSTATE")
		for _, a := range s.Alerts {
			fmt.Fprintf(w, "%s\t%s\t%s and %s\t%.2f\t%s\t%s\t%s\n", a.Name, a.Severity, a.Long, a.Short, a.Threshold, num(a.LongBurn), num(a.ShortBurn), a.State)
		}
	})
}

func qualityParts(q sre.DataQuality) []string {
	var parts []string
	add := func(n int, what string) {
		if n > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", n, what))
		}
	}
	add(q.Series, "series summed")
	add(q.InvalidPoints, "invalid points (gaps)")
	add(q.OffGridPoints, "points off the step grid (dropped)")
	add(q.DuplicatePoints, "duplicate points (dropped)")
	add(q.ClampedPoints, "points with more good than total (capped)")
	add(q.NoTrafficSteps, "steps without traffic")
	add(q.BadAbsentSteps, "steps read as 0 bad (the bad query has no series yet)")
	add(q.Cases, "matching cases")
	if q.Clusters > 1 {
		add(q.Clusters, "clusters")
	}
	add(q.SkippedEpisodes, "episodes ending before they start (skipped)")
	add(q.UnknownSeverity, "cases without a severity (skipped)")
	if q.Truncated {
		parts = append(parts, "only the most recent cases were read")
	}
	return parts
}
