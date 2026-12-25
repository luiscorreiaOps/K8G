package cli

import (
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/luiscorreiaOps/K8G/internal/config"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
	"github.com/luiscorreiaOps/K8G/internal/sre"
	"github.com/luiscorreiaOps/K8G/internal/tui"
)

// slaCommand is 'k8g sla': commitments to someone, measured per calendar
// period from declared SLOs and from the cases of --db.
func slaCommand(out io.Writer, output *string, cfg *config.Config) *cobra.Command {
	flags := &sreFlags{}
	root := &cobra.Command{Use: "sla", Short: "Service level agreements: availability, response times and credits per period",
		Long: `Measure declared service level agreements. An SLA is a commitment to a
party ("customer-a", "internal:payments") for a service, per calendar
month or quarter in a declared time zone:

  availability  a contractual target over one or more declared SLOs,
                normally looser than them, with maintenance windows left
                out and optional credit tiers;
  response      acknowledge, mitigate and resolve limits per severity,
                on a 24x7 or business-hours clock, from 'k8g cases'.

A period is met, at risk (the last hour's error ratio, kept for the rest
of the period, would spend the allowed downtime), breached or unknown:
time without data is never counted as met. Credits are computed text
only. Nothing is sent anywhere and nothing writes to the cluster.

Declarations live in --sre-file or in the sre section of --config. See
docs/sre.md for the calendar, time zone, maintenance and business-hours
rules.`,
		Example: `k8g sla list --sre-file sre.yaml
k8g sla status --sre-file sre.yaml --prometheus-url https://prometheus:9090 --db k8g.db
# The monthly report of November, for an attachment
k8g sla report checkout-gold --period 2026-11 --sre-file sre.yaml --db k8g.db -o markdown > checkout-2026-11.md
# In cron: exit 6 per each SLA's failOn policy
k8g sla check --sre-file sre.yaml --db k8g.db`}
	flags.register(root)
	root.AddCommand(slaListCommand(out, output, cfg, flags), slaValidateCommand(out, output, cfg, flags))
	root.AddCommand(slaStatusCommand(out, output, cfg, flags, "status"), slaStatusCommand(out, output, cfg, flags, "report"), slaCheckCommand(out, output, cfg, flags))
	root.AddCommand(slaSetCommand(out, output, cfg, flags), slaRemoveCommand(out, output, cfg, flags), showCommand(out, output, cfg, flags, sre.KindSLA))
	return root
}

func slaListCommand(out io.Writer, output *string, cfg *config.Config, flags *sreFlags) *cobra.Command {
	return &cobra.Command{Use: "list", Short: "List the declared SLAs",
		Long:    `Lists the declared SLAs: party, service, owner, period, time zone and commitments. Nothing is read but the declarations.`,
		Example: `k8g sla list --sre-file sre.yaml`,
		Args:    cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
			d, err := flags.declarations(cfg)
			if err != nil {
				return err
			}
			if *output == "json" || *output == "yaml" {
				return writeStructured(out, *output, struct {
					SLAs []sre.SLA `json:"slas"`
				}{append([]sre.SLA{}, d.SLAs...)})
			}
			v := newReportView(out)
			v.title("sla list", "", fmt.Sprintf("%d %s", len(d.SLAs), pluralWord(len(d.SLAs), "SLA", "SLAs")))
			if len(d.SLAs) == 0 {
				v.wrapped(3, 2, tui.Meta, "No SLA is declared. Add slas to --sre-file or to the sre section of --config (docs/sre.md).")
				return v.flush(out)
			}
			v.block(func(w io.Writer) {
				fmt.Fprintln(w, "NAME\tPARTY\tSERVICE\tOWNER\tPERIOD\tTIMEZONE\tCOMMITMENTS")
				for _, a := range d.SLAs {
					var parts []string
					for _, c := range a.Availability {
						parts = append(parts, fmt.Sprintf("%g%% of %s", c.Target, strings.Join(c.SLOs, "+")))
					}
					if a.Response != nil {
						parts = append(parts, "response ("+a.Response.Clock+")")
					}
					fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", a.Name, evidence.Safe(a.Party), a.Service, a.Owner, a.Period, a.Timezone, strings.Join(parts, ", "))
				}
			})
			return v.flush(out)
		}}
}

func slaValidateCommand(out io.Writer, output *string, cfg *config.Config, flags *sreFlags) *cobra.Command {
	c := sloValidateCommand(out, output, cfg, flags)
	c.Example = `k8g sla validate --sre-file sre.yaml`
	return c
}

func slaStatusCommand(out io.Writer, output *string, cfg *config.Config, flags *sreFlags, use string) *cobra.Command {
	var period string
	cmd := &cobra.Command{Use: use + " [NAME...]", Args: cobra.ArbitraryArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			rep, err := runSLAs(cmd, cfg, flags, args, period)
			if err != nil {
				return err
			}
			if use == "report" {
				logFor(cmd, "sre").Infof("%s ran an SLA report of %s for %s", actor(), strings.Join(slaNames(rep), ", "), periodLabels(rep))
			}
			switch *output {
			case "json", "yaml":
				return writeStructured(out, *output, rep)
			case "markdown":
				return renderSLAMarkdown(out, rep)
			}
			return renderSLAReport(out, rep, use)
		}}
	cmd.Flags().StringVar(&period, "period", "current", "Period: current, previous, YYYY-MM for a month or YYYY-Qn for a quarter")
	if use == "status" {
		cmd.Short = "Where each SLA stands this period: met, at risk, breached or unknown"
		cmd.Long = `Evaluates each SLA over its current period (or --period): each
availability commitment with its attainment, allowed and remaining
downtime and coverage, maintenance time apart, the credit tier that
applies, and the response commitment with the cases that breached.`
		cmd.Example = `k8g sla status --sre-file sre.yaml --prometheus-url https://prometheus:9090 --db k8g.db
k8g sla status checkout-gold --period previous --sre-file sre.yaml --db k8g.db -o json`
	} else {
		cmd.Short = "A compliance report for one period, as text, JSON, YAML or Markdown"
		cmd.Long = `Writes the compliance report of a period, for an attachment: the same
figures as status, with every case evaluated against the response
limits. -o markdown writes a document; -o json follows
schemas/sla-report.v1alpha1.json. The run is logged with who ran it.`
		cmd.Example = `k8g sla report checkout-gold --period 2026-11 --sre-file sre.yaml --db k8g.db -o markdown > report.md
k8g sla report --period 2026-Q4 --sre-file sre.yaml --db k8g.db -o json`
	}
	return cmd
}

func slaNames(rep sre.SLAReport) []string {
	var out []string
	for _, s := range rep.SLAs {
		out = append(out, s.Name)
	}
	return out
}

func periodLabels(rep sre.SLAReport) string {
	var out []string
	for _, s := range rep.SLAs {
		if !slices.Contains(out, s.Period.Label) {
			out = append(out, s.Period.Label)
		}
	}
	return strings.Join(out, ", ")
}

func runSLAs(cmd *cobra.Command, cfg *config.Config, flags *sreFlags, names []string, period string) (sre.SLAReport, error) {
	now, err := flags.now()
	if err != nil {
		return sre.SLAReport{}, err
	}
	d, err := flags.declarations(cfg)
	if err != nil {
		return sre.SLAReport{}, err
	}
	slas := d.SLAs
	if len(names) > 0 {
		slas = nil
		for _, n := range names {
			a, ok := d.FindSLA(n)
			if !ok {
				return sre.SLAReport{}, fail(3, fmt.Sprintf("no SLA named %q is declared; 'k8g sla list' shows them", evidence.Safe(n)))
			}
			slas = append(slas, a)
		}
	}
	if len(slas) == 0 {
		return sre.SLAReport{}, fail(3, "no SLA is declared: add slas to --sre-file or to the sre section of --config (docs/sre.md)")
	}
	periods := make([]sre.Period, len(slas))
	response := false
	for i, a := range slas {
		p, err := sre.ParsePeriod(a.Period, a.Location(), period, now)
		if err != nil {
			return sre.SLAReport{}, fail(2, fmt.Sprintf("--period for sla %q: %v", a.Name, err))
		}
		periods[i] = p
		response = response || a.Response != nil
	}
	rt := flags.runtime(cmd, cfg, d)
	defer rt.close()
	if err := rt.needs(referencedSLOs(d, slas), response); err != nil {
		return sre.SLAReport{}, err
	}
	rep := sre.SLAReport{SchemaVersion: sre.SLAReportVersion, EvaluatedAt: now, SLAs: []sre.SLAStatus{}, Limits: sre.SLALimits}
	for i, a := range slas {
		rep.SLAs = append(rep.SLAs, rt.evaluateSLA(cmd.Context(), a, periods[i], now))
	}
	return rep, nil
}

func slaCheckCommand(out io.Writer, output *string, cfg *config.Config, flags *sreFlags) *cobra.Command {
	var period string
	var failOn []string
	cmd := &cobra.Command{Use: "check [NAME...]", Short: "Exit 6 when an SLA's state is in its failOn policy, for CI or cron",
		Long: `Evaluates the SLAs like status and exits 6 when one's state is in its
declared failOn (breached by default; at-risk and unknown may be added).
--fail-on declares the policy for this run instead; when an SLA also
declares failOn and the two differ, the check stops: neither overrides
the other.`,
		Example: `k8g sla check --sre-file sre.yaml --db k8g.db
k8g sla check checkout-gold --fail-on breached,at-risk --sre-file sre.yaml --db k8g.db`,
		RunE: func(cmd *cobra.Command, args []string) error {
			for _, p := range failOn {
				if p != sre.SLABreached && p != sre.SLAAtRisk && p != sre.SLAUnknown {
					return fail(2, "--fail-on takes breached, at-risk and unknown")
				}
			}
			rep, err := runSLAs(cmd, cfg, flags, args, period)
			if err != nil {
				return err
			}
			if cmd.Flags().Changed("fail-on") {
				d, _ := flags.declarations(cfg)
				for i := range rep.SLAs {
					a, _ := d.FindSLA(rep.SLAs[i].Name)
					if len(a.FailOn) > 0 && !sameSet(a.FailOn, failOn) {
						return fail(2, fmt.Sprintf("--fail-on %s conflicts with sla %q's failOn %s: neither overrides the other, so change one of them", strings.Join(failOn, ","), a.Name, strings.Join(a.FailOn, ",")))
					}
					rep.SLAs[i].FailOn = failOn
					rep.SLAs[i].Fails = slices.Contains(failOn, rep.SLAs[i].State)
				}
			}
			fails := false
			for _, s := range rep.SLAs {
				fails = fails || s.Fails
			}
			if *output == "json" || *output == "yaml" {
				if err := writeStructured(out, *output, rep); err != nil {
					return err
				}
			} else {
				v := newReportView(out)
				g := v.caps.G()
				state := v.caps.Paint(tui.OK, g.Check+" pass")
				if fails {
					state = v.caps.Paint(tui.Critical, g.Cross+" fail")
				}
				v.title("sla check", state)
				v.block(func(w io.Writer) {
					fmt.Fprintln(w, "SLA\tPERIOD\tSTATE\tFAIL ON\tFAILS")
					for _, s := range rep.SLAs {
						fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", s.Name, s.Period.Label, s.State, strings.Join(s.FailOn, ","), yesNo(s.Fails))
					}
				})
				if err := v.flush(out); err != nil {
					return err
				}
			}
			if fails {
				return fail(6, "an SLA's state is in its failOn policy")
			}
			return nil
		}}
	cmd.Flags().StringVar(&period, "period", "current", "Period: current, previous, YYYY-MM or YYYY-Qn")
	cmd.Flags().StringSliceVar(&failOn, "fail-on", nil, "States that exit 6, for every SLA checked: breached, at-risk, unknown")
	return cmd
}

func sameSet(a, b []string) bool {
	x, y := slices.Clone(a), slices.Clone(b)
	slices.Sort(x)
	slices.Sort(y)
	return slices.Equal(slices.Compact(x), slices.Compact(y))
}

func localStamp(t time.Time, tz string) string {
	loc, err := time.LoadLocation(tz)
	if err != nil {
		loc = time.UTC
	}
	return t.In(loc).Format("2006-01-02 15:04 MST")
}

func renderSLAReport(out io.Writer, rep sre.SLAReport, use string) error {
	v := newReportView(out)
	v.title("sla "+use, "as of "+rep.EvaluatedAt.Format("2006-01-02 15:04 UTC"), fmt.Sprintf("%d %s", len(rep.SLAs), pluralWord(len(rep.SLAs), "SLA", "SLAs")))
	v.block(func(w io.Writer) {
		fmt.Fprintln(w, "SLA\tPARTY\tPERIOD\tSTATE\tFINAL")
		for _, s := range rep.SLAs {
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", s.Name, evidence.Safe(s.Party), s.Period.Label, s.State, yesNo(s.Final))
		}
	})
	for _, s := range rep.SLAs {
		v.heading(s.Name + "  " + s.Period.Label)
		v.field(3, 12, "state", v.caps.Paint(sloStateRole(s.State), s.State))
		v.field(3, 12, "party", evidence.Safe(s.Party)+", service "+s.Service+", owner "+s.Owner)
		v.field(3, 12, "period", localStamp(s.Period.Start, s.Timezone)+" to "+localStamp(s.Period.End, s.Timezone))
		if s.Effective == nil {
			v.wrapped(3, 2, tui.Meta, "Not in effect during this period.")
			continue
		}
		v.field(3, 12, "maintenance", fmt.Sprintf("%s so far, %s planned, %d %s", humanSeconds(s.Maintenance.Seconds), humanSeconds(s.Maintenance.PlannedSeconds), s.Maintenance.WindowCount, pluralWord(s.Maintenance.WindowCount, "window", "windows")))
		for _, a := range s.Availability {
			v.field(3, 12, "availability", fmt.Sprintf("%g%% of %s: %s", a.Target, strings.Join(a.SLOs, " and "), v.caps.Paint(sloStateRole(a.State), a.State)))
			for _, r := range a.Results {
				line := fmt.Sprintf("%s: attainment %s (worst %s, best %s), coverage %.2f%%, downtime %s of %s allowed, %.1f min left",
					r.SLO, pct(r.AttainmentPercent, 4), pct(r.WorstPercent, 4), pct(r.BestPercent, 4), r.CoveragePercent, humanSeconds(r.DowntimeSeconds), humanSeconds(r.AllowedDowntimeSeconds), r.RemainingDowntimeMinutes)
				if r.ProjectedDowntimeSeconds != nil && !s.Final {
					line += ", projected " + humanSeconds(*r.ProjectedDowntimeSeconds)
				}
				if r.Error != "" {
					line += "; " + r.Error
				}
				v.wrapped(17, 2, tui.Plain, line)
			}
			if a.Credit != nil {
				v.wrapped(17, 2, tui.Meta, "credit: "+a.Credit.Text)
			}
		}
		if r := s.Response; r != nil {
			target := ""
			if r.Target != nil {
				target = fmt.Sprintf(" against %g%%", *r.Target)
			}
			v.field(3, 12, "response", fmt.Sprintf("%s clock, compliance %s%s: %s; %d met, %d breached, %d pending, %d unknown, %d not covered", r.Clock, pct(r.CompliancePercent, 1), target, v.caps.Paint(sloStateRole(r.State), r.State), r.Met, r.Breached, r.Pending, r.Unknown, r.NotCovered))
			shown := 0
			for _, c := range r.Cases {
				if c.Outcome != sre.OutcomeBreached && use != "report" {
					continue
				}
				shown++
				v.wrapped(17, 2, caseOutcomeRole(c.Outcome), caseLine(c, s.Timezone))
			}
			if shown == 0 && use != "report" && r.Breached == 0 {
				v.wrapped(17, 2, tui.Meta, "No case breached its limits.")
			}
		}
	}
	v.heading("Limits")
	for _, l := range rep.Limits {
		v.wrapped(3, 2, tui.Meta, l)
	}
	return v.flush(out)
}

func caseOutcomeRole(o string) tui.Role {
	switch o {
	case sre.OutcomeBreached:
		return tui.Critical
	case sre.OutcomePending:
		return tui.Warning
	case sre.OutcomeMet:
		return tui.OK
	}
	return tui.Meta
}

func caseLine(c sre.CaseResponse, tz string) string {
	id := c.IncidentID
	if len(id) > 12 {
		id = id[:12]
	}
	line := fmt.Sprintf("%s %s #%d %s (%s", c.Outcome, id, c.Episode, evidence.Safe(c.Resource), dash(c.Severity))
	if c.SLASeverity != "" {
		line += " as " + evidence.Safe(c.SLASeverity)
	}
	line += "), detected " + localStamp(c.DetectedAt, tz)
	for _, t := range c.Timers {
		line += fmt.Sprintf("; %s %s of %s %s", t.Name, humanSeconds(t.ElapsedSeconds), t.Limit, t.Outcome)
		if t.Deadline != nil {
			line += " (deadline " + localStamp(*t.Deadline, tz) + ")"
		}
	}
	return line
}

// renderSLAMarkdown writes the report as a document. Every text from a
// declaration or the database is escaped for Markdown.
func renderSLAMarkdown(out io.Writer, rep sre.SLAReport) error {
	var b strings.Builder
	md := func(s string) string {
		s = evidence.Safe(s)
		r := strings.NewReplacer("\\", "\\\\", "|", "\\|", "*", "\\*", "_", "\\_", "`", "\\`", "[", "\\[", "]", "\\]", "<", "&lt;", ">", "&gt;", "#", "\\#")
		return r.Replace(s)
	}
	fmt.Fprintf(&b, "# SLA compliance report\n\nEvaluated at %s UTC by K8G. Computed figures only: nothing was sent anywhere.\n", rep.EvaluatedAt.Format("2006-01-02 15:04"))
	for _, s := range rep.SLAs {
		fmt.Fprintf(&b, "\n## %s, %s\n\n", md(s.Name), md(s.Period.Label))
		fmt.Fprintf(&b, "| | |\n|---|---|\n| Party | %s |\n| Service | %s |\n| Owner | %s |\n| Period | %s to %s |\n| State | **%s**%s |\n",
			md(s.Party), md(s.Service), md(s.Owner), localStamp(s.Period.Start, s.Timezone), localStamp(s.Period.End, s.Timezone), s.State, map[bool]string{true: " (final)", false: " (period running)"}[s.Final])
		if s.Effective == nil {
			b.WriteString("\nNot in effect during this period.\n")
			continue
		}
		fmt.Fprintf(&b, "| Maintenance | %s so far, %s planned, %d window(s) |\n", humanSeconds(s.Maintenance.Seconds), humanSeconds(s.Maintenance.PlannedSeconds), s.Maintenance.WindowCount)
		if len(s.Availability) > 0 {
			b.WriteString("\n### Availability\n\n| SLO | Target | Attainment | Worst | Best | Coverage | Downtime | Allowed | Left (min) | State |\n|---|---|---|---|---|---|---|---|---|---|\n")
			for _, a := range s.Availability {
				for _, r := range a.Results {
					fmt.Fprintf(&b, "| %s | %g%% | %s | %s | %s | %.2f%% | %s | %s | %.1f | %s |\n", md(r.SLO), a.Target, pct(r.AttainmentPercent, 4), pct(r.WorstPercent, 4), pct(r.BestPercent, 4), r.CoveragePercent, humanSeconds(r.DowntimeSeconds), humanSeconds(r.AllowedDowntimeSeconds), r.RemainingDowntimeMinutes, r.State)
				}
				if a.Credit != nil {
					fmt.Fprintf(&b, "\nCredit for %s: %s\n", md(strings.Join(a.SLOs, ", ")), md(a.Credit.Text))
				}
			}
		}
		if r := s.Response; r != nil {
			b.WriteString("\n### Response\n\n")
			target := "none declared"
			if r.Target != nil {
				target = fmt.Sprintf("%g%%", *r.Target)
			}
			fmt.Fprintf(&b, "Clock %s; compliance %s against %s: **%s**. %d met, %d breached, %d pending, %d unknown, %d not covered.\n", r.Clock, pct(r.CompliancePercent, 1), target, r.State, r.Met, r.Breached, r.Pending, r.Unknown, r.NotCovered)
			if len(r.Cases) > 0 {
				b.WriteString("\n| Case | Episode | Resource | Severity | Detected | Timers | Outcome |\n|---|---|---|---|---|---|---|\n")
				for _, c := range r.Cases {
					var ts []string
					for _, t := range c.Timers {
						ts = append(ts, fmt.Sprintf("%s %s of %s: %s", t.Name, humanSeconds(t.ElapsedSeconds), t.Limit, t.Outcome))
					}
					id := c.IncidentID
					if len(id) > 12 {
						id = id[:12]
					}
					sev := c.Severity
					if c.SLASeverity != "" {
						sev += " as " + c.SLASeverity
					}
					fmt.Fprintf(&b, "| %s | %d | %s | %s | %s | %s | %s |\n", md(id), c.Episode, md(c.Resource), md(sev), localStamp(c.DetectedAt, s.Timezone), md(strings.Join(ts, "; ")), c.Outcome)
				}
				if r.Truncated {
					fmt.Fprintf(&b, "\nOnly the first %d cases are listed.\n", sre.MaxCaseResults)
				}
			}
		}
	}
	b.WriteString("\n## Limits\n\n")
	for _, l := range rep.Limits {
		b.WriteString("- " + md(l) + "\n")
	}
	_, err := io.WriteString(out, b.String())
	return err
}
