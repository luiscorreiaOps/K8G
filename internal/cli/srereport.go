package cli

import (
	"context"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/luiscorreiaOps/K8G/internal/config"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
	"github.com/luiscorreiaOps/K8G/internal/incidentstore"
	"github.com/luiscorreiaOps/K8G/internal/sre"
	"github.com/luiscorreiaOps/K8G/internal/tui"
)

// itemQuery is what 'k8g slo report' measures: SLOs by name, or the SLOs
// and incidents of one resource, over one period.
type itemQuery struct {
	names    []string
	forRef   string
	cluster  string
	period   string
	timezone string
}

func sloReportCommand(out io.Writer, output *string, cfg *config.Config, flags *sreFlags) *cobra.Command {
	var q itemQuery
	cmd := &cobra.Command{Use: "report [NAME...]", Short: "SLOs over any period, or one resource's SLOs and incidents",
		Long: `Measures SLOs over a period you choose, whatever their declared window:
attainment against the objective, the error budget of the period, and
how much of it had data. With --for, it reports one resource: the SLOs
about it (their subject, or an incident SLI scoped to it) and, with
--db, its incidents in the period: how many, how long they were open,
and the time to acknowledge, mitigate and resolve them.

--period is 24h, 7d, 30d (any Nh up to 72h, Nd up to 93d), today,
month, previous-month, YYYY-MM, or FROM..TO with dates (YYYY-MM-DD) or
RFC 3339 times. Calendar periods follow --timezone (UTC by default).`,
		Example: `k8g slo report --period 7d --sre-file sre.yaml
k8g slo report checkout-availability --period previous-month --sre-file sre.yaml
# One resource: its SLOs and incidents this month
k8g slo report --for deployment/checkout -n shop --period month --sre-file sre.yaml --db k8g.db
k8g slo report --for shop/deployment/checkout --period 2026-12-01..2026-12-15 --timezone America/Sao_Paulo -o json`,
		RunE: func(cmd *cobra.Command, args []string) error {
			q.names = args
			rep, err := runItemReport(cmd.Context(), cmd, cfg, flags, q)
			if err != nil {
				return err
			}
			if *output == "json" || *output == "yaml" {
				return writeStructured(out, *output, rep)
			}
			return renderItemReport(out, rep)
		}}
	cmd.Flags().StringVar(&q.forRef, "for", "", "Report one resource, [NAMESPACE/]KIND/NAME (namespace from -n otherwise)")
	cmd.Flags().StringVar(&q.period, "period", "7d", "Period: Nh, Nd, today, month, previous-month, YYYY-MM or FROM..TO")
	cmd.Flags().StringVar(&q.timezone, "timezone", "", "IANA time zone of calendar periods (default UTC)")
	cmd.Flags().StringVar(&q.cluster, "cluster", "", "With --for: only the incidents of this cluster identity hash (the \"cluster\" value in 'k8g cases list -o json'), when one --db records several clusters")
	return cmd
}

// runItemReport builds the report of q; the console runs it too.
func runItemReport(ctx context.Context, cmd *cobra.Command, cfg *config.Config, flags *sreFlags, q itemQuery) (sre.ItemReport, error) {
	now, err := flags.now()
	if err != nil {
		return sre.ItemReport{}, err
	}
	d, err := flags.declarations(cfg)
	if err != nil {
		return sre.ItemReport{}, err
	}
	loc := time.UTC
	if q.timezone != "" {
		if loc, err = time.LoadLocation(q.timezone); err != nil || q.timezone == "Local" {
			return sre.ItemReport{}, fail(2, "--timezone must be an IANA time zone such as UTC or America/Sao_Paulo")
		}
	}
	p, err := sre.ParseReportPeriod(q.period, now, loc)
	if err != nil {
		return sre.ItemReport{}, fail(2, "--period: "+err.Error())
	}
	rep := sre.ItemReport{SchemaVersion: sre.ItemReportVersion, EvaluatedAt: now, Period: p, SLOs: []sre.SLOPeriodStatus{}, Limits: sre.ItemLimits}
	var slos []sre.SLO
	var ns, kind, name string
	if q.cluster != "" && q.forRef == "" {
		return rep, fail(2, "--cluster applies to --for")
	}
	if q.forRef != "" {
		if len(q.names) > 0 {
			return rep, fail(2, "name SLOs or give --for, not both")
		}
		if ns, kind, name, err = splitFor(q.forRef, cfg); err != nil {
			return rep, err
		}
		kind = sre.CanonicalKind(kind)
		rep.Subject = ns + "/" + kind + "/" + name
		rep.Cluster = q.cluster
		slos = sre.SubjectSLOs(d, q.cluster, ns, kind, name)
	} else if slos, err = selectSLOs(d, q.names); err != nil {
		return rep, err
	}
	rt := flags.runtime(cmd, cfg, d)
	defer rt.close()
	if err := rt.needs(slos, false); err != nil {
		return rep, err
	}
	if q.forRef != "" && flags.db != "" && rt.store == nil {
		store, err := openExistingStore(flags.db, "'k8g slo report'")
		if err != nil {
			return rep, err
		}
		rt.store = store
	}
	ctx, cancel := context.WithTimeout(ctx, sreReadTimeout)
	defer cancel()
	for _, s := range slos {
		empty := sre.SLIData{Kind: s.SLI.Kind(), Step: s.SLI.Step(), Start: s.PeriodFetch(p.Span).From}
		if why := s.PeriodProblem(p.Span); why != "" {
			st := sre.EvaluateSLOPeriod(s, empty, p.Span)
			st.Error = why
			rep.SLOs = append(rep.SLOs, st)
			continue
		}
		data, msg := rt.read(ctx, s, s.PeriodFetch(p.Span), now)
		st := sre.EvaluateSLOPeriod(s, data, p.Span)
		if msg != "" {
			st = sre.EvaluateSLOPeriod(s, empty, p.Span)
			st.Error = msg
		}
		rep.SLOs = append(rep.SLOs, st)
	}
	if q.forRef != "" && rt.store != nil {
		got, err := rt.readCases(ctx, q.cluster, ns)
		if err != nil {
			return rep, fail(1, "cannot read cases: "+evidence.SafeText(err.Error(), 300))
		}
		// A mistyped --cluster must not read as "no incidents" unnoticed;
		// a healthy cluster with none yet is not an error either.
		if q.cluster != "" && len(got.cases) == 0 {
			known, err := rt.store.List(ctx, incidentstore.ListFilter{Cluster: q.cluster, Limit: 1})
			if err != nil {
				return rep, fail(1, "cannot read incidents: "+evidence.SafeText(err.Error(), 300))
			}
			if len(known) == 0 {
				rep.Warnings = append(rep.Warnings, "--db has no incident of this cluster yet: none is counted. A cluster with no incident recorded reads the same as a mistyped --cluster; 'k8g cases list -o json' shows the cluster values it holds.")
			}
		}
		inc := sre.ResourceIncidents(got.cases, got.truncated, q.cluster, ns, kind, name, p.Span, now)
		rep.Incidents = &inc
	}
	return rep, nil
}

func renderItemReport(out io.Writer, rep sre.ItemReport) error {
	v := newReportView(out)
	subject := ""
	if rep.Subject != "" {
		subject = v.caps.Paint(tui.Strong, evidence.Safe(rep.Subject))
		if rep.Cluster != "" {
			subject += " in " + evidence.Safe(rep.Cluster)
		}
	}
	v.title("slo report", subject, rep.Period.Label, rep.Period.Span.From.Format("2006-01-02 15:04")+" to "+rep.Period.Span.To.Format("2006-01-02 15:04")+" UTC")
	v.heading("SLOs")
	if len(rep.SLOs) == 0 {
		msg := "No SLO is declared."
		if rep.Subject != "" {
			msg = "No SLO is about this resource. 'k8g slo set NAME --for " + rep.Subject + " --sli availability --objective 99.5' adds one."
		}
		v.wrapped(3, 2, tui.Meta, msg)
	} else {
		v.block(func(w io.Writer) {
			fmt.Fprintln(w, "NAME\tSTATE\tATTAINED\tOBJECTIVE\tBUDGET USED\tCOVERAGE\tSLI")
			for _, s := range rep.SLOs {
				fmt.Fprintf(w, "%s\t%s\t%s\t%g%%\t%s\t%.1f%%\t%s\n", evidence.Safe(s.Name), v.caps.Paint(periodRole(s.State), s.State), pct(s.AttainmentPercent, 3), s.Objective, pct(s.Budget.ConsumedPercent, 1), s.Coverage.Percent, s.SLI)
			}
		})
		for _, s := range rep.SLOs {
			if s.Error != "" {
				v.wrapped(3, 2, tui.Warning, evidence.Safe(s.Name)+": "+evidence.SafeText(s.Error, 400))
			}
		}
	}
	if inc := rep.Incidents; inc != nil {
		v.heading("Incidents")
		if inc.Episodes == 0 {
			v.wrapped(3, 2, tui.Meta, "No incident of this resource in the period (as recorded with --db).")
		} else {
			v.field(3, 10, "episodes", fmt.Sprintf("%d in %d %s", inc.Episodes, inc.Cases, pluralWord(inc.Cases, "case", "cases")))
			v.field(3, 10, "open", fmt.Sprintf("%s (%.2f%% of the period)", humanSeconds(inc.OpenSeconds), inc.OpenPercent))
			for _, m := range inc.Metrics {
				if m.MeanSeconds == nil || m.Metric == sre.MTTD || m.Metric == sre.MTBF {
					continue
				}
				v.field(3, 10, strings.ToLower(string(m.Metric)), fmt.Sprintf("mean %s, median %s (%d)", humanSeconds(*m.MeanSeconds), humanSeconds(*m.MedianSeconds), m.N))
			}
			v.block(func(w io.Writer) {
				fmt.Fprintln(w, "STARTED\tSEVERITY\tSTATUS\tOPEN\tINCIDENT")
				for _, e := range inc.Recent {
					fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", e.Started.Format("2006-01-02 15:04"), dash(e.Severity), e.Status, humanSeconds(e.OpenFor), evidence.Safe(e.IncidentID))
				}
			})
		}
	} else if rep.Subject != "" {
		v.wrapped(3, 2, tui.Meta, "Pass --db to add this resource's incidents.")
	}
	for _, w := range rep.Warnings {
		v.wrapped(3, 2, tui.Warning, evidence.SafeText(w, 400))
	}
	v.heading("Limits")
	for _, l := range rep.Limits {
		v.wrapped(3, 2, tui.Meta, l)
	}
	return v.flush(out)
}

func periodRole(state string) tui.Role {
	switch state {
	case sre.PeriodMet:
		return tui.OK
	case sre.PeriodBelow:
		return tui.Critical
	}
	return tui.Meta
}
