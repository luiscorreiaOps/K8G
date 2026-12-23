package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/observability/prometheus"
	"github.com/luiscorreiaOps/K8G/internal/routine"
	"github.com/spf13/cobra"
)

// routineSource is where routine learn and check read history: one
// Prometheus-compatible endpoint and named PromQL series.
type routineSource struct {
	endpoint string
	headers  probeHeaderFlags
	series   []string
	days     int
	timeZone string
}

func (r *routineSource) register(cmd *cobra.Command) {
	fs := cmd.Flags()
	fs.StringVar(&r.endpoint, "prometheus-endpoint", "", "Prometheus-compatible endpoint holding the history (Prometheus, Mimir, Thanos); only read")
	r.headers.register(fs, "prometheus")
	fs.StringArrayVar(&r.series, "series", nil, "Repeatable name=PromQL: one series to learn, aggregated to a single series whose value covers the past hour, e.g. restarts=sum(increase(kube_pod_container_status_restarts_total[1h])) or pods=max_over_time(sum(kube_pod_status_phase{phase=\"Running\"})[1h:5m])")
	fs.IntVar(&r.days, "days", 28, "Days of history to read (7..90)")
	fs.StringVar(&r.timeZone, "timezone", "", "IANA time zone of the company's working hours, e.g. America/Sao_Paulo (default: this machine's)")
}

type namedQuery struct{ name, query string }

func (r *routineSource) validate() ([]namedQuery, *time.Location, *prometheus.Client, error) {
	if r.endpoint == "" {
		return nil, nil, nil, fail(2, "requires --prometheus-endpoint")
	}
	if len(r.series) == 0 || len(r.series) > routine.MaxSeries {
		return nil, nil, nil, fail(2, fmt.Sprintf("requires 1 to %d --series name=PromQL", routine.MaxSeries))
	}
	if r.days < 7 || r.days > routine.MaxWindowDays {
		return nil, nil, nil, fail(2, "--days must be 7..90")
	}
	loc := time.Local
	if r.timeZone != "" {
		var err error
		if loc, err = time.LoadLocation(r.timeZone); err != nil {
			return nil, nil, nil, fail(2, "--timezone must be an IANA time zone such as America/Sao_Paulo")
		}
	}
	var queries []namedQuery
	seen := map[string]bool{}
	for _, s := range r.series {
		name, query, ok := strings.Cut(s, "=")
		name, query = strings.TrimSpace(name), strings.TrimSpace(query)
		if !ok || query == "" || len(query) > 2048 || seen[name] {
			return nil, nil, nil, fail(2, "each --series must be a distinct name=PromQL")
		}
		seen[name] = true
		queries = append(queries, namedQuery{name, query})
	}
	client, err := prometheus.New(r.endpoint, 60*time.Second)
	if err != nil {
		return nil, nil, nil, fail(2, "invalid --prometheus-endpoint: "+err.Error())
	}
	if client.Headers, err = r.headers.resolve(r.endpoint); err != nil {
		return nil, nil, nil, fail(2, err.Error())
	}
	return queries, loc, client, nil
}

// fetch reads one hourly series between start and end.
func fetchHourly(ctx context.Context, c *prometheus.Client, q namedQuery, start, end time.Time) ([]routine.Point, error) {
	res, err := c.QueryRange(ctx, q.query, start, end, time.Hour)
	if err != nil {
		return nil, fmt.Errorf("series %s: %w", q.name, err)
	}
	if res.ResultType != "matrix" || len(res.Series) != 1 {
		return nil, fmt.Errorf("series %s: the query returned %d series; aggregate it to one, e.g. with sum(...)", q.name, len(res.Series))
	}
	// A value at T covers the hour before it (increase(...[1h]),
	// max_over_time(...[1h])), so it counts for the hour starting at T-1h.
	points := make([]routine.Point, 0, len(res.Series[0].Samples))
	for _, s := range res.Series[0].Samples {
		points = append(points, routine.Point{At: s.Timestamp.Add(-time.Hour), Value: s.Float})
	}
	return points, nil
}

func routineCommand(out io.Writer, output *string) *cobra.Command {
	root := &cobra.Command{Use: "routine", Short: "Learn a cluster's hourly routines (what workdays and weekends usually bring at each hour) from metric history"}

	learnSrc := &routineSource{}
	var learnOut string
	learn := &cobra.Command{Use: "learn", Short: "Learn routines from the last --days of history and write them to a new file", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		if learnOut == "" {
			return fail(2, "requires --out (a new file)")
		}
		queries, loc, client, err := learnSrc.validate()
		if err != nil {
			return err
		}
		now := time.Now().UTC().Truncate(time.Hour)
		f := routine.File{SchemaVersion: routine.SchemaVersion, TimeZone: loc.String(), LearnedAt: now, From: now.AddDate(0, 0, -learnSrc.days), To: now}
		for _, q := range queries {
			points, err := fetchHourly(cmd.Context(), client, q, f.From, f.To)
			if err != nil {
				return fail(1, err.Error())
			}
			s, err := routine.Learn(q.name, points, loc)
			if err != nil {
				return fail(1, err.Error())
			}
			f.Series = append(f.Series, s)
		}
		if err := routine.Save(learnOut, f); err != nil {
			return fail(1, "cannot write --out: "+err.Error())
		}
		return printRoutines(out, *output, f, loc)
	}}
	learnSrc.register(learn)
	learn.Flags().StringVar(&learnOut, "out", "", "New file for the learned routines (owner-only; never overwritten)")
	root.AddCommand(learn)

	checkSrc := &routineSource{}
	var holdoutDays int
	check := &cobra.Command{Use: "check", Short: "Learn from older history and judge the most recent --holdout-days with it: what the routines explain and what still stands out", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		queries, loc, client, err := checkSrc.validate()
		if err != nil {
			return err
		}
		if holdoutDays < 1 || holdoutDays*2 > checkSrc.days {
			return fail(2, "--holdout-days must be at least 1 and at most half of --days")
		}
		now := time.Now().UTC().Truncate(time.Hour)
		start, split := now.AddDate(0, 0, -checkSrc.days), now.AddDate(0, 0, -holdoutDays)
		var results []routine.Holdout
		f := routine.File{SchemaVersion: routine.SchemaVersion, TimeZone: loc.String(), LearnedAt: split, From: start, To: split}
		for _, q := range queries {
			points, err := fetchHourly(cmd.Context(), client, q, start, now)
			if err != nil {
				return fail(1, err.Error())
			}
			var train, test []routine.Point
			for _, p := range points {
				if p.At.Before(split) {
					train = append(train, p)
				} else {
					test = append(test, p)
				}
			}
			s, err := routine.Learn(q.name, train, loc)
			if err != nil {
				return fail(1, err.Error())
			}
			f.Series = append(f.Series, s)
			results = append(results, s.Test(test, loc))
		}
		if *output == "json" {
			enc := json.NewEncoder(out)
			enc.SetIndent("", "  ")
			return enc.Encode(struct {
				Routines routine.File      `json:"routines"`
				Holdout  []routine.Holdout `json:"holdout"`
			}{f, results})
		}
		if err := printRoutines(out, "text", f, loc); err != nil {
			return err
		}
		fmt.Fprintf(out, "\nHoldout: the last %d day(s), judged by routines learned from the %d days before\n", holdoutDays, checkSrc.days-holdoutDays)
		w := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
		fmt.Fprintln(w, "SERIES\tHOURS\tACTIVE\tEXPLAINED\tABOVE ROUTINE\tNO ROUTINE\tROUTINE MISSED")
		for _, h := range results {
			fmt.Fprintf(w, "%s\t%d\t%d\t%d\t%d\t%d\t%d\n", h.Series, h.Hours, h.Active, h.Explained, h.Above, h.Unexplained, h.Below)
		}
		if err := w.Flush(); err != nil {
			return err
		}
		for _, h := range results {
			for _, e := range h.Examples {
				fmt.Fprintf(out, "  %s %s %s = %s\n", e.At.In(loc).Format("Mon 2006-01-02 15:04"), h.Series, e.Fit, strings.TrimRight(strings.TrimRight(fmt.Sprintf("%.2f", e.Value), "0"), "."))
			}
		}
		return nil
	}}
	checkSrc.register(check)
	check.Flags().IntVar(&holdoutDays, "holdout-days", 7, "Most recent days held out from learning and judged instead")
	root.AddCommand(check)

	var showFile string
	show := &cobra.Command{Use: "show", Short: "Show the routines in a learned file", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		if showFile == "" {
			return fail(2, "requires --file")
		}
		f, err := routine.Load(showFile)
		if err != nil {
			return fail(2, "invalid routines file: "+err.Error())
		}
		loc, _ := f.Location()
		if f.Stale(time.Now()) {
			fmt.Fprintf(out, "This file was learned %s, more than %d days ago: learn again before using it.\n", f.LearnedAt.Format(time.RFC3339), int(routine.MaxAge.Hours()/24))
		}
		return printRoutines(out, *output, f, loc)
	}}
	show.Flags().StringVar(&showFile, "file", "", "Routines file written by 'k8g routine learn'")
	root.AddCommand(show)
	return root
}

// printRoutines lists every routine bucket of f.
func printRoutines(out io.Writer, output string, f routine.File, loc *time.Location) error {
	if output == "json" {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(f)
	}
	fmt.Fprintf(out, "Routines learned from %s to %s (%s)\n", f.From.In(loc).Format("2006-01-02"), f.To.In(loc).Format("2006-01-02"), loc)
	for _, s := range f.Series {
		n := 0
		for _, b := range s.Buckets {
			if b.Routine {
				fmt.Fprintln(out, "  "+b.Describe(s.Name, loc))
				n++
			}
		}
		if n == 0 {
			fmt.Fprintf(out, "  %s: no hour repeats on most days\n", s.Name)
		}
	}
	return nil
}
