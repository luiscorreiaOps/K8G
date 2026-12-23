package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/observability/prometheus"
	"github.com/luiscorreiaOps/K8G/internal/routine"
	"github.com/spf13/cobra"
)

// routineSource is where 'k8g learn' reads history: one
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
	fs.StringVar(&r.timeZone, "timezone", "", "IANA time zone of the company's working hours, e.g. America/Sao_Paulo (default: the TZ environment variable)")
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
	// Routines are stored with the name of their zone so every reader
	// judges the same hours: this machine's zone has no portable name
	// unless TZ names one.
	zone := r.timeZone
	if zone == "" {
		zone = strings.TrimPrefix(os.Getenv("TZ"), ":")
	}
	if zone == "" {
		return nil, nil, nil, fail(2, "requires --timezone, an IANA time zone such as America/Sao_Paulo: routines keep the zone's name so every reader judges the same hours")
	}
	loc, err := time.LoadLocation(zone)
	if err != nil || zone == "Local" || strings.HasPrefix(zone, "/") {
		return nil, nil, nil, fail(2, "--timezone must be an IANA time zone such as America/Sao_Paulo")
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

// fetchChunk is the span of one range query: long windows are read in
// pieces, so a slow backend answers each well inside the client timeout.
const fetchChunk = 7 * 24 * time.Hour

// fetchHourly reads one hourly series between start and end.
func fetchHourly(ctx context.Context, c *prometheus.Client, q namedQuery, start, end time.Time) ([]routine.Point, error) {
	var points []routine.Point
	for from := start; from.Before(end); from = from.Add(fetchChunk) {
		to := from.Add(fetchChunk - time.Hour)
		if to.After(end) {
			to = end
		}
		res, err := c.QueryRange(ctx, q.query, from, to, time.Hour)
		if err != nil {
			return nil, fmt.Errorf("series %s: %w", q.name, err)
		}
		if res.ResultType != "matrix" || len(res.Series) > 1 {
			return nil, fmt.Errorf("series %s: the query returned %d series; aggregate it to one, e.g. with sum(...)", q.name, len(res.Series))
		}
		if len(res.Series) == 0 {
			continue
		}
		// A value at T covers the hour before it (increase(...[1h]),
		// max_over_time(...[1h])), so it counts for the hour starting at
		// T-1h.
		for _, s := range res.Series[0].Samples {
			points = append(points, routine.Point{At: s.Timestamp.Add(-time.Hour), Value: s.Float})
		}
		if len(points) > routine.MaxWindowDays*24+48 {
			return nil, fmt.Errorf("series %s: more hourly points than the window holds", q.name)
		}
	}
	if len(points) == 0 {
		return nil, fmt.Errorf("series %s: no data in the window", q.name)
	}
	return points, nil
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
