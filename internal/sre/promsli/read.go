// Package promsli reads Prometheus SLIs declared in internal/sre: it runs
// the declared range queries, bounded, through the read-only client of
// internal/observability/prometheus, and turns the answers into step
// buckets. Nothing here comes from the cluster: the PromQL is the
// declaration's own text, with $window replaced by the step. A step
// without a usable answer is a gap, never good.
package promsli

import (
	"context"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/observability/prometheus"
	"github.com/luiscorreiaOps/K8G/internal/sre"
)

// Bounds of one read.
const (
	// MaxSeries is the most series one query may return; they are summed.
	MaxSeries = 64
	// MaxPointsPerRequest keeps each range request under Prometheus's
	// own limit of 11,000 points per series.
	MaxPointsPerRequest = 10000
)

// Querier runs a range query; *prometheus.Client implements it.
type Querier interface {
	QueryRange(ctx context.Context, query string, start, end time.Time, step time.Duration) (prometheus.Result, error)
}

// Grid is the step grid a read fills: bucket i is
// [Start+i*Step, Start+(i+1)*Step), answered by the point at its end.
func Grid(fetch sre.Interval, step time.Duration) (start time.Time, n int) {
	start = fetch.From.UTC().Truncate(step)
	span := fetch.To.Sub(start)
	n = int(span / step)
	if span%step != 0 {
		n++
	}
	return start, max(n, 0)
}

// point is one query's answer at one bucket.
type point struct {
	set     bool
	invalid bool
	value   float64
}

// Read fetches the SLI's data over fetch. It fails when a query fails,
// returns more than MaxSeries series (or more than one for a latency
// SLI), or the grid is beyond sre.MaxPoints.
func Read(ctx context.Context, q Querier, sli sre.SLI, fetch sre.Interval) (sre.SLIData, error) {
	step := sli.Step()
	start, n := Grid(fetch, step)
	d := sre.SLIData{Kind: sli.Kind(), Step: step, Start: start}
	if n > sre.MaxPoints+2 {
		return d, fmt.Errorf("the range needs %d steps of %s, more than %d", n, stepText(step), sre.MaxPoints)
	}
	d.Buckets = make([]sre.Bucket, n)
	if n == 0 {
		return d, nil
	}
	run := func(what, text string, maxSeries int) ([]point, int, error) {
		pts, series, err := fetchSeries(ctx, q, strings.ReplaceAll(text, sre.WindowPlaceholder, stepText(step)), start, n, step, maxSeries, &d.Quality)
		if err != nil {
			return nil, 0, fmt.Errorf("%s query: %w", what, err)
		}
		d.Quality.Series = max(d.Quality.Series, series)
		return pts, series, nil
	}
	switch {
	case sli.Ratio != nil:
		r := sli.Ratio
		total, _, err := run("total", r.Total, MaxSeries)
		if err != nil {
			return d, err
		}
		part, which := r.Good, "good"
		if r.Bad != "" {
			part, which = r.Bad, "bad"
		}
		other, otherSeries, err := run(which, part, MaxSeries)
		if err != nil {
			return d, err
		}
		// A bad query such as sum(increase(http_requests_total{code=~"5.."}
		// [$window])) has no series until the first error: Prometheus
		// knows no 5xx series yet. With no bad series anywhere in the
		// read, a step whose total is answered had no bad events; it is
		// counted in BadAbsentSteps. A missing total stays a gap, and a
		// good query without series is never read as 0 (that would be
		// all bad).
		noBadSeries := which == "bad" && otherSeries == 0
		for i := range d.Buckets {
			t, o := total[i], other[i]
			if noBadSeries && t.set && !t.invalid {
				o = point{set: true}
				d.Quality.BadAbsentSteps++
			}
			if !t.set || !o.set || t.invalid || o.invalid {
				continue
			}
			if o.value > t.value {
				d.Quality.ClampedPoints++
				o.value = t.value
			}
			good := o.value
			if which == "bad" {
				good = t.value - o.value
			}
			if t.value == 0 {
				d.Quality.NoTrafficSteps++
			}
			d.Buckets[i] = sre.Bucket{Present: true, Good: good, Total: t.value}
		}
	case sli.Latency != nil:
		l := sli.Latency
		threshold, _ := time.ParseDuration(l.Threshold)
		vals, _, err := run("latency", l.Query, 1)
		if err != nil {
			return d, err
		}
		s := step.Seconds()
		for i, v := range vals {
			switch {
			case !v.set:
			case v.invalid && math.IsNaN(v.value):
				d.Quality.NoTrafficSteps++
				d.Buckets[i] = sre.Bucket{Present: true}
			case math.IsInf(v.value, 1):
				// histogram_quantile answers +Inf when the quantile is past
				// the highest bucket: slower than any bound, so bad.
				d.Buckets[i] = sre.Bucket{Present: true, Total: s}
			case v.invalid:
			case v.value <= threshold.Seconds():
				d.Buckets[i] = sre.Bucket{Present: true, Good: s, Total: s}
			default:
				d.Buckets[i] = sre.Bucket{Present: true, Total: s}
			}
		}
	default:
		return d, errors.New("not a Prometheus SLI")
	}
	return d, nil
}

// fetchSeries runs query over the grid in requests of at most
// MaxPointsPerRequest points and sums its series per bucket. A point off
// the grid is counted and dropped; a NaN, infinite, negative or
// unreadable value marks its bucket invalid (and is counted), so the
// bucket is a gap. The NaN and +Inf values are kept for the latency
// reading.
func fetchSeries(ctx context.Context, q Querier, query string, start time.Time, n int, step time.Duration, maxSeries int, quality *sre.DataQuality) ([]point, int, error) {
	pts := make([]point, n)
	most := 0
	for c0 := 0; c0 < n; c0 += MaxPointsPerRequest {
		c1 := min(c0+MaxPointsPerRequest, n)
		from := start.Add(time.Duration(c0+1) * step)
		to := start.Add(time.Duration(c1) * step)
		extra := -1
		if to.Equal(from) {
			// Prometheus needs end after start: ask one more step and drop
			// its point.
			to, extra = to.Add(step), c1
		}
		res, err := q.QueryRange(ctx, query, from, to, step)
		if err != nil {
			return nil, 0, err
		}
		if res.ResultType != "matrix" {
			return nil, 0, fmt.Errorf("expected a range (matrix) result, got %q", clip(res.ResultType))
		}
		if len(res.Series) > maxSeries {
			if maxSeries == 1 {
				return nil, 0, fmt.Errorf("returned %d series: a latency query must aggregate to one series", len(res.Series))
			}
			return nil, 0, fmt.Errorf("returned %d series, more than %d: aggregate it with sum()", len(res.Series), maxSeries)
		}
		most = max(most, len(res.Series))
		for _, s := range res.Series {
			seen := map[int]bool{}
			for _, sample := range s.Samples {
				off := sample.Timestamp.Sub(start)
				if off <= 0 || off%step != 0 {
					quality.OffGridPoints++
					continue
				}
				i := int(off/step) - 1
				if i == extra {
					continue
				}
				if i < c0 || i >= c1 {
					quality.OffGridPoints++
					continue
				}
				if seen[i] {
					quality.DuplicatePoints++
					continue
				}
				seen[i] = true
				v, err := strconv.ParseFloat(strings.TrimSpace(sample.Value), 64)
				p := &pts[i]
				switch {
				case err != nil && !isSpecial(sample.Value):
					quality.InvalidPoints++
					p.set, p.invalid = true, true
				case math.IsNaN(v):
					if maxSeries != 1 {
						quality.InvalidPoints++
					}
					p.set, p.invalid, p.value = true, true, v
				case math.IsInf(v, 1):
					if maxSeries != 1 {
						quality.InvalidPoints++
						p.set, p.invalid = true, true
					} else {
						p.set, p.value = true, v
					}
				case math.IsInf(v, -1) || v < 0:
					quality.InvalidPoints++
					p.set, p.invalid, p.value = true, true, 0
				default:
					if !p.invalid {
						p.set = true
						p.value += v
					}
				}
			}
		}
	}
	return pts, most, nil
}

func isSpecial(s string) bool {
	switch strings.TrimSpace(s) {
	case "NaN", "+Inf", "-Inf", "Inf":
		return true
	}
	return false
}

func clip(s string) string {
	if len(s) > 32 {
		s = s[:32]
	}
	return strconv.Quote(s)
}

func stepText(d time.Duration) string {
	if d%time.Hour == 0 {
		return strconv.Itoa(int(d/time.Hour)) + "h"
	}
	return strconv.Itoa(int(d/time.Minute)) + "m"
}
