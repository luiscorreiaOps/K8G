package rightsize

import (
	"math"
	"sort"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/routine"
)

// sample is one valid point of one pod, on the window's step grid.
type sample struct {
	at  time.Time
	v   float64
	pod string
	idx int
}

// grid places points on the steps of a window.
type grid struct {
	from, to time.Time
	step     time.Duration
	loc      *time.Location
}

func (g grid) index(t time.Time) int {
	return int(math.Round(float64(t.Sub(g.from)) / float64(g.step)))
}

// clean turns raw pod series into valid samples: points outside the
// window or invalid (NaN, infinite, negative, above max) are dropped and
// counted; each pod's points are put in time order, and of two points on
// the same step the higher is kept. It returns each pod's samples (pods
// sorted by name) and all of them.
func (g grid) clean(series []PodSeries, max float64) (pods [][]sample, all []sample, dropped int) {
	byPod := map[string]map[int]sample{}
	for _, s := range series {
		for _, p := range s.Points {
			if !valid(p.Value, max) || p.At.Before(g.from) || p.At.After(g.to) {
				dropped++
				continue
			}
			i := g.index(p.At)
			m := byPod[s.Pod]
			if m == nil {
				m = map[int]sample{}
				byPod[s.Pod] = m
			}
			if old, ok := m[i]; !ok || p.Value > old.v {
				m[i] = sample{at: p.At, v: p.Value, pod: s.Pod, idx: i}
			}
		}
	}
	names := make([]string, 0, len(byPod))
	for n := range byPod {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		var ps []sample
		for _, s := range byPod[n] {
			ps = append(ps, s)
		}
		sort.Slice(ps, func(i, j int) bool { return ps[i].idx < ps[j].idx })
		pods = append(pods, ps)
		all = append(all, ps...)
	}
	return pods, all, dropped
}

// counterPoints is a counter series cleaned the same way (invalid points
// dropped, time order, one point per step).
func (g grid) counterPoints(series []PodSeries) map[string][]Point {
	pods, _, _ := g.clean(series, math.MaxFloat64)
	out := map[string][]Point{}
	for _, ps := range pods {
		pts := make([]Point, len(ps))
		for i, s := range ps {
			pts[i] = Point{At: s.at, Value: s.v}
		}
		out[ps[0].pod] = pts
	}
	return out
}

// coverage measures the steps of samples.
func (g grid) coverage(all []sample, pods int, dropped int) Coverage {
	c := Coverage{Points: len(all), Pods: pods, Dropped: dropped}
	if len(all) == 0 {
		c.Span = "0h"
		return c
	}
	seen := map[int]bool{}
	for _, s := range all {
		seen[s.idx] = true
	}
	idx := make([]int, 0, len(seen))
	for i := range seen {
		idx = append(idx, i)
	}
	sort.Ints(idx)
	c.Present = len(idx)
	c.Steps = idx[len(idx)-1] - idx[0] + 1
	c.Ratio = float64(c.Present) / float64(c.Steps)
	c.Span = fmtDuration(g.span(c))
	longest := 0
	for i := 1; i < len(idx); i++ {
		if missing := idx[i] - idx[i-1] - 1; missing >= gapSteps {
			c.Gaps++
			longest = max(longest, missing)
		}
	}
	if longest > 0 {
		c.LongestGap = fmtDuration(time.Duration(longest) * g.step)
	}
	return c
}

// gapSteps is the shortest run of missing steps counted as a gap.
const gapSteps = 3

// span is the time the steps of c cover.
func (g grid) span(c Coverage) time.Duration { return time.Duration(c.Steps) * g.step }

// enough says whether c is enough data to recommend from, and if not,
// what is missing.
func (g grid) enough(c Coverage, what string) (bool, string) {
	switch {
	case c.Points == 0:
		return false, "no " + what + " data in the window"
	case g.span(c) < MinWindow:
		return false, what + ": only " + fmtDuration(g.span(c)) + " of data, at least " + fmtDuration(MinWindow) + " is needed"
	case c.Ratio < MinCoverage:
		return false, what + ": only " + pct(c.Ratio) + " of steps hold data, at least " + pct(MinCoverage) + " is needed"
	}
	return true, ""
}

// Spike detection: a sample is a spike when it is more than AnomalyZ
// robust deviations above the median of its hour (of a workday or of a
// weekend day, in the report's time zone). An hour with fewer than
// minBucket samples is judged against all samples.
const (
	AnomalyZ = 6.0
	// MaxExcludedShare is the largest share of spikes left out of the
	// request percentiles; more are part of the usage and stay in.
	MaxExcludedShare = 0.02
	minBucket        = 12
	// relScale is the least robust deviation as a share of the median.
	relScale = 0.05
)

// spikes flags the samples far above the usual level of their hour.
// floor is the least deviation (absolute), so a flat series does not make
// every small wobble a spike.
func (g grid) spikes(all []sample, floor float64) []bool {
	type key struct {
		class string
		hour  int
	}
	buckets := map[key][]float64{}
	keys := make([]key, len(all))
	values := make([]float64, len(all))
	for i, s := range all {
		t := s.at.In(g.loc)
		k := key{routine.ClassOf(t), t.Hour()}
		keys[i] = k
		buckets[k] = append(buckets[k], s.v)
		values[i] = s.v
	}
	type stat struct{ median, scale float64 }
	scale := func(v []float64) stat {
		m, mad := medianMAD(v)
		return stat{m, math.Max(math.Max(1.4826*mad, relScale*m), floor)}
	}
	global := scale(values)
	stats := map[key]stat{}
	for k, v := range buckets {
		if len(v) >= minBucket {
			stats[k] = scale(v)
		} else {
			stats[k] = global
		}
	}
	flags := make([]bool, len(all))
	for i, s := range all {
		st := stats[keys[i]]
		flags[i] = s.v > st.median+AnomalyZ*st.scale
	}
	return flags
}

// distribution is a resource's values with and without spikes.
type distribution struct {
	all, kept []float64 // sorted
	anomalies Anomalies
}

func (g grid) distribution(all []sample, floor float64) distribution {
	flags := g.spikes(all, floor)
	var vals, kept []float64
	n := 0
	for i, s := range all {
		vals = append(vals, s.v)
		if flags[i] {
			n++
		} else {
			kept = append(kept, s.v)
		}
	}
	d := distribution{all: sortedCopy(vals)}
	d.anomalies.Count = n
	if len(vals) > 0 {
		d.anomalies.Share = float64(n) / float64(len(vals))
	}
	d.anomalies.P99WithAnomalies = percentile(d.all, 0.99)
	if n > 0 && d.anomalies.Share <= MaxExcludedShare {
		d.anomalies.Excluded = true
		d.kept = sortedCopy(kept)
	} else {
		d.kept = d.all
	}
	return d
}

func (d distribution) q(p float64) float64 { return percentile(d.kept, p) }

func (d distribution) max() float64 {
	if len(d.all) == 0 {
		return 0
	}
	return d.all[len(d.all)-1]
}

// above is the share of all values strictly above x.
func (d distribution) above(x float64) float64 {
	if len(d.all) == 0 {
		return 0
	}
	i := sort.Search(len(d.all), func(i int) bool { return d.all[i] > x })
	return float64(len(d.all)-i) / float64(len(d.all))
}
