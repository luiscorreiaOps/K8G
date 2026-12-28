package usagehistory

import (
	"context"
	"errors"
	"fmt"
	"math"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/observability/prometheus"
	"github.com/luiscorreiaOps/K8G/internal/sre/rightsize"
)

// Bounds of one read.
const (
	// MinStep is the shortest step; the step grows so a series never
	// holds more than MaxPointsPerSeries points.
	MinStep            = 5 * time.Minute
	MaxPointsPerSeries = 10000
	// MaxSeries bounds the series one query may return (pods times
	// containers); more are cut, and the cut is noted.
	MaxSeries = 500
	// MaxContainers bounds the containers of one workload.
	MaxContainers = 32
	// chunkPoints is the steps of a window's first piece. Each piece
	// measures how many series a step holds, and the next one grows to
	// about targetPoints points in all (at most MaxPointsPerSeries steps),
	// so a workload with a few pods reads 14 days in two or three requests
	// while one with many pods still gets responses well inside the size
	// budget. A response over the budget is read again in pieces of
	// chunkPoints.
	chunkPoints  = 288
	targetPoints = 100000
	// parallel is how many requests one workload has in flight.
	parallel = 4
)

// Reader reads usage history through a Prometheus client.
type Reader struct {
	Client *prometheus.Client
	Names  Names
}

// New is a Reader with names validated.
func New(c *prometheus.Client, names Names) (*Reader, error) {
	if c == nil {
		return nil, errors.New("a Prometheus client is required")
	}
	if err := names.Validate(); err != nil {
		return nil, err
	}
	return &Reader{Client: c, Names: names}, nil
}

// Step is the step of a window: MinStep, or longer so that no series
// exceeds MaxPointsPerSeries points, in whole minutes.
func Step(window time.Duration) time.Duration {
	s := time.Duration(math.Ceil(float64(window) / MaxPointsPerSeries))
	s = (s + time.Minute - 1).Truncate(time.Minute)
	return max(MinStep, s)
}

// podSuffix is the alphabet Kubernetes uses for generated name suffixes
// (k8s.io/apimachinery rand.SafeEncodeString): no vowels, so a word in
// another workload's name does not pass for a hash.
const podSuffix = `[bcdfghjklmnpqrstvwxz2456789]`

// PodPattern is the PromQL regular expression of the pods a workload
// creates: Deployment pods are name-<template hash>-<5>, StatefulSet pods
// name-<ordinal>, DaemonSet pods name-<5>. The name is validated and
// quoted, so the pattern holds nothing else.
func PodPattern(kind, name string) (string, error) {
	if !rightsize.ValidName(name) {
		return "", fmt.Errorf("%q is not a valid workload name", name)
	}
	n := regexp.QuoteMeta(name)
	switch kind {
	case rightsize.KindDeployment:
		return n + "-" + podSuffix + "{1,10}-" + podSuffix + "{5}", nil
	case rightsize.KindStatefulSet:
		return n + "-[0-9]{1,5}", nil
	case rightsize.KindDaemonSet:
		return n + "-" + podSuffix + "{5}", nil
	}
	return "", fmt.Errorf("kind %q is not read", kind)
}

// quote is a PromQL string literal. Its input is always validated first;
// strconv.Quote escapes backslashes and quotes the same way PromQL reads
// them.
func quote(s string) string { return strconv.Quote(s) }

// query names one series kind read over the window.
type query struct {
	key  string
	expr string
}

// History reads w's usage over [from, to].
func (r *Reader) History(ctx context.Context, w rightsize.Workload, from, to time.Time) (rightsize.History, error) {
	if !rightsize.ValidLabel(w.Namespace) {
		return rightsize.History{}, fmt.Errorf("%q is not a valid namespace", w.Namespace)
	}
	pattern, err := PodPattern(w.Kind, w.Name)
	if err != nil {
		return rightsize.History{}, err
	}
	if !to.After(from) || to.Sub(from) > rightsize.MaxWindow+time.Hour {
		return rightsize.History{}, errors.New("the window must be positive and at most 90 days")
	}
	step := Step(to.Sub(from))
	from = from.Truncate(step)
	h := rightsize.History{From: from, To: to, Step: step}
	m, l := r.Names.Metrics, r.Names.Labels
	ns := l.Namespace + "=" + quote(w.Namespace)
	pods := l.Pod + "=~" + quote(pattern)
	containers := l.Container + `!="", ` + l.Container + `!="POD"`
	sel := "{" + ns + ", " + pods + ", " + containers + "}"
	by := " by (" + l.Pod + ", " + l.Container + ") "
	rng := "[" + strconv.Itoa(int(step/time.Minute)) + "m]"
	queries := []query{
		{"cpu", "sum" + by + "(rate(" + m.CPUUsage + sel + rng + "))"},
		{"memory", "max" + by + "(max_over_time(" + m.MemoryWorkingSet + sel + rng + "))"},
		{"throttled", "max" + by + "(" + m.CPUThrottledPeriods + sel + ")"},
		{"periods", "max" + by + "(" + m.CPUPeriods + sel + ")"},
		{"restarts", "max" + by + "(" + m.Restarts + sel + ")"},
		{"oom", "max" + by + "(" + m.LastTerminatedReason + "{" + ns + ", " + pods + ", " + containers + ", " + l.Reason + `="OOMKilled"})`},
	}
	results := make([]map[[2]string][]rightsize.Point, len(queries))
	errs := make([]error, len(queries))
	notes := make([][]string, len(queries))
	sem := make(chan struct{}, parallel)
	var wg sync.WaitGroup
	for i, q := range queries {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results[i], notes[i], errs[i] = r.rangeSeries(ctx, sem, q, from, to, step)
		}()
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			return h, fmt.Errorf("%s: %w", queries[i].key, err)
		}
		h.Notes = append(h.Notes, notes[i]...)
	}
	byName := map[string]*rightsize.ContainerHistory{}
	var order []string
	get := func(name string) *rightsize.ContainerHistory {
		c, ok := byName[name]
		if !ok {
			if len(order) >= MaxContainers {
				return nil
			}
			c = &rightsize.ContainerHistory{Name: name}
			byName[name] = c
			order = append(order, name)
		}
		return c
	}
	for i, q := range queries {
		ks := make([][2]string, 0, len(results[i]))
		for k := range results[i] {
			ks = append(ks, k)
		}
		sort.Slice(ks, func(a, b int) bool {
			if ks[a][1] != ks[b][1] {
				return ks[a][1] < ks[b][1]
			}
			return ks[a][0] < ks[b][0]
		})
		for _, k := range ks {
			c := get(k[1])
			if c == nil {
				continue
			}
			s := rightsize.PodSeries{Pod: k[0], Points: results[i][k]}
			switch q.key {
			case "cpu":
				c.CPU = append(c.CPU, s)
			case "memory":
				c.Memory = append(c.Memory, s)
			case "throttled":
				c.ThrottledPeriods = append(c.ThrottledPeriods, s)
			case "periods":
				c.Periods = append(c.Periods, s)
			case "restarts":
				c.Restarts = append(c.Restarts, s)
			case "oom":
				c.OOM = append(c.OOM, s)
			}
		}
		if len(results[i]) == 0 && (q.key == "cpu" || q.key == "memory") {
			h.Notes = append(h.Notes, fmt.Sprintf("no %s data for these pods in the window (%s)", q.key, metricOf(q.key, m)))
		}
	}
	if err := r.spec(ctx, w, ns, pods, to, get); err != nil {
		return h, err
	}
	sort.Strings(order)
	for _, n := range order {
		h.Containers = append(h.Containers, *byName[n])
	}
	if hpa, err := r.hpa(ctx, w, to); err != nil {
		h.Notes = append(h.Notes, "the HPA could not be read: "+err.Error())
	} else {
		h.HPA = hpa
	}
	return h, nil
}

// number is a sample's value, NaN when its text is not a number (the
// client's Float is a best-effort parse that reads such text as 0).
func number(s prometheus.Sample) float64 {
	v, err := strconv.ParseFloat(s.Value, 64)
	if err != nil {
		return math.NaN()
	}
	return v
}

func metricOf(key string, m Metrics) string {
	if key == "cpu" {
		return m.CPUUsage
	}
	return m.MemoryWorkingSet
}

// rangeSeries runs one range query in chunks and merges the series by
// pod and container. A container name that is not a valid DNS label is
// skipped.
func (r *Reader) rangeSeries(ctx context.Context, sem chan struct{}, q query, from, to time.Time, step time.Duration) (map[[2]string][]rightsize.Point, []string, error) {
	out := map[[2]string][]rightsize.Point{}
	var notes []string
	steps := int64(chunkPoints)
	density := 0.0
	// shrunk is set once a grown piece was refused as too large: the rest
	// of the window is read in one-day pieces, so a dense series does not
	// alternate between a refused large piece and a small one.
	shrunk := false
	cut, skipped := false, 0
	l := r.Names.Labels
	for start := from; !start.After(to); {
		end := start.Add(time.Duration(steps-1) * step)
		if end.After(to) {
			end = to
		}
		if !end.After(start) {
			end = start.Add(step)
		}
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
			return nil, nil, ctx.Err()
		}
		res, err := r.Client.QueryRange(ctx, q.expr, start, end, step)
		<-sem
		if errors.Is(err, prometheus.ErrResponseTooLarge) && steps > chunkPoints {
			steps, shrunk = chunkPoints, true
			continue
		}
		if err != nil {
			return nil, nil, err
		}
		if res.ResultType != "matrix" {
			return nil, nil, fmt.Errorf("prometheus answered a %s where a matrix was expected", res.ResultType)
		}
		points := 0
		for _, s := range res.Series {
			points += len(s.Samples)
			k := [2]string{s.Metric[l.Pod], s.Metric[l.Container]}
			if !rightsize.ValidLabel(k[1]) || k[0] == "" || len(k[0]) > 253 {
				skipped++
				continue
			}
			if _, ok := out[k]; !ok && len(out) >= MaxSeries {
				cut = true
				continue
			}
			for _, p := range s.Samples {
				// The last piece may reach one step past to, since a
				// range needs end after start; that step is not read.
				if p.Timestamp.After(to) {
					continue
				}
				out[k] = append(out[k], rightsize.Point{At: p.Timestamp, Value: number(p)})
			}
		}
		read := int64(end.Sub(start)/step) + 1
		density = max(density, float64(points)/float64(read))
		if !shrunk {
			steps = nextChunk(density)
		}
		start = end.Add(step)
	}
	if cut {
		notes = append(notes, fmt.Sprintf("%s: more than %d pod and container series; the rest were not read", q.key, MaxSeries))
	}
	if skipped > 0 {
		notes = append(notes, fmt.Sprintf("%s: %d series without a valid pod or container name were skipped", q.key, skipped))
	}
	return out, notes, nil
}

// spec reads the current requests and limits per container: the highest
// value any of the workload's pods reported in the last day.
func (r *Reader) spec(ctx context.Context, w rightsize.Workload, ns, pods string, at time.Time, get func(string) *rightsize.ContainerHistory) error {
	m, l := r.Names.Metrics, r.Names.Labels
	for _, metric := range []string{m.Requests, m.Limits} {
		expr := "max by (" + l.Container + ", " + l.Resource + ") (last_over_time(" + metric + "{" + ns + ", " + pods + ", " + l.Resource + `=~"cpu|memory"}[1d]))`
		res, err := r.Client.Query(ctx, expr, at)
		if err != nil {
			return fmt.Errorf("%s: %w", metric, err)
		}
		for _, s := range res.Series {
			name := s.Metric[l.Container]
			if !rightsize.ValidLabel(name) || len(s.Samples) == 0 {
				continue
			}
			v := number(s.Samples[len(s.Samples)-1])
			if math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
				continue
			}
			c := get(name)
			if c == nil {
				continue
			}
			res := &c.Requests
			if metric == m.Limits {
				res = &c.Limits
			}
			val := v
			switch s.Metric[l.Resource] {
			case "cpu":
				res.CPU = &val
			case "memory":
				res.Memory = &val
			}
		}
	}
	return nil
}

// hpa reads the HPA that targets w, if kube-state-metrics reports one.
func (r *Reader) hpa(ctx context.Context, w rightsize.Workload, at time.Time) (*rightsize.HPA, error) {
	if w.Kind == rightsize.KindDaemonSet {
		return nil, nil
	}
	m, l := r.Names.Metrics, r.Names.Labels
	ns := l.Namespace + "=" + quote(w.Namespace)
	info, err := r.Client.Query(ctx, "max by ("+l.HPA+") (last_over_time("+m.HPAInfo+"{"+ns+", "+l.ScaleTargetKind+"="+quote(w.Kind)+", "+l.ScaleTargetName+"="+quote(w.Name)+"}[1h]))", at)
	if err != nil {
		return nil, err
	}
	var name string
	for _, s := range info.Series {
		if n := s.Metric[l.HPA]; rightsize.ValidName(n) && (name == "" || n < name) {
			name = n
		}
	}
	if name == "" {
		return nil, nil
	}
	sel := "{" + ns + ", " + l.HPA + "=" + quote(name) + "}"
	scalar := func(expr string) (float64, bool, error) {
		res, err := r.Client.Query(ctx, expr, at)
		if err != nil || len(res.Series) == 0 || len(res.Series[0].Samples) == 0 {
			return 0, false, err
		}
		v := number(res.Series[0].Samples[0])
		return v, !math.IsNaN(v) && !math.IsInf(v, 0) && v >= 0 && v <= 100000, nil
	}
	hpa := &rightsize.HPA{Name: name}
	if v, ok, err := scalar("max(last_over_time(" + m.HPAMinReplicas + sel + "[1h]))"); err != nil {
		return nil, err
	} else if ok {
		hpa.MinReplicas = int(v)
	}
	if v, ok, err := scalar("max(last_over_time(" + m.HPAMaxReplicas + sel + "[1h]))"); err != nil {
		return nil, err
	} else if ok {
		hpa.MaxReplicas = int(v)
	}
	target := "{" + ns + ", " + l.HPA + "=" + quote(name) + ", " + l.MetricTargetType + `="utilization"}`
	res, err := r.Client.Query(ctx, "max by ("+l.MetricName+") (last_over_time("+m.HPATargetMetric+target+"[1h]))", at)
	if err != nil {
		return nil, err
	}
	for _, s := range res.Series {
		if len(s.Samples) == 0 {
			continue
		}
		v := number(s.Samples[0])
		if math.IsNaN(v) || v <= 0 || v > 1000 {
			continue
		}
		n := int(math.Round(v))
		switch strings.ToLower(s.Metric[l.MetricName]) {
		case "cpu":
			hpa.TargetCPUUtilization = &n
		case "memory":
			hpa.TargetMemoryUtilization = &n
		default:
			hpa.OtherMetrics = true
		}
	}
	return hpa, nil
}

// nextChunk is the steps of the next piece of a range read, for the most
// series per step seen so far: about targetPoints points, never fewer
// steps than chunkPoints nor more than MaxPointsPerSeries.
func nextChunk(density float64) int64 {
	if density < 1 {
		density = 1
	}
	return min(int64(MaxPointsPerSeries), max(int64(chunkPoints), int64(targetPoints/density)))
}
