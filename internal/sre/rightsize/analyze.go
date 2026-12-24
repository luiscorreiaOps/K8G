package rightsize

import (
	"fmt"
	"math"
	"slices"
	"sort"
	"strconv"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/routine"
)

// Floors of the spike detector: the least deviation that counts.
const (
	cpuSpikeFloor = 0.005
	memSpikeFloor = 4 * mib
)

// Thresholds of the facts.
const (
	// idleCores is the p95 below which a container is called idle.
	idleCores = 0.005
	// throttleNotable and throttleSevere are shares of CFS periods.
	throttleNotable = 0.05
	throttleSevere  = 0.25
)

// containerData is one container's cleaned history.
type containerData struct {
	name               string
	cpuPods, memPods   [][]sample
	cpuAll, memAll     []sample
	cpuDrop, memDrop   int
	throttled, periods map[string][]Point
	restarts, oom      map[string][]Point
	promReq, promLim   Resources
}

// Analyze is one workload's report from its usage history; h is nil when
// none was read (only the workload's own facts are reported then).
// scope.Now and scope.Window place the window when h is nil.
func Analyze(w Workload, h *History, scope Scope) WorkloadReport {
	r := analyze(w, h, scope)
	normalize(&r)
	return r
}

// normalize gives every list of the report a value, so JSON holds [] and
// never null.
func normalize(r *WorkloadReport) {
	if r.Containers == nil {
		r.Containers = []ContainerReport{}
	}
	for i := range r.Containers {
		c := &r.Containers[i]
		if c.Recommendations == nil {
			c.Recommendations = []Recommendation{}
		}
		for j := range c.Recommendations {
			if c.Recommendations[j].Facts == nil {
				c.Recommendations[j].Facts = []string{}
			}
		}
	}
	if r.Autoscaling != nil && r.Autoscaling.Facts == nil {
		r.Autoscaling.Facts = []string{}
	}
	if r.Routine != nil && r.Routine.Facts == nil {
		r.Routine.Facts = []string{}
	}
}

func analyze(w Workload, h *History, scope Scope) WorkloadReport {
	p := scope.Policy.withDefaults()
	loc := scope.Location
	if loc == nil {
		loc = time.UTC
	}
	r := WorkloadReport{Workload: Ref{Kind: w.Kind, Namespace: w.Namespace, Name: w.Name}, Replicas: ReplicaFacts{Desired: w.Replicas}, HPA: w.HPA}
	if r.HPA == nil && h != nil {
		r.HPA = h.HPA
	}
	if h == nil {
		r.Status = StatusNoUsage
		for _, c := range w.Containers {
			r.Containers = append(r.Containers, snapshotOnly(c, w))
		}
		r.Notes = append(r.Notes, "No usage history was read: the usage percentiles, throttling and replica history are missing, so nothing is recommended. Requests, limits, restarts and OOM kills come from the snapshot.")
		r.Risk = currentRisk(r.Containers)
		return r
	}
	g := grid{from: h.From, to: h.To, step: h.Step, loc: loc}
	if g.step <= 0 {
		g.step = 5 * time.Minute
	}
	data := g.containers(w, h)
	ctx := analysis{g: g, p: p, w: w}
	ctx.replicaFacts(&r, data)
	for _, d := range data {
		r.Containers = append(r.Containers, ctx.container(d, r.Replicas))
	}
	r.Status = StatusInsufficient
	for _, c := range r.Containers {
		if c.Status == StatusOK {
			r.Status = StatusOK
		}
	}
	if len(r.Containers) == 0 {
		r.Notes = append(r.Notes, "No container of this workload has usage data in the window.")
	}
	r.Notes = append(r.Notes, h.Notes...)
	if r.Status == StatusOK {
		ctx.autoscaling(&r, data)
	}
	for _, c := range r.Containers {
		r.Savings.CPUCores += c.Savings.CPUCores
		r.Savings.MemoryGiB += c.Savings.MemoryGiB
		r.WasteScore += math.Max(0, c.Savings.CPUCores) + math.Max(0, c.Savings.MemoryGiB)/4
	}
	r.Savings.CPUCores = round3(r.Savings.CPUCores)
	r.Savings.MemoryGiB = round3(r.Savings.MemoryGiB)
	r.WasteScore = round3(r.WasteScore)
	r.Risk = currentRisk(r.Containers)
	if scope.Patch {
		r.Patch = Patch(r)
	}
	return r
}

func round3(f float64) float64 { return math.Round(f*1000) / 1000 }

type analysis struct {
	g grid
	p Policy
	w Workload
}

// containers lines up the workload's containers with their history: the
// template's order first, then containers only the history has.
func (g grid) containers(w Workload, h *History) []containerData {
	byName := map[string]ContainerHistory{}
	for _, c := range h.Containers {
		byName[c.Name] = c
	}
	var names []string
	seen := map[string]bool{}
	for _, c := range w.Containers {
		if !seen[c.Name] {
			names = append(names, c.Name)
			seen[c.Name] = true
		}
	}
	var extra []string
	for n := range byName {
		if !seen[n] {
			extra = append(extra, n)
		}
	}
	sort.Strings(extra)
	names = append(names, extra...)
	var out []containerData
	for _, n := range names {
		c := byName[n]
		d := containerData{name: n, promReq: c.Requests, promLim: c.Limits}
		d.cpuPods, d.cpuAll, d.cpuDrop = g.clean(c.CPU, maxPlausibleCores)
		d.memPods, d.memAll, d.memDrop = g.clean(c.Memory, maxPlausibleBytes)
		d.throttled = g.counterPoints(c.ThrottledPeriods)
		d.periods = g.counterPoints(c.Periods)
		d.restarts = g.counterPoints(c.Restarts)
		d.oom = g.counterPoints(c.OOM)
		out = append(out, d)
	}
	return out
}

// replicaFacts counts the pods reporting CPU at each step.
func (a analysis) replicaFacts(r *WorkloadReport, data []containerData) {
	steps := a.podsPerStep(data)
	if len(steps) == 0 {
		return
	}
	lo, hi, sum := math.MaxInt, 0, 0
	for _, n := range steps {
		lo, hi, sum = min(lo, n), max(hi, n), sum+n
	}
	mean := math.Round(float64(sum)/float64(len(steps))*100) / 100
	r.Replicas.ObservedMin, r.Replicas.ObservedMax, r.Replicas.ObservedMean = &lo, &hi, &mean
}

// podsPerStep is how many distinct pods report CPU at each step.
func (a analysis) podsPerStep(data []containerData) map[int]int {
	pods := map[int]map[string]bool{}
	for _, d := range data {
		for _, s := range d.cpuAll {
			if pods[s.idx] == nil {
				pods[s.idx] = map[string]bool{}
			}
			pods[s.idx][s.pod] = true
		}
	}
	out := map[int]int{}
	for i, p := range pods {
		out[i] = len(p)
	}
	return out
}

// spec is the container's template spec, merged with what the metrics
// backend reports: the template wins, the backend fills what it lacks.
func (a analysis) spec(d containerData) ContainerSpec {
	s := ContainerSpec{Name: d.name}
	for _, c := range a.w.Containers {
		if c.Name == d.name {
			s = c
		}
	}
	fill := func(dst **float64, src *float64) {
		if *dst == nil && src != nil {
			*dst = src
		}
	}
	fill(&s.Requests.CPU, d.promReq.CPU)
	fill(&s.Requests.Memory, d.promReq.Memory)
	fill(&s.Limits.CPU, d.promLim.CPU)
	fill(&s.Limits.Memory, d.promLim.Memory)
	return s
}

func current(s ContainerSpec) CurrentSpec {
	return CurrentSpec{CPURequest: optCPU(s.Requests.CPU), CPULimit: optCPU(s.Limits.CPU), MemoryRequest: optMem(s.Requests.Memory), MemoryLimit: optMem(s.Limits.Memory)}
}

// snapshotOnly is a container with no usage history: its spec, restarts
// and OOM kills from the snapshot, and no recommendation.
func snapshotOnly(c ContainerSpec, w Workload) ContainerReport {
	cr := ContainerReport{Name: c.Name, Status: StatusNoUsage, Current: current(c), Coverage: Coverage{Span: "0h"}}
	cr.Missing = []string{"CPU usage percentiles", "memory working set percentiles", "CPU throttling", "replica history"}
	cr.Restarts, cr.OOM = snapshotOOM(c.Name, w)
	reason := "usage percentiles are missing: no usage history was read (no Prometheus)"
	for _, res := range []string{"cpu", "memory"} {
		for _, set := range []string{"request", "limit"} {
			rec := Recommendation{Resource: res, Setting: set, Action: "insufficient-data", Confidence: Low, Reason: reason, Formula: "needs usage history"}
			switch {
			case res == "cpu" && set == "request":
				rec.Current = cr.Current.CPURequest
			case res == "cpu":
				rec.Current = cr.Current.CPULimit
			case set == "request":
				rec.Current = cr.Current.MemoryRequest
			default:
				rec.Current = cr.Current.MemoryLimit
			}
			if res == "memory" && cr.OOM.Kills > 0 {
				rec.Facts = append(rec.Facts, fmt.Sprintf("%d pod(s) last terminated with OOMKilled (snapshot)", cr.OOM.Kills))
			}
			cr.Recommendations = append(cr.Recommendations, rec)
		}
	}
	return cr
}

// snapshotOOM counts the restarts and OOMKilled terminations the
// snapshot's current pods show for a container.
func snapshotOOM(name string, w Workload) (int, OOMFacts) {
	restarts := 0
	var o OOMFacts
	for _, p := range w.Pods {
		for _, c := range p.Containers {
			if c.Name != name {
				continue
			}
			restarts += c.Restarts
			if c.LastTermination == "OOMKilled" || c.Terminated == "OOMKilled" {
				o.Kills++
				o.Pods++
			}
		}
	}
	if o.Kills > 0 {
		o.Source = "snapshot"
	}
	return restarts, o
}

// baseConfidence is the confidence the data itself allows.
func (a analysis) baseConfidence(c Coverage) (string, string) {
	span := a.g.span(c)
	why := fmt.Sprintf("%s of data, %s of steps present", fmtDuration(span), pct(c.Ratio))
	switch {
	case span >= 7*24*time.Hour && c.Ratio >= 0.9:
		return High, why
	case span >= 3*24*time.Hour && c.Ratio >= 0.75:
		return Medium, why + " (high needs 7 days and 90%)"
	}
	return Low, why + " (medium needs 3 days and 75%)"
}

// lower caps conf at most, adding why to reason when it lowers it.
func lower(conf, reason, most, why string) (string, string) {
	rank := map[string]int{Low: 0, Medium: 1, High: 2}
	if rank[most] < rank[conf] {
		return most, reason + "; " + why
	}
	return conf, reason
}

func (a analysis) container(d containerData, replicas ReplicaFacts) ContainerReport {
	spec := a.spec(d)
	cr := ContainerReport{Name: d.name, Current: current(spec)}
	cr.Coverage = a.g.coverage(d.cpuAll, len(d.cpuPods), d.cpuDrop)
	memCov := a.g.coverage(d.memAll, len(d.memPods), d.memDrop)
	cpuOK, cpuWhy := a.g.enough(cr.Coverage, "CPU usage")
	memOK, memWhy := a.g.enough(memCov, "memory working set")
	cpu := a.g.distribution(d.cpuAll, cpuSpikeFloor)
	mem := a.g.distribution(d.memAll, memSpikeFloor)
	if len(d.cpuAll) > 0 {
		cr.CPU = &CPUStats{P50: cpu.q(0.5), P90: cpu.q(0.9), P95: cpu.q(0.95), P99: cpu.q(0.99), Max: cpu.max(), Anomalies: cpu.anomalies}
		a.throttling(cr.CPU, d)
	}
	if len(d.memAll) > 0 {
		cr.Memory = &MemStats{P50: mem.q(0.5), P95: mem.q(0.95), P99: mem.q(0.99), Max: mem.max(), Anomalies: mem.anomalies}
	}
	cr.Profile = a.profile(d)
	cr.Restarts = 0
	for _, pts := range d.restarts {
		cr.Restarts += int(math.Round(increase(pts)))
	}
	cr.OOM = a.oom(d, spec)
	if len(d.restarts) == 0 && len(d.oom) == 0 {
		var o OOMFacts
		cr.Restarts, o = snapshotOOM(d.name, a.w)
		if cr.OOM.Kills == 0 {
			cr.OOM = o
		}
	}
	if memOK {
		cr.Leak = a.leak(d)
	}
	if !cpuOK {
		cr.Missing = append(cr.Missing, cpuWhy)
	}
	if !memOK {
		cr.Missing = append(cr.Missing, memWhy)
	}
	cr.Status = StatusOK
	if !cpuOK && !memOK {
		cr.Status = StatusInsufficient
	}
	cpuConf, cpuReason := a.baseConfidence(cr.Coverage)
	memConf, memReason := a.baseConfidence(memCov)
	cr.Recommendations = append(cr.Recommendations, a.cpuRecs(cr, cpuOK, cpuWhy, cpu, cpuConf, cpuReason)...)
	cr.Recommendations = append(cr.Recommendations, a.memRecs(cr, memOK, memWhy, mem, memConf, memReason)...)
	if cpuOK || memOK {
		cr.Risk = a.risk(cr, cpu, mem)
	}
	cr.Savings = savings(cr, replicas)
	return cr
}

// throttling sums the CFS counters' growth over the window.
func (a analysis) throttling(s *CPUStats, d containerData) {
	for _, pts := range d.throttled {
		s.ThrottledPeriods += increase(pts)
	}
	for _, pts := range d.periods {
		s.Periods += increase(pts)
	}
	if s.Periods > 0 {
		r := math.Min(1, s.ThrottledPeriods/s.Periods)
		s.ThrottledRatio = &r
	}
}

// profile is the hourly profile of a container.
func (a analysis) profile(d containerData) []HourStats {
	type key struct {
		class string
		hour  int
	}
	cpu := map[key][]float64{}
	mem := map[key][]float64{}
	k := func(t time.Time) key {
		t = t.In(a.g.loc)
		return key{routine.ClassOf(t), t.Hour()}
	}
	for _, s := range d.cpuAll {
		cpu[k(s.at)] = append(cpu[k(s.at)], s.v)
	}
	for _, s := range d.memAll {
		mem[k(s.at)] = append(mem[k(s.at)], s.v)
	}
	var out []HourStats
	for _, class := range []string{routine.Workday, routine.Weekend} {
		for h := 0; h < 24; h++ {
			kk := key{class, h}
			if len(cpu[kk]) == 0 && len(mem[kk]) == 0 {
				continue
			}
			out = append(out, HourStats{Class: class, Hour: h, Points: max(len(cpu[kk]), len(mem[kk])), CPUP95: percentile(sortedCopy(cpu[kk]), 0.95), MemoryP95: percentile(sortedCopy(mem[kk]), 0.95)})
		}
	}
	return out
}

// oom counts the OOM kills the usage history shows: per pod, the restarts
// counted while its last termination reason was OOMKilled, at least one
// per pod that showed the reason. The OOM point is the higher of the
// memory limit and the highest working set read within two steps before
// and one after a kill.
func (a analysis) oom(d containerData, spec ContainerSpec) OOMFacts {
	var o OOMFacts
	point := 0.0
	pods := make([]string, 0, len(d.oom))
	for p := range d.oom {
		pods = append(pods, p)
	}
	sort.Strings(pods)
	for _, pod := range pods {
		var times []time.Time
		for _, pt := range d.oom[pod] {
			if pt.Value >= 0.5 {
				times = append(times, pt.At)
			}
		}
		if len(times) == 0 {
			continue
		}
		on := map[int]bool{}
		for _, t := range times {
			on[a.g.index(t)] = true
		}
		kills := 0
		rs := d.restarts[pod]
		for i := 1; i < len(rs); i++ {
			delta := rs[i].Value - rs[i-1].Value
			if delta < 0 {
				delta = rs[i].Value
			}
			idx := a.g.index(rs[i].At)
			if delta > 0 && (on[idx] || on[idx+1]) {
				kills += int(math.Round(delta))
				times = append(times, rs[i].At)
			}
		}
		o.Kills += max(1, kills)
		o.Pods++
		for _, ps := range d.memPods {
			if len(ps) == 0 || ps[0].pod != pod {
				continue
			}
			for _, s := range ps {
				for _, t := range times {
					if !s.at.Before(t.Add(-2*a.g.step)) && !s.at.After(t.Add(a.g.step)) {
						point = math.Max(point, s.v)
					}
				}
			}
		}
	}
	if o.Kills == 0 {
		return o
	}
	o.Source = "usage"
	if spec.Limits.Memory != nil {
		point = math.Max(point, *spec.Limits.Memory)
	}
	if point > 0 {
		o.Point = memAmount(point)
	}
	return o
}

// Leak detection: a pod's memory is leak-like when, over a stretch of at
// least leakMinSpan without a restart, a straight line explains it well
// (R² at least leakR2), it grows by at least leakGrowth of its starting
// level, and it is still growing in the last quarter (at least half the
// overall rate). The workload has a probable leak when at least half of
// the pods long enough to judge show it.
const (
	leakMinSpan = 24 * time.Hour
	leakR2      = 0.6
	leakGrowth  = 0.25
	// restartDrop splits a pod's series where memory falls by more than
	// half: a container restart.
	restartDrop = 0.5
)

func (a analysis) leak(d containerData) *Leak {
	l := &Leak{}
	var rates, r2s []float64
	var early []float64
	for _, ps := range d.memPods {
		if len(ps) == 0 {
			continue
		}
		start := ps[0].at
		for _, s := range ps {
			if s.at.Sub(start) < 24*time.Hour {
				early = append(early, s.v)
			}
		}
		judged, leaking := false, false
		var rate, r2 float64
		for _, seg := range segments(ps) {
			if seg[len(seg)-1].at.Sub(seg[0].at) < leakMinSpan || len(seg) < 24 {
				continue
			}
			judged = true
			x := make([]float64, len(seg))
			y := make([]float64, len(seg))
			for i, s := range seg {
				x[i] = s.at.Sub(seg[0].at).Hours()
				y[i] = s.v
			}
			slope, intercept, fitR2 := fit(x, y)
			q := len(seg) * 3 / 4
			tail, _, _ := fit(x[q:], y[q:])
			growth := slope * x[len(x)-1]
			if slope > 0 && fitR2 >= leakR2 && growth >= leakGrowth*math.Max(intercept, mib) && tail >= 0.5*slope {
				leaking = true
				rate, r2 = math.Max(rate, slope*24), math.Max(r2, fitR2)
			}
		}
		if judged {
			l.Judged++
		}
		if leaking {
			l.Pods++
			rates = append(rates, rate)
			r2s = append(r2s, r2)
		}
	}
	if l.Judged == 0 {
		return nil
	}
	l.Suspected = l.Pods > 0 && 2*l.Pods >= l.Judged
	if len(rates) > 0 {
		l.GrowthPerDay = percentile(sortedCopy(rates), 0.5)
		l.R2 = math.Round(percentile(sortedCopy(r2s), 0.5)*1000) / 1000
	}
	l.Baseline = percentile(sortedCopy(early), 0.99)
	if len(early) > 0 {
		l.BaselineMax = slices.Max(early)
	}
	if !l.Suspected && l.Pods == 0 {
		return nil
	}
	return l
}

// segments splits a pod's samples where memory drops by more than
// restartDrop (a restart starts a new segment).
func segments(ps []sample) [][]sample {
	var out [][]sample
	start := 0
	for i := 1; i < len(ps); i++ {
		if ps[i].v < (1-restartDrop)*ps[i-1].v {
			out = append(out, ps[start:i])
			start = i
		}
	}
	return append(out, ps[start:])
}

func q(p int) float64 { return float64(p) / 100 }

func pname(p int) string { return "p" + strconv.Itoa(p) }

func (a analysis) cpuRecs(cr ContainerReport, ok bool, why string, cpu distribution, conf, reason string) []Recommendation {
	req := Recommendation{Resource: "cpu", Setting: "request", Current: cr.Current.CPURequest}
	lim := Recommendation{Resource: "cpu", Setting: "limit", Current: cr.Current.CPULimit}
	if !ok {
		for _, r := range []*Recommendation{&req, &lim} {
			r.Action, r.Confidence, r.Reason, r.Formula = "insufficient-data", Low, why, "needs at least "+fmtDuration(MinWindow)+" of CPU usage"
		}
		return []Recommendation{req, lim}
	}
	s := cr.CPU
	base := cpu.q(q(a.p.CPUPercentile))
	value := roundCPU(base * (1 + a.p.CPUHeadroom))
	req.Action, req.Recommended = "set", cpuAmount(value)
	req.Formula = fmt.Sprintf("%s x %.2f, rounded up (5m steps below 100m, 10m below 1 core, 50m above; at least 10m)", pname(a.p.CPUPercentile), 1+a.p.CPUHeadroom)
	req.Facts = append(req.Facts, fmt.Sprintf("CPU %s %s, p50 %s, max %s over %s (%d points, %d pods)", pname(a.p.CPUPercentile), fmtCores(base), fmtCores(s.P50), fmtCores(s.Max), cr.Coverage.Span, cr.Coverage.Points, cr.Coverage.Pods))
	req.Facts = append(req.Facts, anomalyFact(s.Anomalies, fmtCores)...)
	if cr.Current.CPURequest != nil && cr.Current.CPURequest.Value > 0 {
		req.Facts = append(req.Facts, fmt.Sprintf("current request %s: usage %s is %s of it", cr.Current.CPURequest.Text, pname(a.p.CPUPercentile), pct(base/cr.Current.CPURequest.Value)))
	} else {
		req.Facts = append(req.Facts, "no CPU request is set: the scheduler reserves nothing and the container gets the lowest share under contention")
	}
	if base < idleCores {
		req.Facts = append(req.Facts, fmt.Sprintf("idle: %s under %s; the floor of 10m applies", pname(a.p.CPUPercentile), fmtCores(idleCores)))
	}
	req.Confidence, req.Reason = conf, reason
	if !s.Anomalies.Excluded && s.Anomalies.Count > 0 {
		req.Confidence, req.Reason = lower(req.Confidence, req.Reason, Medium, fmt.Sprintf("frequent spikes (%s of samples) are part of the usage", pct(s.Anomalies.Share)))
	}
	if s.ThrottledRatio != nil && *s.ThrottledRatio >= throttleSevere {
		req.Confidence, req.Reason = lower(req.Confidence, req.Reason, Medium, fmt.Sprintf("throttling (%s of periods) capped the usage, so the real demand may be higher", pct(*s.ThrottledRatio)))
	}

	generous := roundCPU(math.Max(a.p.CPULimitFactor*value, s.Max*(1+a.p.CPULimitMargin)))
	lim.Formula = fmt.Sprintf("none, or a generous max(%.1f x request, max x %.2f)", a.p.CPULimitFactor, 1+a.p.CPULimitMargin)
	lim.Confidence, lim.Reason = conf, reason
	throttle := "no CFS throttling data (no CPU limit, or no cAdvisor CFS metrics)"
	if s.ThrottledRatio != nil {
		throttle = fmt.Sprintf("%s of CFS periods throttled (%.0f of %.0f)", pct(*s.ThrottledRatio), s.ThrottledPeriods, s.Periods)
		if cr.Current.CPULimit != nil {
			throttle += " under the current limit " + cr.Current.CPULimit.Text
		}
	}
	lim.Facts = append(lim.Facts, throttle, fmt.Sprintf("highest CPU seen %s", fmtCores(s.Max)))
	if cr.Current.CPULimit != nil {
		lim.Action, lim.Recommended = "set", cpuAmount(generous)
		lim.Facts = append(lim.Facts, "trade-off: no limit ends throttling but lets the container take idle CPU from its neighbours; a generous limit keeps a bound and throttles only past it")
		if s.ThrottledRatio == nil {
			lim.Confidence, lim.Reason = lower(lim.Confidence, lim.Reason, Medium, "a CPU limit is set but no throttling data was read")
		} else if *s.ThrottledRatio >= throttleNotable {
			lim.Facts = append(lim.Facts, fmt.Sprintf("the current limit throttles: %s of periods, a latency cost even when average usage is low", pct(*s.ThrottledRatio)))
		}
	} else {
		lim.Action, lim.Alternative = "none", cpuAmount(generous)
		lim.Facts = append(lim.Facts, "trade-off: no limit means no throttling and the request still guarantees its share; if a LimitRange or policy requires a limit, use the alternative")
	}
	return []Recommendation{req, lim}
}

func anomalyFact(an Anomalies, format func(float64) string) []string {
	switch {
	case an.Count == 0:
		return nil
	case an.Excluded:
		return []string{fmt.Sprintf("%d spike(s) (%s of samples) far above their hour's level are left out of the percentiles; with them p99 is %s", an.Count, pct(an.Share), format(an.P99WithAnomalies))}
	}
	return []string{fmt.Sprintf("%d spike(s) (%s of samples) are too many to leave out: they inflate the percentiles (p99 %s)", an.Count, pct(an.Share), format(an.P99WithAnomalies))}
}

func (a analysis) memRecs(cr ContainerReport, ok bool, why string, mem distribution, conf, reason string) []Recommendation {
	req := Recommendation{Resource: "memory", Setting: "request", Current: cr.Current.MemoryRequest}
	lim := Recommendation{Resource: "memory", Setting: "limit", Current: cr.Current.MemoryLimit}
	if !ok {
		for _, r := range []*Recommendation{&req, &lim} {
			r.Action, r.Confidence, r.Reason, r.Formula = "insufficient-data", Low, why, "needs at least "+fmtDuration(MinWindow)+" of memory usage"
			if cr.OOM.Kills > 0 {
				r.Facts = append(r.Facts, fmt.Sprintf("%d OOM kill(s) seen", cr.OOM.Kills))
			}
		}
		return []Recommendation{req, lim}
	}
	s := cr.Memory
	leak := cr.Leak != nil && cr.Leak.Suspected
	base := mem.q(q(a.p.MemoryPercentile))
	req.Formula = fmt.Sprintf("%s x %.2f, rounded up (4Mi steps below 256Mi, 16Mi below 2Gi, 64Mi above; at least 16Mi)", pname(a.p.MemoryPercentile), 1+a.p.MemoryHeadroom)
	if leak {
		base = cr.Leak.Baseline
		req.Formula = fmt.Sprintf("probable leak: p99 of each pod's first day x %.2f, rounded up as usual", 1+a.p.MemoryHeadroom)
	}
	value := roundMemory(base * (1 + a.p.MemoryHeadroom))
	req.Action, req.Recommended = "set", memAmount(value)
	req.Facts = append(req.Facts, fmt.Sprintf("working set %s %s, p50 %s, max %s over %s", pname(a.p.MemoryPercentile), fmtBytes(mem.q(q(a.p.MemoryPercentile))), fmtBytes(s.P50), fmtBytes(s.Max), cr.Coverage.Span))
	req.Facts = append(req.Facts, anomalyFact(s.Anomalies, fmtBytes)...)
	if cr.Current.MemoryRequest != nil && cr.Current.MemoryRequest.Value > 0 {
		req.Facts = append(req.Facts, fmt.Sprintf("current request %s: usage %s is %s of it", fmtBytes(cr.Current.MemoryRequest.Value), pname(a.p.MemoryPercentile), pct(mem.q(q(a.p.MemoryPercentile))/cr.Current.MemoryRequest.Value)))
	} else {
		req.Facts = append(req.Facts, "no memory request is set: the pod is among the first evicted under node memory pressure")
	}
	req.Confidence, req.Reason = conf, reason
	lim.Confidence, lim.Reason = conf, reason
	if !s.Anomalies.Excluded && s.Anomalies.Count > 0 {
		req.Confidence, req.Reason = lower(req.Confidence, req.Reason, Medium, fmt.Sprintf("frequent spikes (%s of samples) are part of the usage", pct(s.Anomalies.Share)))
	}
	var point float64
	if cr.OOM.Point != nil {
		point = cr.OOM.Point.Value
	}
	if leak {
		leakFact := fmt.Sprintf("probable leak: memory grows %s/day within pod lives (R² %.2f, %d of %d pods judged); sized from the first day (%s), not from the growth: fix the leak, a limit only delays the OOM", fmtBytes(cr.Leak.GrowthPerDay), cr.Leak.R2, cr.Leak.Pods, cr.Leak.Judged, fmtBytes(cr.Leak.Baseline))
		req.Facts = append(req.Facts, leakFact)
		req.Confidence, req.Reason = lower(req.Confidence, req.Reason, Low, "probable memory leak")
		lim.Confidence, lim.Reason = lower(lim.Confidence, lim.Reason, Low, "probable memory leak")
		cur := 0.0
		if cr.Current.MemoryLimit != nil {
			cur = cr.Current.MemoryLimit.Value
		}
		lv := math.Max(math.Max(cur, cr.Leak.BaselineMax*(1+a.p.MemoryLimitMargin)), math.Max(point, value))
		if lv != cur {
			lv = roundMemory(lv)
		}
		lim.Formula = fmt.Sprintf("probable leak: max(current limit, first-day max x %.2f, OOM point, request); not raised to follow the growth", 1+a.p.MemoryLimitMargin)
		lim.Facts = append(lim.Facts, leakFact)
		lim.Action, lim.Recommended = "set", memAmount(lv)
		if cur > 0 && lv == cur {
			lim.Action = "keep"
		}
	} else {
		lv := math.Max(s.Max*(1+a.p.MemoryLimitMargin), value)
		lim.Formula = fmt.Sprintf("max(max x %.2f, request), and at least the OOM point x %.2f after an OOM kill, rounded up", 1+a.p.MemoryLimitMargin, 1+a.p.OOMMargin)
		if point > 0 {
			lv = math.Max(lv, point*(1+a.p.OOMMargin))
		}
		lim.Action, lim.Recommended = "set", memAmount(roundMemory(lv))
		lim.Facts = append(lim.Facts, fmt.Sprintf("highest working set %s (spikes included)", fmtBytes(s.Max)))
	}
	if cr.OOM.Kills > 0 {
		f := fmt.Sprintf("%d OOM kill(s) in %d pod(s)", cr.OOM.Kills, cr.OOM.Pods)
		if cr.OOM.Point != nil {
			f += " at about " + fmtBytes(cr.OOM.Point.Value) + "; the limit is never set below that point"
		}
		req.Facts = append(req.Facts, f)
		lim.Facts = append(lim.Facts, f)
		why := "OOM kills cut the usage at the limit, so the true peak is unknown"
		req.Confidence, req.Reason = lower(req.Confidence, req.Reason, Medium, why)
		lim.Confidence, lim.Reason = lower(lim.Confidence, lim.Reason, Medium, why)
	}
	return []Recommendation{req, lim}
}
