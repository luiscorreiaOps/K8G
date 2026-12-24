package rightsize

import (
	"fmt"
	"math"
	"sort"
	"strings"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/routine"
)

// HPA advice constants.
const (
	// addHPARatio is the hourly peak-to-low ratio of total CPU from which
	// an HPA is worth adding; below it a fixed replica count fits.
	addHPARatio = 2.0
	// minHourPoints is the least steps an hour needs in the profile of
	// total CPU.
	minHourPoints = 6
	// tracksLoad is the correlation of replicas with total CPU from which
	// replicas are said to track load.
	tracksLoad = 0.6
	// routineRatio is how much higher routine hours must run than the
	// others for scheduled scaling.
	routineRatio = 2.0
	// routineMissedShare is the most routine hours of the held-out days
	// that may miss the routine for it to hold (as in 'k8g learn').
	routineMissedShare = 0.25
)

// targetFor is the suggested HPA CPU target utilization from burstiness,
// the p99 over the p50 of per-pod CPU: steady pods can run closer to
// their request than bursty ones, which need room while new pods start.
func targetFor(burst float64) int {
	switch {
	case burst < 1.5:
		return 80
	case burst < 2.5:
		return 70
	}
	return 60
}

// totals is the workload's total CPU and pod CPU per step.
type totals struct {
	idx      []int // sorted steps
	total    map[int]float64
	replicas map[int]int
	perPod   []float64 // CPU of each pod at each step, all containers
}

func (a analysis) totals(data []containerData) totals {
	t := totals{total: map[int]float64{}, replicas: a.podsPerStep(data)}
	pod := map[string]map[int]float64{}
	for _, d := range data {
		for _, s := range d.cpuAll {
			t.total[s.idx] += s.v
			if pod[s.pod] == nil {
				pod[s.pod] = map[int]float64{}
			}
			pod[s.pod][s.idx] += s.v
		}
	}
	for i := range t.total {
		t.idx = append(t.idx, i)
	}
	sort.Ints(t.idx)
	names := make([]string, 0, len(pod))
	for n := range pod {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		for _, v := range pod[n] {
			t.perPod = append(t.perPod, v)
		}
	}
	return t
}

func (a analysis) at(i int) time.Time { return a.g.from.Add(time.Duration(i) * a.g.step) }

// autoscaling fills the workload's HPA and routine advice.
func (a analysis) autoscaling(r *WorkloadReport, data []containerData) {
	t := a.totals(data)
	if len(t.idx) == 0 {
		return
	}
	// The pod's CPU request: recommended where there is one, else the
	// current one.
	podRequest := 0.0
	for _, c := range r.Containers {
		if v, ok := recommended(c, "cpu", "request").value(); ok {
			podRequest += v
		} else if c.Current.CPURequest != nil {
			podRequest += c.Current.CPURequest.Value
		}
	}
	adv := &AutoscalingAdvice{}
	r.Autoscaling = adv
	// The advice is as sure as its weakest CPU request.
	conf, reason := "", ""
	rank := map[string]int{Low: 0, Medium: 1, High: 2}
	for _, c := range r.Containers {
		if rec := recommended(c, "cpu", "request"); rec != nil && rec.Action == "set" {
			if conf == "" || rank[rec.Confidence] < rank[conf] {
				conf, reason = rec.Confidence, c.Name+": "+rec.Reason
			}
		}
	}
	if conf == "" {
		conf, reason = Low, "no container has enough CPU data"
	}
	adv.Confidence, adv.Reason = conf, reason
	if a.w.Kind == KindDaemonSet {
		adv.Advice = "not-applicable"
		adv.Facts = []string{"a DaemonSet runs one pod per node; size its requests, not its replicas"}
		adv.Formula = "none"
		return
	}
	if podRequest <= 0 {
		adv.Advice = "not-applicable"
		adv.Facts = []string{"no CPU request, recommended or current, to scale against"}
		adv.Formula = "none"
		return
	}
	// Hourly profile of total CPU.
	type key struct {
		class string
		hour  int
	}
	hours := map[key][]float64{}
	var totalsList []float64
	for _, i := range t.idx {
		lt := a.at(i).In(a.g.loc)
		k := key{routine.ClassOf(lt), lt.Hour()}
		hours[k] = append(hours[k], t.total[i])
		totalsList = append(totalsList, t.total[i])
	}
	peak, low := 0.0, math.Inf(1)
	for _, v := range hours {
		if len(v) < minHourPoints {
			continue
		}
		s := sortedCopy(v)
		peak = math.Max(peak, percentile(s, 0.95))
		low = math.Min(low, percentile(s, 0.5))
	}
	if math.IsInf(low, 1) {
		s := sortedCopy(totalsList)
		peak, low = percentile(s, 0.95), percentile(s, 0.5)
	}
	adv.PeakToTrough = math.Round(peak/math.Max(low, 0.001)*100) / 100
	pp := sortedCopy(t.perPod)
	burst := percentile(pp, 0.99) / math.Max(percentile(pp, 0.5), 0.001)
	adv.TargetUtilization = targetFor(burst)
	perPod := podRequest * float64(adv.TargetUtilization) / 100
	floor := 1
	if r.HPA != nil && r.HPA.MinReplicas >= 2 || r.Replicas.Desired != nil && *r.Replicas.Desired >= 2 || r.Replicas.ObservedMin != nil && *r.Replicas.ObservedMin >= 2 {
		floor = 2
	}
	adv.MinReplicas = max(floor, ceilDiv(low, perPod))
	adv.MaxReplicas = max(adv.MinReplicas, ceilDiv(peak*(1+a.p.HPAPeakMargin), perPod))
	adv.Formula = fmt.Sprintf("target 80/70/60%% for per-pod CPU p99/p50 below 1.5, below 2.5, above; min = ceil(hourly low / (pod request x target)), at least %d; max = ceil(hourly peak x %.2f / (pod request x target))", floor, 1+a.p.HPAPeakMargin)
	adv.Facts = append(adv.Facts,
		fmt.Sprintf("total CPU: hourly peak (p95) %s, hourly low (median) %s, ratio %.2f", fmtCores(peak), fmtCores(low), adv.PeakToTrough),
		fmt.Sprintf("per-pod CPU p99/p50 %.2f, so target %d%% of a pod request of %s", burst, adv.TargetUtilization, fmtCores(podRequest)))
	if floor == 2 {
		adv.Facts = append(adv.Facts, "at least 2 replicas, as the workload runs today, so one pod's restart does not stop it")
	}
	// Do replicas track load?
	lo, hi := math.MaxInt, 0
	var rs, ts []float64
	for _, i := range t.idx {
		n := t.replicas[i]
		lo, hi = min(lo, n), max(hi, n)
		rs = append(rs, float64(n))
		ts = append(ts, t.total[i])
	}
	if hi > lo {
		if c, ok := correlation(rs, ts); ok {
			c = math.Round(c*100) / 100
			adv.TracksLoad = &c
			if c >= tracksLoad {
				adv.Facts = append(adv.Facts, fmt.Sprintf("replicas (%d to %d) track total CPU (correlation %.2f)", lo, hi, c))
			} else {
				adv.Facts = append(adv.Facts, fmt.Sprintf("replicas changed (%d to %d) without tracking total CPU (correlation %.2f): scaling follows something else, or rollouts", lo, hi, c))
			}
		}
	} else {
		adv.Facts = append(adv.Facts, fmt.Sprintf("replicas stayed at %d during the window", lo))
	}
	if h := r.HPA; h != nil {
		atMax := 0
		for _, i := range t.idx {
			if h.MaxReplicas > 0 && t.replicas[i] >= h.MaxReplicas {
				atMax++
			}
		}
		share := round4(float64(atMax) / float64(len(t.idx)))
		adv.AtMaxShare = &share
		hf := fmt.Sprintf("HPA %s: min %d, max %d", h.Name, h.MinReplicas, h.MaxReplicas)
		if h.TargetCPUUtilization != nil {
			hf += fmt.Sprintf(", CPU target %d%%", *h.TargetCPUUtilization)
		}
		adv.Facts = append(adv.Facts, hf)
		if share > 0 {
			adv.Facts = append(adv.Facts, fmt.Sprintf("at its maximum in %s of steps", pct(share)))
		}
		if h.OtherMetrics {
			adv.Facts = append(adv.Facts, "it also scales on metrics other than CPU and memory, which rightsize does not read")
		}
		adv.Advice = "hpa-fits"
		if share > 0.05 || adv.MaxReplicas > h.MaxReplicas || adv.MinReplicas != h.MinReplicas || h.TargetCPUUtilization != nil && abs(*h.TargetCPUUtilization-adv.TargetUtilization) >= 10 {
			adv.Advice = "tune-hpa"
		}
		if hi == lo {
			adv.Confidence, adv.Reason = lower(adv.Confidence, adv.Reason, Medium, "the HPA did not scale in the window, so how replicas follow load is not observed")
		}
		adv.Facts = append(adv.Facts, "with an HPA on CPU utilization, a new CPU request moves its scaling point: apply the request and the target together")
	} else if adv.PeakToTrough >= addHPARatio {
		adv.Advice = "add-hpa"
		adv.Facts = append(adv.Facts, fmt.Sprintf("demand varies %.1fx between hours: an HPA follows it instead of paying for the peak all day", adv.PeakToTrough))
	} else {
		adv.Advice = "keep-fixed"
		adv.MinReplicas = adv.MaxReplicas
		adv.Facts = append(adv.Facts, fmt.Sprintf("demand varies little between hours (%.1fx): a fixed count of %d replicas covers the peak", adv.PeakToTrough, adv.MaxReplicas))
	}
	r.Routine = a.routine(t, perPod, floor)
}

func ceilDiv(a, b float64) int {
	if b <= 0 {
		return 0
	}
	return int(math.Ceil(a/b - 1e-9))
}

func abs(i int) int {
	if i < 0 {
		return -i
	}
	return i
}

// routineMinDays is the least data a routine check needs: seven days to
// learn from (five workdays per hour, as 'k8g learn') and one held out.
const routineMinDays = 8

// routine learns the hours when total CPU is routinely high from all but
// the last quarter of the data (at least one day), and keeps the routine
// only when it held on those held-out days.
func (a analysis) routine(t totals, perPod float64, floor int) *RoutineAdvice {
	ra := &RoutineAdvice{Advice: "no routine strong enough for scheduled scaling"}
	from := a.at(t.idx[0]).Truncate(time.Hour)
	to := a.at(t.idx[len(t.idx)-1]).Truncate(time.Hour).Add(time.Hour)
	days := int(to.Sub(from) / (24 * time.Hour))
	if days < routineMinDays || to.Sub(from) > routine.MaxWindowDays*24*time.Hour {
		ra.HeldOut = fmt.Sprintf("not checked: a routine needs %d days of data, %d were read", routineMinDays, days)
		return ra
	}
	hold := max(1, days/4)
	split := to.Add(-time.Duration(hold) * 24 * time.Hour)
	var points []routine.Point
	for _, i := range t.idx {
		points = append(points, routine.Point{At: a.at(i), Value: t.total[i]})
	}
	var train, test []routine.Point
	for _, p := range points {
		if p.At.Before(split) {
			train = append(train, p)
		} else {
			test = append(test, p)
		}
	}
	s, err := routine.LearnWindow("cpu", train, a.g.loc, from, split)
	if err != nil {
		ra.HeldOut = "not checked: " + err.Error()
		return ra
	}
	h := s.TestWindow(test, a.g.loc, split, to)
	expected := h.Explained + h.Above + h.Below
	held := expected > 0 && float64(h.Below) <= routineMissedShare*float64(expected)
	ra.HeldOut = fmt.Sprintf("learned on %d days, checked on the last %d: %d routine hours expected, %d missed", days-hold, hold, expected, h.Below)
	var in, out []float64
	var hours []routine.Bucket
	for _, b := range s.Buckets {
		if b.Routine {
			in = append(in, b.Median)
			hours = append(hours, b)
		} else {
			out = append(out, b.Median)
		}
	}
	if len(in) == 0 {
		ra.Facts = append(ra.Facts, "no hour is routinely busier than the rest")
		return ra
	}
	ra.PeakCores = round3(slicesMax(in))
	if len(out) > 0 {
		ra.OffPeakCores = round3(percentile(sortedCopy(out), 0.5))
	}
	ra.Hours = hourRanges(hours, a.g.loc)
	ra.Periodic = held && ra.PeakCores >= routineRatio*math.Max(ra.OffPeakCores, 0.001)
	ra.Facts = append(ra.Facts, fmt.Sprintf("routine hours (%s): total CPU %s at their peak, %s in other hours", strings.Join(ra.Hours, ", "), fmtCores(ra.PeakCores), fmtCores(ra.OffPeakCores)), ra.HeldOut)
	if !held {
		ra.Facts = append(ra.Facts, "the routine did not hold on the held-out days")
		return ra
	}
	if !ra.Periodic {
		ra.Facts = append(ra.Facts, fmt.Sprintf("routine hours run less than %.0fx the others: one setting fits", routineRatio))
		return ra
	}
	ra.PeakReplicas = max(floor, ceilDiv(ra.PeakCores*(1+a.p.HPAPeakMargin), perPod))
	ra.OffPeakReplicas = max(floor, ceilDiv(ra.OffPeakCores*(1+a.p.HPAPeakMargin), perPod))
	ra.Advice = fmt.Sprintf("scheduled scaling: %d replicas in the routine hours and %d in the others (for example a scheduled change of the HPA's minReplicas) fits better than one static size", ra.PeakReplicas, ra.OffPeakReplicas)
	return ra
}

func slicesMax(v []float64) float64 {
	m := v[0]
	for _, x := range v[1:] {
		m = math.Max(m, x)
	}
	return m
}

// hourRanges writes routine buckets as ranges: "workdays 09:00-18:00".
func hourRanges(bs []routine.Bucket, loc *time.Location) []string {
	var out []string
	for _, class := range []string{routine.Workday, routine.Weekend} {
		var hs []int
		for _, b := range bs {
			if b.Class == class {
				hs = append(hs, b.Hour)
			}
		}
		sort.Ints(hs)
		label := "workdays"
		if class == routine.Weekend {
			label = "weekends"
		}
		for i := 0; i < len(hs); {
			j := i
			for j+1 < len(hs) && hs[j+1] == hs[j]+1 {
				j++
			}
			out = append(out, fmt.Sprintf("%s %02d:00-%02d:00 %s", label, hs[i], (hs[j]+1)%24, loc))
			i = j + 1
		}
	}
	return out
}
