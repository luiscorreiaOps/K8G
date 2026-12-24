package rightsize

import (
	"fmt"
	"math"
)

// recommended returns the recommendation of resource and setting.
func recommended(cr ContainerReport, resource, setting string) *Recommendation {
	for i := range cr.Recommendations {
		r := &cr.Recommendations[i]
		if r.Resource == resource && r.Setting == setting {
			return r
		}
	}
	return nil
}

// value is the value a recommendation leaves in place: the recommended
// one, the current one for keep, none (ok false) for no limit or no data.
func (r *Recommendation) value() (float64, bool) {
	if r == nil {
		return 0, false
	}
	switch r.Action {
	case "set", "keep":
		if r.Recommended != nil {
			return r.Recommended.Value, true
		}
	}
	return 0, false
}

// risk is the share of observed samples (spikes included) above the
// recommended values, and what it means for OOM kills and throttling.
func (a analysis) risk(cr ContainerReport, cpu, mem distribution) *RecommendedRisk {
	r := &RecommendedRisk{OOM: Low, Throttling: Low}
	if v, ok := recommended(cr, "cpu", "request").value(); ok {
		r.CPUAboveRequest = round4(cpu.above(v))
	}
	if v, ok := recommended(cr, "cpu", "limit").value(); ok {
		r.CPUAboveLimit = round4(cpu.above(v))
		switch {
		case r.CPUAboveLimit > 0.01:
			r.Throttling = High
		case r.CPUAboveLimit > 0:
			r.Throttling = Medium
		}
	}
	if v, ok := recommended(cr, "memory", "request").value(); ok {
		r.MemoryAboveRequest = round4(mem.above(v))
	}
	if v, ok := recommended(cr, "memory", "limit").value(); ok {
		r.MemoryAboveLimit = round4(mem.above(v))
	}
	switch {
	case r.MemoryAboveLimit > 0 || cr.Leak != nil && cr.Leak.Suspected:
		r.OOM = High
	case cr.OOM.Kills > 0 || r.MemoryAboveRequest > 0.05:
		r.OOM = Medium
	}
	return r
}

func round4(f float64) float64 { return math.Round(f*10000) / 10000 }

// savings is current minus recommended requests, per replica, times the
// mean replica count (the desired count without usage, else 1). A
// container without a current request needs the whole recommendation.
func savings(cr ContainerReport, replicas ReplicaFacts) Savings {
	n := 1.0
	switch {
	case replicas.ObservedMean != nil:
		n = *replicas.ObservedMean
	case replicas.Desired != nil:
		n = float64(*replicas.Desired)
	}
	var s Savings
	if v, ok := recommended(cr, "cpu", "request").value(); ok {
		cur := 0.0
		if cr.Current.CPURequest != nil {
			cur = cr.Current.CPURequest.Value
		}
		s.CPUCores = round3((cur - v) * n)
	}
	if v, ok := recommended(cr, "memory", "request").value(); ok {
		cur := 0.0
		if cr.Current.MemoryRequest != nil {
			cur = cr.Current.MemoryRequest.Value
		}
		s.MemoryGiB = round3((cur - v) * n / gib)
	}
	return s
}

// currentRisk scores the risk of the settings as they are now: OOM kills,
// throttling, requests below usage, missing requests, a probable leak and
// restarts.
func currentRisk(cs []ContainerReport) RiskSummary {
	var r RiskSummary
	add := func(score int, format string, args ...any) {
		r.Score += score
		r.Reasons = append(r.Reasons, fmt.Sprintf(format, args...))
	}
	for _, c := range cs {
		if c.OOM.Kills > 0 {
			add(3, "%s: %d OOM kill(s)", c.Name, c.OOM.Kills)
		}
		if c.CPU != nil && c.CPU.ThrottledRatio != nil {
			switch t := *c.CPU.ThrottledRatio; {
			case t >= throttleSevere:
				add(3, "%s: CPU throttled in %s of periods", c.Name, pct(t))
			case t >= throttleNotable:
				add(2, "%s: CPU throttled in %s of periods", c.Name, pct(t))
			}
		}
		if c.Current.CPURequest == nil {
			add(1, "%s: no CPU request", c.Name)
		} else if c.CPU != nil && c.Status == StatusOK && c.Current.CPURequest.Value < c.CPU.P50 {
			add(2, "%s: CPU request %s below the median usage %s", c.Name, c.Current.CPURequest.Text, fmtCores(c.CPU.P50))
		}
		if c.Current.MemoryRequest == nil {
			add(1, "%s: no memory request", c.Name)
		} else if c.Memory != nil && c.Status == StatusOK && c.Current.MemoryRequest.Value < c.Memory.P95 {
			add(2, "%s: memory request %s below the p95 usage %s", c.Name, fmtBytes(c.Current.MemoryRequest.Value), fmtBytes(c.Memory.P95))
		}
		if c.Current.MemoryLimit != nil && c.Memory != nil && c.Memory.Max > 0.9*c.Current.MemoryLimit.Value && c.OOM.Kills == 0 {
			add(2, "%s: memory reached %s of its limit %s", c.Name, pct(c.Memory.Max/c.Current.MemoryLimit.Value), fmtBytes(c.Current.MemoryLimit.Value))
		}
		if c.Leak != nil && c.Leak.Suspected {
			add(2, "%s: probable memory leak", c.Name)
		}
		if other := c.Restarts - c.OOM.Kills; other > 0 {
			add(1, "%s: %d restart(s)", c.Name, c.Restarts)
		}
	}
	switch {
	case r.Score >= 3:
		r.Level = High
	case r.Score >= 2:
		r.Level = Medium
	default:
		r.Level = Low
	}
	return r
}
