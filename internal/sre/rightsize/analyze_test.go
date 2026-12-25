package rightsize

import (
	"context"
	"errors"
	"fmt"
	"math"
	"strings"
	"sync"
	"testing"

	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
)

var now = time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC) // a Monday

const step = 5 * time.Minute

func f(v float64) *float64 { return &v }
func n(v int) *int         { return &v }

// gen builds one series per pod over days ending at now, every step.
func gen(days float64, pods int, value func(t time.Time, pod int) float64) []PodSeries {
	from := now.Add(-time.Duration(days * 24 * float64(time.Hour)))
	var out []PodSeries
	for p := 0; p < pods; p++ {
		s := PodSeries{Pod: "web-6d4cf56db6-p" + string(rune('a'+p))}
		for t := from; !t.After(now); t = t.Add(step) {
			s.Points = append(s.Points, Point{At: t, Value: value(t, p)})
		}
		out = append(out, s)
	}
	return out
}

// noise is a deterministic wobble in [-1, 1].
func noise(t time.Time, pod int) float64 {
	x := float64(t.Unix()/300) + float64(pod)*7.3
	return math.Sin(x*1.7) * math.Cos(x*0.31)
}

func workload(cpuReq, memReq, memLim float64) Workload {
	return Workload{Cluster: "c", Kind: KindDeployment, Namespace: "shop", Name: "web", Replicas: n(2),
		Containers: []ContainerSpec{{Name: "app", Requests: Resources{CPU: f(cpuReq), Memory: f(memReq)}, Limits: Resources{Memory: f(memLim)}}}}
}

func history(c ContainerHistory) *History {
	c.Name = "app"
	return &History{From: now.Add(-14 * 24 * time.Hour), To: now, Step: step, Containers: []ContainerHistory{c}}
}

func scope() Scope {
	return Scope{Namespace: "shop", Window: 14 * 24 * time.Hour, Now: now, Location: time.UTC}
}

func rec(t *testing.T, c ContainerReport, res, set string) Recommendation {
	t.Helper()
	r := recommended(c, res, set)
	if r == nil {
		t.Fatalf("no %s %s recommendation", res, set)
	}
	return *r
}

func steadyCPU(t time.Time, p int) float64 { return 0.2 + 0.02*noise(t, p) }
func steadyMem(t time.Time, p int) float64 { return 200*mib + 10*mib*noise(t, p) }

func TestAnalyzeScenarios(t *testing.T) {
	type check func(t *testing.T, r WorkloadReport)
	cases := []struct {
		name  string
		w     Workload
		h     *History
		check check
	}{
		{"steady", workload(1, 1*gib, 2*gib), history(ContainerHistory{CPU: gen(14, 2, steadyCPU), Memory: gen(14, 2, steadyMem)}), func(t *testing.T, r WorkloadReport) {
			c := r.Containers[0]
			if c.Status != StatusOK || r.Status != StatusOK {
				t.Fatalf("status %s/%s", r.Status, c.Status)
			}
			req := rec(t, c, "cpu", "request")
			want := roundCPU(c.CPU.P95 * 1.15)
			if req.Recommended.Value != want || req.Confidence != High {
				t.Fatalf("cpu request %v %s, want %v high (%s)", req.Recommended.Value, req.Confidence, want, req.Reason)
			}
			if req.Recommended.Text != "250m" {
				t.Fatalf("cpu request text %s", req.Recommended.Text)
			}
			mreq := rec(t, c, "memory", "request")
			if mreq.Recommended.Value != roundMemory(c.Memory.P99*1.15) {
				t.Fatalf("memory request %v", mreq.Recommended.Value)
			}
			mlim := rec(t, c, "memory", "limit")
			if mlim.Recommended.Value < c.Memory.Max*1.2 {
				t.Fatalf("memory limit %v below max x 1.2", mlim.Recommended.Value)
			}
			if lim := rec(t, c, "cpu", "limit"); lim.Action != "none" || lim.Alternative == nil {
				t.Fatalf("cpu limit %+v: no limit today, so none with an alternative", lim)
			}
			if c.Savings.CPUCores <= 1 || r.WasteScore <= 1 {
				t.Fatalf("savings %+v waste %v", c.Savings, r.WasteScore)
			}
			if c.Leak != nil || c.CPU.Anomalies.Count != 0 {
				t.Fatalf("steady flagged: leak %+v anomalies %+v", c.Leak, c.CPU.Anomalies)
			}
			if r.Autoscaling == nil || r.Autoscaling.Advice != "keep-fixed" {
				t.Fatalf("autoscaling %+v", r.Autoscaling)
			}
			if c.Risk.CPUAboveRequest > 0.05 || c.Risk.MemoryAboveLimit != 0 || c.Risk.OOM != Low {
				t.Fatalf("risk %+v", c.Risk)
			}
		}},
		{"spiky", workload(0.5, 512*mib, gib), history(ContainerHistory{CPU: gen(14, 2, func(t time.Time, p int) float64 {
			if t.Unix()/300%173 == 0 {
				return 2.5
			}
			return steadyCPU(t, p)
		}), Memory: gen(14, 2, steadyMem)}), func(t *testing.T, r WorkloadReport) {
			c := r.Containers[0]
			an := c.CPU.Anomalies
			if an.Count == 0 || !an.Excluded || an.P99WithAnomalies <= c.CPU.P99 {
				t.Fatalf("spikes not excluded: %+v p99 %v", an, c.CPU.P99)
			}
			req := rec(t, c, "cpu", "request")
			if req.Recommended.Value > 0.3 {
				t.Fatalf("spikes sized the request: %v", req.Recommended.Value)
			}
			if c.CPU.Max != 2.5 || rec(t, c, "cpu", "limit").Alternative.Value < 3 {
				t.Fatalf("the limit must see the spikes: max %v", c.CPU.Max)
			}
			if !strings.Contains(strings.Join(req.Facts, " "), "left out of the percentiles") {
				t.Fatalf("facts %v", req.Facts)
			}
		}},
		{"frequent spikes stay in", workload(0.5, 512*mib, gib), history(ContainerHistory{CPU: gen(14, 2, func(t time.Time, p int) float64 {
			if t.Unix()/300%19 == 0 {
				return 2.5
			}
			return steadyCPU(t, p)
		}), Memory: gen(14, 2, steadyMem)}), func(t *testing.T, r WorkloadReport) {
			c := r.Containers[0]
			if c.CPU.Anomalies.Excluded || c.CPU.Anomalies.Count == 0 {
				t.Fatalf("frequent spikes excluded: %+v", c.CPU.Anomalies)
			}
			if rec(t, c, "cpu", "request").Confidence == High {
				t.Fatal("frequent spikes must lower the confidence")
			}
		}},
		{"weekly routine", workload(1, 512*mib, gib), history(ContainerHistory{CPU: gen(14, 3, func(t time.Time, p int) float64 {
			if wd := t.Weekday(); wd != time.Saturday && wd != time.Sunday && t.Hour() >= 9 && t.Hour() < 18 {
				return 0.9 + 0.03*noise(t, p)
			}
			return 0.1 + 0.01*noise(t, p)
		}), Memory: gen(14, 3, steadyMem)}), func(t *testing.T, r WorkloadReport) {
			c := r.Containers[0]
			if c.CPU.Anomalies.Count != 0 {
				t.Fatalf("routine peaks flagged as spikes: %+v", c.CPU.Anomalies)
			}
			if r.Routine == nil || !r.Routine.Periodic || r.Routine.PeakReplicas <= r.Routine.OffPeakReplicas {
				t.Fatalf("routine %+v", r.Routine)
			}
			if len(r.Routine.Hours) != 1 || r.Routine.Hours[0] != "workdays 09:00-18:00 UTC" {
				t.Fatalf("hours %v", r.Routine.Hours)
			}
			if r.Autoscaling.Advice != "add-hpa" || r.Autoscaling.PeakToTrough < 5 {
				t.Fatalf("autoscaling %+v", r.Autoscaling)
			}
			var peak, off float64
			for _, h := range c.Profile {
				if h.Class == "workday" && h.Hour == 10 {
					peak = h.CPUP95
				}
				if h.Class == "weekend" && h.Hour == 10 {
					off = h.CPUP95
				}
			}
			if peak < 0.85 || off > 0.15 {
				t.Fatalf("profile peak %v off %v", peak, off)
			}
		}},
		{"leak", workload(0.5, 512*mib, 2*gib), history(ContainerHistory{CPU: gen(14, 2, steadyCPU), Memory: gen(14, 2, func(t time.Time, p int) float64 {
			age := t.Sub(now.Add(-14 * 24 * time.Hour)).Hours()
			return 150*mib + age*4*mib + 2*mib*noise(t, p)
		})}), func(t *testing.T, r WorkloadReport) {
			c := r.Containers[0]
			if c.Leak == nil || !c.Leak.Suspected || c.Leak.GrowthPerDay < 80*mib {
				t.Fatalf("leak %+v", c.Leak)
			}
			req := rec(t, c, "memory", "request")
			if req.Confidence != Low || req.Recommended.Value > 400*mib {
				t.Fatalf("leak sized the request: %v %s", req.Recommended.Value, req.Confidence)
			}
			lim := rec(t, c, "memory", "limit")
			if lim.Action != "keep" || lim.Recommended.Value != 2*gib {
				t.Fatalf("leak limit %+v", lim)
			}
			if c.Risk.OOM != High {
				t.Fatalf("risk %+v", c.Risk)
			}
		}},
		{"oom history", workload(0.5, 256*mib, 300*mib), history(ContainerHistory{CPU: gen(14, 2, steadyCPU), Memory: gen(14, 2, func(t time.Time, p int) float64 {
			return 250*mib + 20*mib*noise(t, p)
		}), OOM: gen(14, 1, func(t time.Time, p int) float64 {
			if t.After(now.Add(-3 * 24 * time.Hour)) {
				return 1
			}
			return 0
		}), Restarts: gen(14, 1, func(t time.Time, p int) float64 {
			if t.After(now.Add(-3 * 24 * time.Hour)) {
				return 2
			}
			return 0
		})}), func(t *testing.T, r WorkloadReport) {
			c := r.Containers[0]
			if c.OOM.Kills != 2 || c.OOM.Source != "usage" || c.OOM.Point == nil || c.OOM.Point.Value < 300*mib {
				t.Fatalf("oom %+v", c.OOM)
			}
			lim := rec(t, c, "memory", "limit")
			if lim.Recommended.Value < c.OOM.Point.Value*1.25 || lim.Confidence == High {
				t.Fatalf("limit %+v below the OOM point", lim)
			}
			if r.Risk.Level != High {
				t.Fatalf("current risk %+v", r.Risk)
			}
		}},
		{"throttled", Workload{Kind: KindDeployment, Namespace: "shop", Name: "web", Containers: []ContainerSpec{{Name: "app", Requests: Resources{CPU: f(0.2), Memory: f(256 * mib)}, Limits: Resources{CPU: f(0.3), Memory: f(512 * mib)}}}}, history(ContainerHistory{CPU: gen(14, 1, func(t time.Time, p int) float64 { return 0.29 + 0.005*noise(t, p) }), Memory: gen(14, 1, steadyMem),
			ThrottledPeriods: gen(14, 1, func(t time.Time, p int) float64 {
				return float64(t.Sub(now.Add(-14*24*time.Hour))/time.Second) / 10 * 0.4
			}),
			Periods: gen(14, 1, func(t time.Time, p int) float64 { return float64(t.Sub(now.Add(-14*24*time.Hour))/time.Second) / 10 })}), func(t *testing.T, r WorkloadReport) {
			c := r.Containers[0]
			if c.CPU.ThrottledRatio == nil || math.Abs(*c.CPU.ThrottledRatio-0.4) > 0.001 {
				t.Fatalf("throttled %+v", c.CPU)
			}
			lim := rec(t, c, "cpu", "limit")
			if lim.Action != "set" || lim.Recommended.Value < 0.6 || !strings.Contains(strings.Join(lim.Facts, " "), "40.0% of CFS periods") {
				t.Fatalf("limit %+v", lim)
			}
			if rec(t, c, "cpu", "request").Confidence != Medium {
				t.Fatal("throttling capped usage: confidence must drop to medium")
			}
		}},
		{"idle", workload(0.5, 512*mib, gib), history(ContainerHistory{CPU: gen(14, 1, func(time.Time, int) float64 { return 0.0005 }), Memory: gen(14, 1, func(time.Time, int) float64 { return 3 * mib })}), func(t *testing.T, r WorkloadReport) {
			c := r.Containers[0]
			req := rec(t, c, "cpu", "request")
			if req.Recommended.Text != "10m" || !strings.Contains(strings.Join(req.Facts, " "), "idle") {
				t.Fatalf("idle %+v", req)
			}
			if m := rec(t, c, "memory", "request"); m.Recommended.Text != "16Mi" {
				t.Fatalf("idle memory %s", m.Recommended.Text)
			}
		}},
		{"short data", workload(0.5, 512*mib, gib), history(ContainerHistory{CPU: gen(0.5, 2, steadyCPU), Memory: gen(0.5, 2, steadyMem)}), func(t *testing.T, r WorkloadReport) {
			c := r.Containers[0]
			if c.Status != StatusInsufficient || r.Status != StatusInsufficient || len(c.Missing) != 2 {
				t.Fatalf("status %s missing %v", c.Status, c.Missing)
			}
			for _, rc := range c.Recommendations {
				if rc.Action != "insufficient-data" || rc.Recommended != nil {
					t.Fatalf("recommended from short data: %+v", rc)
				}
			}
			if r.Autoscaling != nil || Patch(r) != "" {
				t.Fatal("no advice from short data")
			}
		}},
		{"gaps", workload(0.5, 512*mib, gib), history(ContainerHistory{CPU: gaps(gen(14, 1, steadyCPU)), Memory: gaps(gen(14, 1, steadyMem))}), func(t *testing.T, r WorkloadReport) {
			c := r.Containers[0]
			if c.Coverage.Gaps != 13 || c.Coverage.Ratio > 0.8 || c.Coverage.LongestGap != "6h" {
				t.Fatalf("coverage %+v", c.Coverage)
			}
			if req := rec(t, c, "cpu", "request"); req.Action != "set" || req.Confidence != Medium {
				t.Fatalf("gappy data: %+v", req)
			}
		}},
		{"too gappy", workload(0.5, 512*mib, gib), history(ContainerHistory{CPU: sparse(gen(14, 1, steadyCPU)), Memory: sparse(gen(14, 1, steadyMem))}), func(t *testing.T, r WorkloadReport) {
			if c := r.Containers[0]; c.Status != StatusInsufficient || !strings.Contains(c.Missing[0], "of steps hold data") {
				t.Fatalf("status %s %v", c.Status, c.Missing)
			}
		}},
		{"counter resets", Workload{Kind: KindDeployment, Namespace: "shop", Name: "web", Containers: []ContainerSpec{{Name: "app", Limits: Resources{CPU: f(1)}}}}, history(ContainerHistory{CPU: gen(14, 1, steadyCPU), Memory: gen(14, 1, steadyMem),
			ThrottledPeriods: reset(gen(14, 1, func(t time.Time, p int) float64 {
				return float64(t.Sub(now.Add(-14*24*time.Hour))/time.Second) / 10 * 0.1
			})),
			Periods:  reset(gen(14, 1, func(t time.Time, p int) float64 { return float64(t.Sub(now.Add(-14*24*time.Hour))/time.Second) / 10 })),
			Restarts: reset(gen(14, 1, func(t time.Time, p int) float64 { return float64(t.Sub(now.Add(-14*24*time.Hour)) / (24 * time.Hour)) }))}), func(t *testing.T, r WorkloadReport) {
			c := r.Containers[0]
			if c.CPU.ThrottledRatio == nil || math.Abs(*c.CPU.ThrottledRatio-0.1) > 0.002 {
				t.Fatalf("a reset must not count as negative growth: %+v", c.CPU)
			}
			if c.Restarts != 14 {
				t.Fatalf("restarts across a reset: %d", c.Restarts)
			}
			if c.Current.CPURequest != nil || r.Risk.Score == 0 {
				t.Fatalf("missing requests must be a risk: %+v", r.Risk)
			}
		}},
		{"hostile values", workload(0.5, 512*mib, gib), history(ContainerHistory{CPU: hostile(gen(14, 1, steadyCPU)), Memory: hostile(gen(14, 1, steadyMem))}), func(t *testing.T, r WorkloadReport) {
			c := r.Containers[0]
			if c.Coverage.Dropped != 5 || c.CPU.Max > 1 || c.Status != StatusOK {
				t.Fatalf("hostile values: %+v max %v", c.Coverage, c.CPU.Max)
			}
		}},
		{"no usage", workload(0.5, 512*mib, gib), nil, func(t *testing.T, r WorkloadReport) {
			if r.Status != StatusNoUsage || r.Containers[0].Recommendations[0].Action != "insufficient-data" || len(r.Notes) == 0 {
				t.Fatalf("snapshot only: %+v", r)
			}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sc := scope()
			sc.Patch = true
			tc.check(t, Analyze(tc.w, tc.h, sc))
		})
	}
}

// gaps removes six hours of every day.
func gaps(s []PodSeries) []PodSeries {
	for i := range s {
		var kept []Point
		for _, p := range s[i].Points {
			if p.At.Hour() >= 6 || p.At.Before(now.Add(-13*24*time.Hour-time.Hour)) {
				kept = append(kept, p)
			}
		}
		s[i].Points = kept
	}
	return s
}

// sparse keeps one hour in two.
func sparse(s []PodSeries) []PodSeries {
	for i := range s {
		var kept []Point
		for _, p := range s[i].Points {
			if p.At.Hour()%2 == 0 {
				kept = append(kept, p)
			}
		}
		s[i].Points = kept
	}
	return s
}

// reset drops the counter to zero halfway, as a restarted container does,
// and keeps counting from there.
func reset(s []PodSeries) []PodSeries {
	for i := range s {
		pts := s[i].Points
		half := len(pts) / 2
		base := pts[half-1].Value
		for j := half; j < len(pts); j++ {
			pts[j].Value -= base
		}
	}
	return s
}

// hostile adds NaN, infinite, negative, huge and out-of-window points,
// and shuffles the order.
func hostile(s []PodSeries) []PodSeries {
	p := &s[0]
	p.Points = append(p.Points,
		Point{At: now.Add(-time.Hour), Value: math.NaN()},
		Point{At: now.Add(-2 * time.Hour), Value: math.Inf(1)},
		Point{At: now.Add(-3 * time.Hour), Value: -5},
		Point{At: now.Add(-4 * time.Hour), Value: 1e300},
		Point{At: now.Add(time.Hour), Value: 0.1},
	)
	for i, j := 0, len(p.Points)-1; i < j; i, j = i+1, j-1 {
		p.Points[i], p.Points[j] = p.Points[j], p.Points[i]
	}
	return s
}

func TestRunNamespaceRanksAndFallsBack(t *testing.T) {
	big := workload(2, 4*gib, 8*gib)
	big.Name = "big"
	small := workload(0.25, 256*mib, 512*mib)
	small.Name = "small"
	reader := readerFunc(func(_ context.Context, w Workload, from, to time.Time) (History, error) {
		h := history(ContainerHistory{CPU: gen(14, 2, steadyCPU), Memory: gen(14, 2, steadyMem)})
		return *h, nil
	})
	rep, err := Run(context.Background(), NewSource([]Workload{small, big}, reader), scope())
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Workloads) != 2 || rep.ByWaste[0] != "Deployment/big" || rep.Usage != "prometheus" {
		t.Fatalf("ranking %v", rep.ByWaste)
	}
	rep, err = Run(context.Background(), NewSource([]Workload{small, big}, nil), scope())
	if err != nil || rep.Usage != "none" || rep.Workloads[0].Status != StatusNoUsage {
		t.Fatalf("fallback %v %+v", err, rep)
	}
	sc := scope()
	sc.Kind, sc.Name = "deploy", "missing"
	if _, err := Run(context.Background(), NewSource([]Workload{small}, nil), sc); err == nil || !strings.Contains(err.Error(), "not found") {
		t.Fatalf("missing workload: %v", err)
	}
	sc = scope()
	sc.Window = 2 * time.Hour
	if _, err := Run(context.Background(), NewSource(nil, nil), sc); err == nil {
		t.Fatal("a window under 24h must be refused")
	}
}

type readerFunc func(context.Context, Workload, time.Time, time.Time) (History, error)

func (f readerFunc) History(ctx context.Context, w Workload, from, to time.Time) (History, error) {
	return f(ctx, w, from, to)
}

func TestRounding(t *testing.T) {
	for _, c := range []struct {
		in   float64
		want string
	}{{0, "10m"}, {0.0121, "15m"}, {0.099, "100m"}, {0.2301, "240m"}, {0.25, "250m"}, {1.01, "1050m"}, {2, "2"}} {
		if got := cpuText(roundCPU(c.in)); got != c.want {
			t.Errorf("roundCPU(%v) = %s, want %s", c.in, got, c.want)
		}
	}
	for _, c := range []struct {
		in   float64
		want string
	}{{0, "16Mi"}, {100*mib + 1, "104Mi"}, {300 * mib, "304Mi"}, {2 * gib, "2Gi"}, {2*gib + 1, "2112Mi"}} {
		if got := memText(roundMemory(c.in)); got != c.want {
			t.Errorf("roundMemory(%v) = %s, want %s", c.in, got, c.want)
		}
	}
}

func TestPercentileAndIncrease(t *testing.T) {
	s := []float64{1, 2, 3, 4}
	if p := percentile(s, 0.5); p != 2.5 {
		t.Fatalf("median %v", p)
	}
	if p := percentile(s, 0.9); math.Abs(p-3.7) > 1e-12 {
		t.Fatalf("p90 %v", p)
	}
	if inc := increase([]Point{{Value: 5}, {Value: 9}, {Value: 2}, {Value: 4}}); inc != 8 {
		t.Fatalf("increase across a reset %v", inc)
	}
}

func TestSelector(t *testing.T) {
	sel, err := ParseSelector("app=web,tier!=db,team")
	if err != nil {
		t.Fatal(err)
	}
	labels := map[string]string{}
	set := func(k, v string) { labels[hashOf(k)] = hashOf(v) }
	set("app", "web")
	set("team", "x")
	if !sel.Matches(labels) {
		t.Fatal("should match")
	}
	set("tier", "db")
	if sel.Matches(labels) {
		t.Fatal("tier=db must not match")
	}
	for _, bad := range []string{"app in (a,b)", "a b=c", "app=" + strings.Repeat("x", 70)} {
		if _, err := ParseSelector(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestPatchPreview(t *testing.T) {
	w := Workload{Kind: KindDeployment, Namespace: "shop", Name: "web", Containers: []ContainerSpec{{Name: "app", Requests: Resources{CPU: f(1), Memory: f(gib)}, Limits: Resources{CPU: f(2), Memory: f(2 * gib)}}}}
	sc := scope()
	sc.Patch = true
	r := Analyze(w, history(ContainerHistory{CPU: gen(14, 1, steadyCPU), Memory: gen(14, 1, steadyMem)}), sc)
	for _, want := range []string{"NOT applied", "kind: Deployment", "name: app", "cpu: 250m", "memory: 244Mi", "cpu: 500m"} {
		if !strings.Contains(r.Patch, want) {
			t.Fatalf("patch lacks %q:\n%s", want, r.Patch)
		}
	}
}

func hashOf(s string) string { return domain.Hash(s) }

// A namespace-wide run reads several workloads' histories at once, keeps
// the workloads in order, and fails on the first workload (in order)
// whose history cannot be read.
func TestRunReadsHistoriesConcurrentlyInOrder(t *testing.T) {
	var ws []Workload
	for i := range 12 {
		ws = append(ws, Workload{Kind: "Deployment", Namespace: "shop", Name: fmt.Sprintf("w%02d", i)})
	}
	var mu sync.Mutex
	inFlight, most := 0, 0
	slow := readerFunc(func(ctx context.Context, w Workload, from, to time.Time) (History, error) {
		mu.Lock()
		inFlight++
		most = max(most, inFlight)
		mu.Unlock()
		time.Sleep(20 * time.Millisecond)
		mu.Lock()
		inFlight--
		mu.Unlock()
		if w.Name == "w07" || w.Name == "w09" {
			return History{}, errors.New("read failed")
		}
		return History{From: from, To: to}, nil
	})
	scope := Scope{Namespace: "shop", Window: 14 * 24 * time.Hour, Now: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), Location: time.UTC}
	_, err := Run(context.Background(), NewSource(ws, slow), scope)
	if err == nil || !strings.HasPrefix(err.Error(), "deployment/w07:") {
		t.Fatalf("the first failing workload in order: %v", err)
	}
	if most < 2 || most > historyParallel {
		t.Fatalf("at most %d reads at once, more than one: %d", historyParallel, most)
	}
	ok := readerFunc(func(ctx context.Context, w Workload, from, to time.Time) (History, error) {
		return History{From: from, To: to}, nil
	})
	rep, err := Run(context.Background(), NewSource(ws, ok), scope)
	if err != nil || len(rep.Workloads) != 12 {
		t.Fatalf("%v %d", err, len(rep.Workloads))
	}
	for i, w := range rep.Workloads {
		if w.Workload.Name != fmt.Sprintf("w%02d", i) {
			t.Fatalf("order: %d is %s", i, w.Workload.Name)
		}
	}
	none, err := Run(context.Background(), NewSource(ws, nil), scope)
	if err != nil || none.Usage != "none" || len(none.Workloads) != 12 {
		t.Fatalf("no history: %v %s %d", err, none.Usage, len(none.Workloads))
	}
}
