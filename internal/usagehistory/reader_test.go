package usagehistory

import (
	"context"
	"math"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/observability/prometheus"
	"github.com/luiscorreiaOps/K8G/internal/sre/rightsize"
)

var end = time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)

func reader(t *testing.T, f *fakeProm, timeout time.Duration) *Reader {
	t.Helper()
	srv := f.serve(t)
	c, err := prometheus.New(srv.URL, timeout)
	if err != nil {
		t.Fatal(err)
	}
	r, err := New(c, DefaultNames())
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func web() rightsize.Workload {
	cpu, mem := 1.0, float64(1<<30)
	return rightsize.Workload{Kind: rightsize.KindDeployment, Namespace: "shop", Name: "web", Containers: []rightsize.ContainerSpec{{Name: "app", Requests: rightsize.Resources{CPU: &cpu, Memory: &mem}}}}
}

func steady(metric, pod, container string, t time.Time) (string, bool) {
	secs := float64(t.Unix() - end.Add(-14*24*time.Hour).Unix())
	switch metric {
	case "cpu_usage":
		return "0.2", true
	case "working_set":
		return strconv.Itoa(200 << 20), true
	case "throttled":
		return strconv.FormatFloat(secs/10*0.02, 'f', 3, 64), true
	case "cfs_periods":
		return strconv.FormatFloat(secs/10, 'f', 3, 64), true
	case "restarts":
		return "0", true
	}
	return "", false
}

func TestHistoryEndToEnd(t *testing.T) {
	f := &fakeProm{pods: []string{"web-6d4cf56db6-x7b2q", "web-6d4cf56db6-k9z4m"}, containers: []string{"app"}, value: steady,
		instant: func(q string) string {
			switch {
			case strings.Contains(q, "resource_limits"):
				return `{"status":"success","data":{"resultType":"vector","result":[{"metric":{"container":"app","resource":"cpu"},"value":[0,"2"]}]}}`
			case strings.Contains(q, "horizontalpodautoscaler_info"):
				return `{"status":"success","data":{"resultType":"vector","result":[{"metric":{"horizontalpodautoscaler":"web"},"value":[0,"1"]}]}}`
			case strings.Contains(q, "spec_min_replicas"):
				return `{"status":"success","data":{"resultType":"vector","result":[{"metric":{},"value":[0,"2"]}]}}`
			case strings.Contains(q, "spec_max_replicas"):
				return `{"status":"success","data":{"resultType":"vector","result":[{"metric":{},"value":[0,"6"]}]}}`
			case strings.Contains(q, "spec_target_metric"):
				return `{"status":"success","data":{"resultType":"vector","result":[{"metric":{"metric_name":"cpu"},"value":[0,"75"]}]}}`
			}
			return ""
		}}
	r := reader(t, f, 5*time.Second)
	src := rightsize.NewSource([]rightsize.Workload{web()}, r)
	rep, err := rightsize.Run(context.Background(), src, rightsize.Scope{Namespace: "shop", Kind: "deployment", Name: "web", Window: 14 * 24 * time.Hour, Now: end})
	if err != nil {
		t.Fatal(err)
	}
	w := rep.Workloads[0]
	c := w.Containers[0]
	if c.Status != rightsize.StatusOK || c.Coverage.Pods != 2 || c.Coverage.Ratio != 1 {
		t.Fatalf("container %+v", c.Coverage)
	}
	if c.Current.CPULimit == nil || c.Current.CPULimit.Text != "2" || c.CPU.ThrottledRatio == nil || math.Abs(*c.CPU.ThrottledRatio-0.02) > 1e-6 {
		t.Fatalf("limit or throttling %+v %+v", c.Current, c.CPU)
	}
	if w.HPA == nil || w.HPA.Name != "web" || w.HPA.MaxReplicas != 6 || *w.HPA.TargetCPUUtilization != 75 {
		t.Fatalf("hpa %+v", w.HPA)
	}
	if *w.Replicas.ObservedMax != 2 {
		t.Fatalf("replicas %+v", w.Replicas)
	}
	// Every query: only validated names, the namespace and the pod
	// pattern quoted; long windows in chunks of at most chunkPoints.
	for _, q := range f.queries {
		if !strings.Contains(q, `namespace="shop"`) {
			t.Fatalf("query without the namespace: %s", q)
		}
	}
	// Six range metrics, each read as a one-day piece that measures two
	// series per step and then the other 13 days at once; two spec and
	// four HPA instant queries.
	if n := len(f.queries); n != 6*2+2+4 {
		t.Fatalf("%d queries for 14 days in chunks", n)
	}
}

func TestPodPattern(t *testing.T) {
	pat, err := PodPattern(rightsize.KindDeployment, "web.v2")
	if err != nil {
		t.Fatal(err)
	}
	re := regexp.MustCompile("^(?:" + pat + ")$")
	for name, want := range map[string]bool{
		"web.v2-6d4cf56db6-x7b2q": true, "web.v2-5f7b9c-k9z4m": true,
		"webxv2-6d4cf56db6-x7b2q": false, "web.v2-api-x7b2q": false,
		"web.v2-6d4cf56db6-x7b2q-extra": false, "web.v2-x7b2q": false,
	} {
		if re.MatchString(name) != want {
			t.Errorf("%s: match %t", name, !want)
		}
	}
	if pat, _ := PodPattern(rightsize.KindStatefulSet, "db"); !regexp.MustCompile("^(?:" + pat + ")$").MatchString("db-12") {
		t.Error("statefulset ordinal")
	}
	for _, bad := range []string{`web"}`, "web|.*", "Web", strings.Repeat("a", 300), ""} {
		if _, err := PodPattern(rightsize.KindDeployment, bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	if _, err := PodPattern("CronJob", "web"); err == nil {
		t.Error("kind accepted")
	}
}

func TestNamesOverride(t *testing.T) {
	n, err := DefaultNames().Override(map[string]string{"cpuUsage": "my_cpu_seconds_total"}, map[string]string{"pod": "pod_name"})
	if err != nil || n.Metrics.CPUUsage != "my_cpu_seconds_total" || n.Labels.Pod != "pod_name" {
		t.Fatalf("%v %+v", err, n)
	}
	for _, bad := range []map[string]string{{"cpuUsage": `x{a="b"}`}, {"cpuUsage": "rate(x[5m])"}, {"nope": "x"}, {"cpuUsage": ""}} {
		if _, err := DefaultNames().Override(bad, nil); err == nil {
			t.Errorf("%v accepted", bad)
		}
	}
	if _, err := DefaultNames().Override(nil, map[string]string{"pod": "__name__"}); err == nil {
		t.Error("reserved label accepted")
	}
}

func TestStep(t *testing.T) {
	for _, c := range []struct {
		window time.Duration
		want   time.Duration
	}{{24 * time.Hour, 5 * time.Minute}, {14 * 24 * time.Hour, 5 * time.Minute}, {90 * 24 * time.Hour, 13 * time.Minute}} {
		if got := Step(c.window); got != c.want {
			t.Errorf("Step(%s) = %s, want %s", c.window, got, c.want)
		}
	}
}
