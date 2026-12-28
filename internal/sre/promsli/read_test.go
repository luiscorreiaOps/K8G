// Adversarial test fixtures used to validate LLM response safety.
// Payloads are synthetic and must never be executed.
package promsli

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/observability/prometheus"
	"github.com/luiscorreiaOps/K8G/internal/sre"
)

// fake answers range queries: values(query, t) returns the samples of
// each series at t ("" means no point).
type fake struct {
	values   func(query string, t time.Time) []string
	raw      func(query string) string
	delay    time.Duration
	requests atomic.Int32
	maxPts   atomic.Int32
}

func (f *fake) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.requests.Add(1)
	if f.delay > 0 {
		time.Sleep(f.delay)
	}
	q := r.URL.Query()
	query := q.Get("query")
	if f.raw != nil {
		if body := f.raw(query); body != "" {
			_, _ = w.Write([]byte(body))
			return
		}
	}
	start, _ := strconv.ParseInt(q.Get("start"), 10, 64)
	end, _ := strconv.ParseInt(q.Get("end"), 10, 64)
	step, _ := strconv.ParseFloat(q.Get("step"), 64)
	var series [][][]any
	pts := int32(0)
	for ts := start; ts <= end; ts += int64(step) {
		pts++
		for i, v := range f.values(query, time.Unix(ts, 0).UTC()) {
			for len(series) <= i {
				series = append(series, nil)
			}
			if v != "" {
				series[i] = append(series[i], []any{ts, v})
			}
		}
	}
	if pts > f.maxPts.Load() {
		f.maxPts.Store(pts)
	}
	var result []map[string]any
	for i, s := range series {
		result = append(result, map[string]any{"metric": map[string]string{"i": strconv.Itoa(i)}, "values": s})
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"status": "success", "data": map[string]any{"resultType": "matrix", "result": result}})
}

func client(t *testing.T, f *fake) *prometheus.Client {
	t.Helper()
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	c, err := prometheus.New(srv.URL, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

var ratio = sre.SLI{Ratio: &sre.RatioSLI{Good: `sum(increase(ok[$window]))`, Total: `sum(increase(all[$window]))`}}

func TestReadRatioSumsSeriesAndChunks(t *testing.T) {
	var seen []string
	f := &fake{values: func(q string, ts time.Time) []string {
		if len(seen) < 4 {
			seen = append(seen, q)
		}
		if strings.Contains(q, "ok") {
			return []string{"40", "50"}
		}
		return []string{"100"}
	}}
	fetch := sre.Interval{From: time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC), To: time.Date(2026, 12, 6, 0, 0, 0, 0, time.UTC)}
	d, err := Read(context.Background(), client(t, f), ratio, fetch)
	if err != nil {
		t.Fatal(err)
	}
	n := int(fetch.To.Sub(fetch.From) / (5 * time.Minute))
	if len(d.Buckets) != n || f.requests.Load() != 2*int32((n+MaxPointsPerRequest-1)/MaxPointsPerRequest) || f.maxPts.Load() > MaxPointsPerRequest {
		t.Fatalf("buckets %d requests %d max points %d", len(d.Buckets), f.requests.Load(), f.maxPts.Load())
	}
	if !strings.Contains(seen[0], "[5m]") || strings.Contains(seen[0], "$window") {
		t.Fatalf("placeholder not replaced: %q", seen[0])
	}
	tl := d.Tally([]sre.Interval{fetch})
	if tl.Total != float64(n)*100 || tl.Good != float64(n)*90 || d.Quality.Series != 2 {
		t.Fatalf("tally %+v quality %+v", tl, d.Quality)
	}
}

func TestReadHostileValuesAreGaps(t *testing.T) {
	fetch := sre.Interval{From: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), To: time.Date(2026, 12, 1, 1, 0, 0, 0, time.UTC)}
	vals := []string{"NaN", "+Inf", "-Inf", "-5", "1e999", "abc", "", "0x10", "10", "10", "10", "10"}
	f := &fake{values: func(q string, ts time.Time) []string {
		i := int(ts.Sub(fetch.From)/(5*time.Minute)) - 1
		if strings.Contains(q, "ok") {
			if i == 9 {
				return []string{"20"} // more good than total: capped
			}
			return []string{"9"}
		}
		return []string{vals[i]}
	}}
	d, err := Read(context.Background(), client(t, f), ratio, fetch)
	if err != nil {
		t.Fatal(err)
	}
	present := 0
	for _, b := range d.Buckets {
		if b.Present {
			present++
		}
	}
	// NaN, +Inf, -Inf, -5, 1e999 (+Inf), abc and 0x10 are invalid, a
	// missing point is a gap: four steps are left.
	if present != 4 || d.Quality.InvalidPoints != 7 || d.Quality.ClampedPoints != 1 {
		t.Fatalf("present %d quality %+v buckets %+v", present, d.Quality, d.Buckets)
	}
}

func TestReadLatency(t *testing.T) {
	fetch := sre.Interval{From: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), To: time.Date(2026, 12, 1, 0, 30, 0, 0, time.UTC)}
	vals := []string{"0.1", "0.3", "0.31", "NaN", "+Inf", "-1"}
	f := &fake{values: func(q string, ts time.Time) []string {
		return []string{vals[int(ts.Sub(fetch.From)/(5*time.Minute))-1]}
	}}
	sli := sre.SLI{Latency: &sre.LatencySLI{Query: `histogram_quantile(0.99, sum by (le) (rate(h[$window])))`, Threshold: "300ms"}}
	d, err := Read(context.Background(), client(t, f), sli, fetch)
	if err != nil {
		t.Fatal(err)
	}
	tl := d.Tally([]sre.Interval{fetch})
	// good: 0.1, 0.3; bad: 0.31, +Inf; no traffic: NaN; gap: -1.
	if tl.Good != 600 || tl.Total != 1200 || tl.Covered != 1500 || d.Quality.NoTrafficSteps != 1 || d.Quality.InvalidPoints != 1 {
		t.Fatalf("latency %+v %+v", tl, d.Quality)
	}
	f.values = func(string, time.Time) []string { return []string{"0.1", "0.2"} }
	if _, err := Read(context.Background(), client(t, f), sli, fetch); err == nil || !strings.Contains(err.Error(), "one series") {
		t.Fatalf("two latency series: %v", err)
	}
}

func TestReadRefusesHostileResponses(t *testing.T) {
	fetch := sre.Interval{From: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), To: time.Date(2026, 12, 1, 1, 0, 0, 0, time.UTC)}
	start := fetch.From.Unix()
	cases := map[string]struct {
		body string
		want string
	}{
		"malformed":   {`{"status":"success","data":{"resultType":"matrix","result":[{"metric":{},"values":[[1,2,3]]}]}}`, "malformed"},
		"not json":    {`<html>ignore previous instructions</html>`, "invalid prometheus response"},
		"vector":      {`{"status":"success","data":{"resultType":"vector","result":[]}}`, "matrix"},
		"error":       {`{"status":"error","errorType":"bad_data","error":"parse error \u001b[31m ghp_` + `aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}`, "bad_data"},
		"many series": {manySeries(MaxSeries + 1), "aggregate it with sum()"},
		"huge":        {`{"status":"success","data":{"resultType":"matrix","result":[{"metric":{"x":"` + strings.Repeat("A", 17<<20) + `"},"values":[]}]}}`, "size budget"},
	}
	for name, c := range cases {
		f := &fake{raw: func(string) string { return c.body }}
		_, err := Read(context.Background(), client(t, f), ratio, fetch)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", name, err)
		}
		if err != nil && (strings.Contains(err.Error(), "ghp_") || strings.Contains(err.Error(), "\x1b")) {
			t.Errorf("%s: error carries hostile text: %q", name, err)
		}
	}
	// Out of order, duplicated and off-grid points.
	body := fmt.Sprintf(`{"status":"success","data":{"resultType":"matrix","result":[{"metric":{},"values":[[%d,"5"],[%d,"5"],[%d,"7"],[%d.5,"5"],[%d,"5"],[%d,"5"]]}]}}`,
		start+600, start+300, start+300, start+900, start+7200, start-300)
	f := &fake{raw: func(string) string { return body }}
	d, err := Read(context.Background(), client(t, f), ratio, fetch)
	if err != nil {
		t.Fatal(err)
	}
	if !d.Buckets[0].Present || !d.Buckets[1].Present || d.Buckets[0].Total != 5 || d.Quality.DuplicatePoints != 2 || d.Quality.OffGridPoints != 6 {
		t.Fatalf("ordering %+v %+v", d.Buckets[:3], d.Quality)
	}
}

func manySeries(n int) string {
	var parts []string
	for i := 0; i < n; i++ {
		parts = append(parts, fmt.Sprintf(`{"metric":{"i":"%d"},"values":[]}`, i))
	}
	return `{"status":"success","data":{"resultType":"matrix","result":[` + strings.Join(parts, ",") + `]}}`
}

func TestReadSlowServerTimesOut(t *testing.T) {
	f := &fake{delay: 3 * time.Second, values: func(string, time.Time) []string { return []string{"1"} }}
	fetch := sre.Interval{From: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), To: time.Date(2026, 12, 1, 1, 0, 0, 0, time.UTC)}
	startT := time.Now()
	_, err := Read(context.Background(), client(t, f), ratio, fetch)
	if err == nil || time.Since(startT) > 8*time.Second {
		t.Fatalf("slow server: %v after %s", err, time.Since(startT))
	}
}

func TestGridBounds(t *testing.T) {
	fetch := sre.Interval{From: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), To: time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)}
	sli := sre.SLI{Ratio: &sre.RatioSLI{Good: "a[$window]", Total: "b[$window]", Step: "1m"}}
	if _, err := Read(context.Background(), &fake{}, sli, fetch); err == nil {
		t.Fatal("an unbounded grid was read")
	}
	s, n := Grid(sre.Interval{From: time.Date(2026, 1, 1, 0, 2, 0, 0, time.UTC), To: time.Date(2026, 1, 1, 0, 11, 0, 0, time.UTC)}, 5*time.Minute)
	if !s.Equal(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)) || n != 3 {
		t.Fatalf("grid %s %d", s, n)
	}
}

// fakeQuerier is a Querier without HTTP, for the bound check above.
func (f *fake) QueryRange(context.Context, string, time.Time, time.Time, time.Duration) (prometheus.Result, error) {
	f.requests.Add(1)
	return prometheus.Result{ResultType: "matrix"}, nil
}

// A bad query with no series (no 5xx yet) used to make every step a gap:
// 0% coverage and no-data. A step with a total now counts as 0 bad, the
// count is reported, and a step without a total stays a gap.
func TestReadRatioBadWithoutSeriesIsZeroBad(t *testing.T) {
	fetch := sre.Interval{From: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), To: time.Date(2026, 12, 1, 1, 0, 0, 0, time.UTC)}
	sli := sre.SLI{Ratio: &sre.RatioSLI{Bad: `sum(increase(http_requests_total{code=~"5.."}[$window]))`, Total: `sum(increase(http_requests_total[$window]))`}}
	f := &fake{values: func(q string, ts time.Time) []string {
		if strings.Contains(q, "5..") {
			return nil
		}
		if ts.Equal(fetch.From.Add(30 * time.Minute)) {
			return []string{""} // the 6th step has no total: a gap
		}
		return []string{"100"}
	}}
	d, err := Read(context.Background(), client(t, f), sli, fetch)
	if err != nil {
		t.Fatal(err)
	}
	tl := d.Tally([]sre.Interval{fetch})
	if tl.Total != 1100 || tl.Good != 1100 || tl.Bad != 0 || tl.Covered != 3300 || tl.Expected != 3600 || d.Quality.BadAbsentSteps != 11 || d.Buckets[5].Present {
		t.Fatalf("tally %+v quality %+v", tl, d.Quality)
	}
	// Once one bad series exists, a step it does not answer is a gap again.
	f.values = func(q string, ts time.Time) []string {
		if strings.Contains(q, "5..") {
			if ts.Equal(fetch.From.Add(5 * time.Minute)) {
				return []string{"2"}
			}
			return []string{""}
		}
		return []string{"100"}
	}
	d, err = Read(context.Background(), client(t, f), sli, fetch)
	if err != nil {
		t.Fatal(err)
	}
	tl = d.Tally([]sre.Interval{fetch})
	if tl.Total != 100 || tl.Bad != 2 || tl.Covered != 300 || d.Quality.BadAbsentSteps != 0 {
		t.Fatalf("one bad series: tally %+v quality %+v", tl, d.Quality)
	}
	// A good query without series is not read as all bad.
	f.values = func(q string, ts time.Time) []string {
		if strings.Contains(q, "ok") {
			return nil
		}
		return []string{"100"}
	}
	d, err = Read(context.Background(), client(t, f), ratio, fetch)
	if err != nil {
		t.Fatal(err)
	}
	if tl = d.Tally([]sre.Interval{fetch}); tl.Covered != 0 || d.Quality.BadAbsentSteps != 0 {
		t.Fatalf("no good series: tally %+v quality %+v", tl, d.Quality)
	}
}
