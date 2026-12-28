package usagehistory

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/observability/prometheus"
)

func TestNextChunkFollowsTheSeriesPerStep(t *testing.T) {
	for _, tc := range []struct {
		density float64
		want    int64
	}{
		{0, MaxPointsPerSeries}, {2, MaxPointsPerSeries}, {20, 5000}, {400, chunkPoints}, {5000, chunkPoints},
	} {
		if got := nextChunk(tc.density); got != tc.want {
			t.Errorf("density %v: %d steps, want %d", tc.density, got, tc.want)
		}
	}
}

// TestADenseWorkloadIsStillReadInSmallPieces pins the size guard: a
// workload with many pods keeps one-day pieces, and every step of every
// pod is still read once.
func TestADenseWorkloadIsStillReadInSmallPieces(t *testing.T) {
	var pods []string
	for i := 0; i < 400; i++ {
		pods = append(pods, fmt.Sprintf("web-6d4cf56db6-%05d", i))
	}
	f := &fakeProm{pods: pods, containers: []string{"app"}, value: steady}
	r := reader(t, f, 10*time.Second)
	from, to := end.Add(-3*24*time.Hour), end
	step := Step(to.Sub(from))
	got, _, err := r.rangeSeries(context.Background(), make(chan struct{}, 1), query{"cpu", "sum by (pod, container) (rate(container_cpu_usage_seconds_total{namespace=\"shop\"}[5m]))"}, from.Truncate(step), to, step)
	if err != nil {
		t.Fatal(err)
	}
	if n := len(f.queries); n < 3 {
		t.Fatalf("%d requests for 400 pods over 3 days, want one-day pieces", n)
	}
	want := int(to.Sub(from.Truncate(step))/step) + 1
	for k, pts := range got {
		if len(pts) != want {
			t.Fatalf("%v: %d points, want %d (a step lost or read twice between pieces)", k, len(pts), want)
		}
	}
}

// TestAnOversizedPieceIsReadAgainSmaller pins that a response over the
// client's size budget, after a piece grew, is retried in one-day pieces
// instead of failing the run.
func TestAnOversizedPieceIsReadAgainSmaller(t *testing.T) {
	var mu sync.Mutex
	var spans []int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start, _ := strconv.ParseInt(r.URL.Query().Get("start"), 10, 64)
		stop, _ := strconv.ParseInt(r.URL.Query().Get("end"), 10, 64)
		step, _ := strconv.ParseFloat(r.URL.Query().Get("step"), 64)
		n := (stop-start)/int64(step) + 1
		mu.Lock()
		spans = append(spans, n)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if n > chunkPoints {
			_, _ = w.Write([]byte(`{"status":"success","data":{"resultType":"matrix","result":[{"metric":{"pod":"web-6d4cf56db6-x7b2q","container":"app"},"values":[` + strings.Repeat(`[1,"1"],`, 3<<20) + `[1,"1"]]}]}}`))
			return
		}
		var vals []string
		for ts := start; ts <= stop; ts += int64(step) {
			vals = append(vals, `[`+strconv.FormatInt(ts, 10)+`,"1"]`)
		}
		_, _ = w.Write([]byte(`{"status":"success","data":{"resultType":"matrix","result":[{"metric":{"pod":"web-6d4cf56db6-x7b2q","container":"app"},"values":[` + strings.Join(vals, ",") + `]}]}}`))
	}))
	defer srv.Close()
	c, err := prometheus.New(srv.URL, 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	r := &Reader{Client: c, Names: DefaultNames()}
	from, to := end.Add(-3*24*time.Hour), end
	step := Step(to.Sub(from))
	got, _, err := r.rangeSeries(context.Background(), make(chan struct{}, 1), query{"cpu", "x"}, from.Truncate(step), to, step)
	if err != nil {
		t.Fatalf("an oversized piece failed the read: %v", err)
	}
	for _, pts := range got {
		if want := int(to.Sub(from.Truncate(step))/step) + 1; len(pts) != want {
			t.Fatalf("%d points, want %d", len(pts), want)
		}
	}
	if len(spans) < 4 || spans[1] <= chunkPoints {
		t.Fatalf("piece sizes %v: want a grown piece refused, then one-day pieces", spans)
	}
	// After the refusal every piece stays one day: growing again would
	// download another oversized response for each piece.
	for _, n := range spans[2:] {
		if n > chunkPoints {
			t.Fatalf("piece sizes %v: a piece grew again after a refusal", spans)
		}
	}
}
