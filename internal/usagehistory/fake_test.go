package usagehistory

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeProm serves canned series: value(metric, pod, container, t) for
// every step of a range query, for each pod of pods; instant queries
// answer from instant.
type fakeProm struct {
	pods       []string
	containers []string
	value      func(metric, pod, container string, t time.Time) (string, bool)
	instant    func(query string) string
	// raw, when set, answers every range query as is.
	raw   func(query string) string
	delay time.Duration

	mu      sync.Mutex
	queries []string
}

func (f *fakeProm) serve(t *testing.T) *httptest.Server {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("query")
		f.mu.Lock()
		f.queries = append(f.queries, q)
		f.mu.Unlock()
		if f.delay > 0 {
			select {
			case <-time.After(f.delay):
			case <-r.Context().Done():
				return
			}
		}
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/api/v1/query" {
			body := `{"status":"success","data":{"resultType":"vector","result":[]}}`
			if f.instant != nil {
				if b := f.instant(q); b != "" {
					body = b
				}
			}
			fmt.Fprint(w, body)
			return
		}
		if f.raw != nil {
			fmt.Fprint(w, f.raw(q))
			return
		}
		start, _ := strconv.ParseInt(r.URL.Query().Get("start"), 10, 64)
		end, _ := strconv.ParseInt(r.URL.Query().Get("end"), 10, 64)
		step, _ := strconv.ParseFloat(r.URL.Query().Get("step"), 64)
		metric := metricIn(q)
		type entry struct {
			Metric map[string]string `json:"metric"`
			Values [][]any           `json:"values"`
		}
		var result []entry
		for _, p := range f.pods {
			for _, c := range f.containers {
				e := entry{Metric: map[string]string{"pod": p, "container": c}}
				for ts := start; ts <= end; ts += int64(step) {
					if v, ok := f.value(metric, p, c, time.Unix(ts, 0).UTC()); ok {
						e.Values = append(e.Values, []any{ts, v})
					}
				}
				if len(e.Values) > 0 {
					result = append(result, e)
				}
			}
		}
		raw, _ := json.Marshal(map[string]any{"status": "success", "data": map[string]any{"resultType": "matrix", "result": result}})
		_, _ = w.Write(raw)
	}))
	t.Cleanup(srv.Close)
	return srv
}

// metricIn names the metric a generated query reads.
func metricIn(q string) string {
	for _, m := range []string{"cpu_usage", "working_set", "throttled", "cfs_periods", "restarts", "last_terminated"} {
		if strings.Contains(q, m) {
			return m
		}
	}
	return ""
}
