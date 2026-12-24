package cli

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"testing"
)

// fakeUsage serves the same CPU and memory for every pod of every range
// query, and no instant data.
func fakeUsage(t *testing.T) *httptest.Server {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if r.URL.Path == "/api/v1/query" {
			fmt.Fprint(w, `{"status":"success","data":{"resultType":"vector","result":[]}}`)
			return
		}
		start, _ := strconv.ParseInt(q.Get("start"), 10, 64)
		end, _ := strconv.ParseInt(q.Get("end"), 10, 64)
		step, _ := strconv.ParseInt(q.Get("step"), 10, 64)
		value := ""
		switch {
		case strings.Contains(q.Get("query"), "cpu_usage"):
			value = "0.12"
		case strings.Contains(q.Get("query"), "working_set"):
			value = "100000000"
		}
		var pts []string
		for ts := start; value != "" && ts <= end; ts += step {
			pts = append(pts, fmt.Sprintf(`[%d,%q]`, ts, value))
		}
		result := ""
		if len(pts) > 0 {
			result = `{"metric":{"pod":"checkout-6d4cf56db6-x7b2q","container":"app"},"values":[` + strings.Join(pts, ",") + `]}`
		}
		fmt.Fprint(w, `{"status":"success","data":{"resultType":"matrix","result":[`+result+`]}}`)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestRightsizeCommand(t *testing.T) {
	t.Setenv("TZ", "")
	srv := fakeUsage(t)
	code, out, errOut := runK8G(t, "rightsize", "deployment/checkout", "-n", "demo", "--file", replayFile, "--prometheus-endpoint", srv.URL, "--since", "2d", "-o", "json")
	if code != 0 {
		t.Fatalf("%d %s", code, errOut)
	}
	var rep struct {
		Usage     string `json:"usage"`
		Applied   bool   `json:"applied"`
		Workloads []struct {
			Status     string `json:"status"`
			Containers []struct {
				Name            string `json:"name"`
				Recommendations []struct {
					Resource, Setting, Action string
					Recommended               *struct{ Text string } `json:"recommended"`
				} `json:"recommendations"`
				OOM struct{ Kills int } `json:"oom"`
			} `json:"containers"`
		} `json:"workloads"`
	}
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatal(err)
	}
	w := rep.Workloads[0]
	if rep.Usage != "prometheus" || rep.Applied || w.Status != "ok" || w.Containers[0].Name != "app" {
		t.Fatalf("report %+v", rep)
	}
	if r := w.Containers[0].Recommendations[0]; r.Resource != "cpu" || r.Recommended == nil || r.Recommended.Text != "140m" {
		t.Fatalf("cpu request %+v", r)
	}
	// The snapshot's OOMKilled pod is in the evidence when the history
	// has no OOM series.
	if w.Containers[0].OOM.Kills != 1 {
		t.Fatalf("oom %+v", w.Containers[0].OOM)
	}
	code, out, _ = runK8G(t, "rightsize", "deployment/checkout", "-n", "demo", "--file", replayFile, "--prometheus-endpoint", srv.URL, "--since", "2d", "--patch", "--color", "never")
	for _, want := range []string{"rightsize", "Deployment demo/checkout", "cpu request: 140m", "PATCH PREVIEW (NOT APPLIED)", "cpu: 140m", "confidence low"} {
		if code != 0 || !strings.Contains(out, want) {
			t.Fatalf("text lacks %q:\n%s", want, out)
		}
	}
}

func TestRightsizeWithoutPrometheusAndErrors(t *testing.T) {
	t.Setenv("TZ", "")
	code, out, _ := runK8G(t, "rightsize", "-n", "demo", "--file", replayFile, "--color", "never")
	if code != 0 || !strings.Contains(out, "no usage history") || !strings.Contains(out, "WORKLOADS BY WASTE") {
		t.Fatalf("%d %s", code, out)
	}
	for _, c := range []struct {
		args []string
		code int
	}{
		{[]string{"deployment/missing", "-n", "demo"}, 3},
		{[]string{"cronjob/x", "-n", "demo"}, 2},
		{[]string{"deployment/checkout", "-n", "demo", "--since", "6h"}, 2},
		{[]string{"deployment/checkout", "-n", "demo", "--since", "91d"}, 2},
		{[]string{"deployment/checkout", "-n", "demo", "-l", "a=b"}, 2},
		{[]string{"-n", "demo", "-l", "a in (b)"}, 2},
		{[]string{"-n", "demo", "--rank", "cost"}, 2},
		{[]string{"-n", "demo,shop"}, 2},
		{[]string{"-A"}, 2},
		{[]string{"-n", "demo", "--timezone", "Local"}, 2},
		{[]string{"-n", "demo", "--prometheus-header", "X-Scope-OrgID: a"}, 2},
		{[]string{"-n", "demo", "--prometheus-endpoint", "http://127.0.0.1:1"}, 1},
	} {
		args := append([]string{"rightsize", "--file", replayFile}, c.args...)
		if code, _, errOut := runK8G(t, args...); code != c.code {
			t.Errorf("%v: exit %d, want %d (%s)", c.args, code, c.code, errOut)
		}
	}
}

func TestRightsizeRefusesCredentialsOverPlainHTTP(t *testing.T) {
	dir := t.TempDir()
	file := dir + "/headers"
	if err := os.WriteFile(file, []byte("Authorization: Bearer x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, _, errOut := runK8G(t, "rightsize", "-n", "demo", "--file", replayFile, "--prometheus-endpoint", "http://prometheus.example.com:9090", "--prometheus-header-file", file)
	if code != 2 || !strings.Contains(errOut, "plain http") {
		t.Fatalf("%d %s", code, errOut)
	}
}

func TestAskWorkloadRightsize(t *testing.T) {
	t.Setenv("TZ", "")
	prom := fakeUsage(t)
	m := newLoopbackModel(t, "The CPU request follows the p95 [E1].")
	base := []string{"--file", replayFile, "--model-endpoint", m.srv.URL, "--model", "fake-model"}
	code, out, errOut := runK8G(t, append([]string{"ask", "workload/rightsize", "demo/deployment/checkout", "--prometheus-endpoint", prom.URL}, base...)...)
	if code != 0 {
		t.Fatalf("%d %s", code, errOut)
	}
	if !strings.Contains(out, "workload/rightsize") {
		t.Fatalf("output: %s", out)
	}
	reqs := m.requests()
	if len(reqs) != 1 || !strings.Contains(reqs[0], "140m") || !strings.Contains(reqs[0], "K8G-DATA") {
		t.Fatalf("request: %v", reqs)
	}
	code, _, errOut = runK8G(t, append([]string{"ask", "workload/rightsize", "demo/deployment/checkout"}, base...)...)
	if code != 2 || !strings.Contains(errOut, "--prometheus-endpoint") {
		t.Fatalf("without Prometheus: %d %s", code, errOut)
	}
	if len(m.requests()) != 1 {
		t.Fatal("a refused question must send nothing")
	}
}
