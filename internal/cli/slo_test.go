package cli

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/luiscorreiaOps/K8G/internal/sre"
)

func writeSRE(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "sre.yaml")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

const sreIncidents = `apiVersion: k8g.sre/v1alpha1
slos:
  - name: demo-incidents
    objective: 99.5
    window: 30d
    sli:
      incidents: {namespace: demo, watchedSince: "2026-01-01T00:00:00Z"}
slas:
  - name: demo-gold
    party: customer-a
    service: demo
    owner: team-demo
    period: month
    timezone: UTC
    availability:
      - slos: [demo-incidents]
        target: 99.0
    response:
      scope: {namespace: demo}
      clock: 24x7
      severities: {critical: sev1, warning: sev2}
      targets:
        sev1: {acknowledge: 15m}
        sev2: {acknowledge: 1h}
      target: 100
`

func TestSLOAndSLAFromCases(t *testing.T) {
	db, _ := casesDB(t)
	file := writeSRE(t, sreIncidents)
	out, stderr, code := runCLI(t, "slo", "status", "--sre-file", file, "--db", db, "-o", "json")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	var rep sre.SLOReport
	if err := json.Unmarshal([]byte(out), &rep); err != nil || rep.SchemaVersion != sre.SLOReportVersion || len(rep.SLOs) != 1 || rep.SLOs[0].Quality.Cases == 0 {
		t.Fatalf("%v %s", err, out)
	}
	out, stderr, code = runCLI(t, "sla", "report", "demo-gold", "--sre-file", file, "--db", db, "-o", "markdown")
	if code != 0 || !strings.Contains(out, "# SLA compliance report") || !strings.Contains(out, "customer-a") {
		t.Fatalf("exit %d: %s %s", code, stderr, out)
	}
	// Five pending acknowledgements: no breach yet, so check passes;
	// once their hour is past they breach and check exits 6.
	if _, stderr, code = runCLI(t, "sla", "check", "--sre-file", file, "--db", db); code != 0 {
		t.Fatalf("check now: %d %s", code, stderr)
	}
	if _, _, code = runCLI(t, "sla", "check", "--sre-file", file, "--db", db, "--fail-on", "breached,unknown"); code != 6 {
		t.Fatalf("check with unknown: %d", code)
	}
}

func TestSREDeclarationConflicts(t *testing.T) {
	file := writeSRE(t, sreIncidents)
	cfg := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(cfg, []byte(`{"apiVersion":"k8g.io/v1alpha1","sre":{"slos":[{"name":"x","objective":99,"window":"7d","sli":{"incidents":{"namespace":"a","watchedSince":"2026-01-01T00:00:00Z"}}}]}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	_, stderr, code := runCLI(t, "slo", "list", "--config", cfg, "--sre-file", file)
	if code != 2 || !strings.Contains(stderr, "declared in both") {
		t.Fatalf("both: %d %s", code, stderr)
	}
	bad := writeSRE(t, strings.Replace(sreIncidents, "objective: 99.5", "objective: 100", 1))
	if _, stderr, code = runCLI(t, "slo", "validate", "--sre-file", bad); code != 2 || !strings.Contains(stderr, "no error budget") {
		t.Fatalf("100%%: %d %s", code, stderr)
	}
	loose := filepath.Join(t.TempDir(), "loose.yaml")
	if err := os.WriteFile(loose, []byte(sreIncidents), 0o666); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(loose, 0o666)
	if _, stderr, code = runCLI(t, "slo", "list", "--sre-file", loose); code != 2 || !strings.Contains(stderr, "writable") {
		t.Fatalf("group-writable file: %d %s", code, stderr)
	}
}

func TestSLOPrometheusRules(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte(`{"status":"success","data":{"resultType":"matrix","result":[]}}`))
	}))
	defer srv.Close()
	decl := `apiVersion: k8g.sre/v1alpha1
prometheus: {url: "` + srv.URL + `"}
slos:
  - name: api
    objective: 99.9
    window: 7d
    sli:
      ratio: {bad: 'sum(increase(err[$window]))', total: 'sum(increase(all[$window]))'}
`
	file := writeSRE(t, decl)
	if _, stderr, code := runCLI(t, "slo", "status", "--sre-file", file, "--prometheus-url", "http://other:9090"); code != 2 || !strings.Contains(stderr, "conflicts") {
		t.Fatalf("url conflict: %d %s", code, stderr)
	}
	// An empty answer is no data, and check fails on it when asked to.
	out, stderr, code := runCLI(t, "slo", "check", "--sre-file", file, "--fail-on", "no-data", "-o", "json")
	if code != 6 || !strings.Contains(out, `"no-data"`) || hits.Load() == 0 {
		t.Fatalf("no data: %d %s %s", code, stderr, out)
	}
	// A credential header over plain http to a host that is not loopback
	// is refused before anything is sent.
	headers := filepath.Join(t.TempDir(), "h")
	if err := os.WriteFile(headers, []byte("Authorization: Bearer secret-value\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	remote := writeSRE(t, strings.Replace(decl, srv.URL, "http://prometheus.example:9090", 1))
	_, stderr, code = runCLI(t, "slo", "status", "--sre-file", remote, "--header-file", headers)
	if code != 2 || !strings.Contains(stderr, "plain http") || strings.Contains(stderr, "secret-value") {
		t.Fatalf("plaintext credential: %d %s", code, stderr)
	}
}

func TestAskSLOAndSLAQuestions(t *testing.T) {
	db, _ := casesDB(t)
	file := writeSRE(t, strings.Replace(sreIncidents, "party: customer-a", "party: acme-secret-party", 1))
	m := newLoopbackModel(t, "The budget burns slowly; nothing pages.")
	base := []string{"--sre-file", file, "--db", db, "--model-endpoint", m.srv.URL, "--model", "fake-model"}
	for _, args := range [][]string{{"ask", "slo/burn", "demo-incidents"}, {"ask", "sla/risk", "demo-gold", "--period", "current"}} {
		if code, _, errOut := runK8G(t, append(args, base...)...); code != 0 {
			t.Fatalf("%v: %d %s", args, code, errOut)
		}
	}
	reqs := m.requests()
	if len(reqs) != 2 || !strings.Contains(reqs[0], "burn rate over") || !strings.Contains(reqs[1], "party-1") {
		t.Fatalf("requests: %v", reqs)
	}
	for _, r := range reqs {
		if strings.Contains(r, "acme-secret-party") || strings.Contains(r, "team-demo") {
			t.Fatalf("the party or owner reached the model: %s", r)
		}
	}
	if code, _, errOut := runK8G(t, append([]string{"ask", "slo/burn", "nope"}, base...)...); code != 3 || len(m.requests()) != 2 {
		t.Fatalf("unknown SLO: %d %s", code, errOut)
	}
}

// A mistyped --db used to be created empty, so 'slo check' reported ok and
// 'sla check' met with no incidents read. It is refused instead, and no
// file is left behind.
func TestSLOAndSLAMissingDatabaseIsRefused(t *testing.T) {
	file := writeSRE(t, sreIncidents)
	typo := filepath.Join(t.TempDir(), "typo.db")
	for _, args := range [][]string{
		{"slo", "check", "--sre-file", file, "--db", typo, "--fail-on", "exhausted,page,no-data"},
		{"slo", "status", "--sre-file", file, "--db", typo},
		{"sla", "check", "--sre-file", file, "--db", typo},
		{"sla", "report", "demo-gold", "--sre-file", file, "--db", typo},
	} {
		out, stderr, code := runCLI(t, args...)
		if code != 2 || !strings.Contains(stderr, "does not exist") || strings.Contains(out, "met") {
			t.Fatalf("%v: exit %d, stdout %q, stderr %q", args, code, out, stderr)
		}
		if _, err := os.Stat(typo); !os.IsNotExist(err) {
			t.Fatalf("%v created %s: %v", args, typo, err)
		}
	}
}

// steadyPrometheus answers every range query with one series: 1000 for a
// total query, 1 otherwise.
func steadyPrometheus(t *testing.T) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		start, _ := strconv.ParseFloat(q.Get("start"), 64)
		end, _ := strconv.ParseFloat(q.Get("end"), 64)
		step, _ := strconv.ParseFloat(q.Get("step"), 64)
		v := "1"
		if strings.Contains(q.Get("query"), "all") {
			v = "1000"
		}
		var values []string
		for ts := start; ts <= end && step > 0; ts += step {
			values = append(values, fmt.Sprintf(`[%d,"%s"]`, int64(ts), v))
		}
		fmt.Fprintf(w, `{"status":"success","data":{"resultType":"matrix","result":[{"metric":{},"values":[%s]}]}}`, strings.Join(values, ","))
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

// A midnight cron on the 1st with --fail-on no-data exited 6 every month:
// the calendar-month window is empty until the first step ends.
func TestSLOCheckPeriodStartDoesNotFailNoData(t *testing.T) {
	file := writeSRE(t, `apiVersion: k8g.sre/v1alpha1
prometheus: {url: "`+steadyPrometheus(t)+`"}
slos:
  - name: api
    objective: 99.9
    window: calendar-month
    sli:
      ratio: {bad: 'sum(increase(err[$window]))', total: 'sum(increase(all[$window]))'}
`)
	out, stderr, code := runCLI(t, "slo", "check", "--sre-file", file, "--fail-on", "no-data", "--at", "2026-12-01T00:02:00Z", "-o", "json")
	if code != 0 || !strings.Contains(out, `"state": "period-start"`) {
		t.Fatalf("midnight on the 1st: exit %d %s %s", code, stderr, out)
	}
	if _, stderr, code = runCLI(t, "slo", "check", "--sre-file", file, "--fail-on", "no-data", "--at", "2026-12-01T06:00:00Z"); code != 0 {
		t.Fatalf("06:00 on the 1st: exit %d %s", code, stderr)
	}
}

// With a 1h step no page alert is ever evaluated, so 'check --fail-on page'
// passed forever and validate said nothing. Validate and status now warn,
// and check refuses the condition before reading Prometheus; a 15m step,
// which leaves page-6h, is a warning only.
func TestSLOStepThatCannotEvaluateAlerts(t *testing.T) {
	var hits atomic.Int32
	counting := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		http.Error(w, "unexpected read", http.StatusInternalServerError)
	}))
	defer counting.Close()
	url := steadyPrometheus(t)
	decl := func(step string) string {
		return writeSRE(t, `apiVersion: k8g.sre/v1alpha1
prometheus: {url: "`+url+`"}
slos:
  - name: api
    objective: 99
    window: 30d
    sli:
      ratio: {bad: 'sum(increase(err[$window]))', total: 'sum(increase(all[$window]))', step: `+step+`}
`)
	}
	hourly := decl("1h")
	out, stderr, code := runCLI(t, "slo", "validate", "--sre-file", hourly)
	if code != 0 || !strings.Contains(out, "page-1h (1h and 5m), page-6h (6h and 30m)") || !strings.Contains(out, "never fire") {
		t.Fatalf("validate 1h: exit %d %s %s", code, out, stderr)
	}
	out, _, _ = runCLI(t, "slo", "validate", "--sre-file", hourly, "-o", "json")
	if !strings.Contains(out, `"warnings": [`) || !strings.Contains(out, "page-6h") {
		t.Fatalf("validate json: %s", out)
	}
	unread := writeSRE(t, strings.Replace(mustRead(t, hourly), url, counting.URL, 1))
	for _, policy := range []string{"page", "exhausted,page"} {
		_, stderr, code = runCLI(t, "slo", "check", "--sre-file", unread, "--fail-on", policy)
		if code != 2 || !strings.Contains(stderr, "--fail-on page can never match slo \"api\"") || hits.Load() != 0 {
			t.Fatalf("check --fail-on %s with 1h: exit %d %s (%d reads)", policy, code, stderr, hits.Load())
		}
	}
	if _, stderr, code = runCLI(t, "slo", "check", "--sre-file", hourly, "--fail-on", "exhausted,ticket"); code != 0 {
		t.Fatalf("ticket with 1h: exit %d %s", code, stderr)
	}
	out, stderr, code = runCLI(t, "slo", "status", "api", "--sre-file", hourly, "-o", "json")
	if code != 0 || strings.Count(out, `"state": "unevaluable"`) != 2 {
		t.Fatalf("status json 1h: exit %d %s %s", code, stderr, out)
	}
	quarter := decl("15m")
	out, stderr, code = runCLI(t, "slo", "check", "--sre-file", quarter, "--fail-on", "page")
	if code != 0 || !strings.Contains(out, "cannot evaluate page-1h") {
		t.Fatalf("check --fail-on page with 15m: exit %d %s %s", code, out, stderr)
	}
	if out, _, _ = runCLI(t, "slo", "status", "--sre-file", decl("5m")); strings.Contains(out, "Warnings") {
		t.Fatalf("5m warned: %s", out)
	}
}

func mustRead(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// sla validate names itself in its title, not slo validate.
func TestSLAValidateNamesItself(t *testing.T) {
	file := filepath.Join(t.TempDir(), "sre.yaml")
	if err := os.WriteFile(file, []byte("apiVersion: k8g.sre/v1alpha1\nslos:\n  - name: a\n    objective: 99\n    window: 30d\n    sli:\n      incidents:\n        namespace: demo\n        watchedSince: \"2026-01-01T00:00:00Z\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, c := range []string{"slo", "sla"} {
		out, stderr, code := runCLI(t, c, "validate", "--sre-file", file)
		if code != 0 || !strings.Contains(out, c+" validate") {
			t.Fatalf("%s validate: code %d\n%s\n%s", c, code, out, stderr)
		}
	}
}
