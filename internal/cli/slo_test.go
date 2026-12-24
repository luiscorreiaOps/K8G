package cli

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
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
