package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/incidentstore"
	"github.com/luiscorreiaOps/K8G/internal/store"
)

func TestDoctorChecksNotConfiguredByDefault(t *testing.T) {
	ctx := context.Background()
	for _, got := range []doctorCheck{
		checkModelEndpoint(ctx, nil, "", "", false, nil, ""),
		checkLoki(ctx, "", nil),
		checkPrometheus(ctx, "", nil),
		checkTempo(ctx, "", nil),
		checkGuardianWebhook(ctx, "", "", false, guardianStatusAuth{}),
		checkExecGateway(ctx, "", "", false),
		checkIncidentsDB(""),
		checkVault("", ""),
		checkAuditChain(""),
	} {
		if got.Status != doctorNotConfigured {
			t.Fatalf("%s: expected not_configured, got %s (%s)", got.Name, got.Status, got.Detail)
		}
	}
}

func TestDoctorModelEndpoint(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"choices":[{"message":{"content":"A"}}]}`)
	}))
	defer srv.Close()
	ctx := context.Background()

	if got := checkModelEndpoint(ctx, nil, srv.URL, "demo-model", false, nil, ""); got.Status != doctorOK {
		t.Fatalf("expected ok, got %s (%s)", got.Status, got.Detail)
	}
	if got := checkModelEndpoint(ctx, nil, srv.URL, "", false, nil, ""); got.Status != doctorFail {
		t.Fatalf("--model-endpoint without --model should fail, got %s", got.Status)
	}
	if got := checkModelEndpoint(ctx, nil, "http://127.0.0.1:1", "demo-model", false, nil, ""); got.Status != doctorFail {
		t.Fatalf("unreachable endpoint should fail, got %s", got.Status)
	}
}

// TestDoctorLoki fakes a Loki 3.x server, which rejects instant queries
// with a log stream selector: the check must still report a healthy Loki
// as ok, so it must not rely on an instant query.
func TestDoctorLoki(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/loki/api/v1/labels" {
			w.WriteHeader(http.StatusBadRequest)
			fmt.Fprint(w, "log queries are not supported as an instant query type")
			return
		}
		fmt.Fprint(w, `{"status":"success","data":["namespace"]}`)
	}))
	defer srv.Close()
	ctx := context.Background()

	if got := checkLoki(ctx, srv.URL, nil); got.Status != doctorOK {
		t.Fatalf("expected ok, got %s (%s)", got.Status, got.Detail)
	}
	if got := checkLoki(ctx, "http://127.0.0.1:1", nil); got.Status != doctorFail {
		t.Fatalf("unreachable endpoint should fail, got %s", got.Status)
	}
}

func TestDoctorPrometheus(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"status":"success","data":{"resultType":"scalar","result":[0,"1"]}}`)
	}))
	defer srv.Close()
	ctx := context.Background()

	if got := checkPrometheus(ctx, srv.URL, nil); got.Status != doctorOK {
		t.Fatalf("expected ok, got %s (%s)", got.Status, got.Detail)
	}
	if got := checkPrometheus(ctx, "http://127.0.0.1:1", nil); got.Status != doctorFail {
		t.Fatalf("unreachable endpoint should fail, got %s", got.Status)
	}
}

func TestDoctorTempo(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"traces":[]}`)
	}))
	defer srv.Close()
	ctx := context.Background()

	if got := checkTempo(ctx, srv.URL, nil); got.Status != doctorOK {
		t.Fatalf("expected ok, got %s (%s)", got.Status, got.Detail)
	}
	if got := checkTempo(ctx, "http://127.0.0.1:1", nil); got.Status != doctorFail {
		t.Fatalf("unreachable endpoint should fail, got %s", got.Status)
	}
}

func TestDoctorGuardianWebhook(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/status" {
			w.WriteHeader(404)
			return
		}
		fmt.Fprint(w, `{"mode":"enforce","policyVersion":"v1","ruleCount":3,"policyLoadFailing":false}`)
	}))
	defer srv.Close()
	ctx := context.Background()

	if got := checkGuardianWebhook(ctx, srv.URL, "", true, guardianStatusAuth{}); got.Status != doctorOK {
		t.Fatalf("expected ok, got %s (%s)", got.Status, got.Detail)
	}
	if got := checkGuardianWebhook(ctx, srv.URL, "", false, guardianStatusAuth{}); got.Status != doctorFail {
		t.Fatalf("without --ca or --insecure-skip-verify should fail, got %s", got.Status)
	}
	if !strings.Contains(checkGuardianWebhook(ctx, srv.URL, "", false, guardianStatusAuth{}).Detail, "insecure-skip-verify") {
		t.Fatal("expected detail to mention the required escape hatch")
	}
}

func TestDoctorGuardianWebhookPolicyLoadFailing(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"mode":"enforce","policyVersion":"v1","ruleCount":0,"policyLoadFailing":true}`)
	}))
	defer srv.Close()
	if got := checkGuardianWebhook(context.Background(), srv.URL, "", true, guardianStatusAuth{}); got.Status != doctorFail {
		t.Fatalf("policyLoadFailing should fail, got %s", got.Status)
	}
}

func TestDoctorExecGateway(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(401)
	}))
	defer srv.Close()
	ctx := context.Background()

	// A 401 still counts as reachable; the check sends no credentials.
	if got := checkExecGateway(ctx, srv.URL, "", true); got.Status != doctorOK {
		t.Fatalf("expected ok (reachable despite 401), got %s (%s)", got.Status, got.Detail)
	}
	if got := checkExecGateway(ctx, "https://127.0.0.1:1", "", true); got.Status != doctorFail {
		t.Fatalf("unreachable endpoint should fail, got %s", got.Status)
	}
}

func TestDoctorIncidentsDB(t *testing.T) {
	path := filepath.Join(t.TempDir(), "incidents.db")
	// doctor reports; it never creates the store or changes its mode.
	if got := checkIncidentsDB(path); got.Status != doctorWarn || !strings.Contains(got.Detail, "does not exist yet") {
		t.Fatalf("missing store: %+v", got)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("doctor created the store: %v", err)
	}
	s, err := incidentstore.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	s.Close()
	if got := checkIncidentsDB(path); got.Status != doctorOK || !strings.Contains(got.Detail, "schema-checked") {
		t.Fatalf("expected ok, got %s (%s)", got.Status, got.Detail)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if got := checkIncidentsDB(path); got.Status != doctorWarn || !strings.Contains(got.Fix, "chmod 600") {
		t.Fatalf("open store: %+v", got)
	}
	if st, _ := os.Stat(path); st.Mode().Perm() != 0o644 {
		t.Fatalf("doctor changed the mode to %04o", st.Mode().Perm())
	}
}

func TestDoctorVault(t *testing.T) {
	dir := t.TempDir()
	keyFile := filepath.Join(dir, "vault.key")
	if err := store.NewVaultKey(keyFile); err != nil {
		t.Fatal(err)
	}
	if got := checkVault(keyFile, ""); got.Status != doctorOK {
		t.Fatalf("expected ok, got %s (%s)", got.Status, got.Detail)
	}
	if got := checkVault(keyFile, dir); got.Status != doctorOK {
		t.Fatalf("expected ok verifying an empty vault dir, got %s (%s)", got.Status, got.Detail)
	}
	if got := checkVault(filepath.Join(dir, "missing.key"), ""); got.Status != doctorFail {
		t.Fatalf("missing key file should fail, got %s", got.Status)
	}
}

func TestDoctorAuditChain(t *testing.T) {
	policyPath := remediationAuthorityFixture(t)
	if got := checkAuditChain(policyPath); got.Status != doctorOK {
		t.Fatalf("expected ok, got %s (%s)", got.Status, got.Detail)
	}
	if got := checkAuditChain(filepath.Join(t.TempDir(), "missing.json")); got.Status != doctorFail {
		t.Fatalf("missing policy file should fail, got %s", got.Status)
	}
}

func TestDoctorCoverageDetailNamesGaps(t *testing.T) {
	got := coverageDetail("partial", []domain.Coverage{
		{Resource: "/v1, Resource=pods", Status: "complete"},
		{Resource: "rbac.authorization.k8s.io/v1, Resource=roles", Status: "unavailable", Reason: "access-denied"},
		{Resource: "/v1, Resource=events", Status: "partial", Reason: "object-budget-exhausted"},
	})
	want := "coverage=partial; incomplete: roles unavailable (access-denied), events partial (object-budget-exhausted)"
	if got != want {
		t.Fatalf("got  %q\nwant %q", got, want)
	}
	if got := coverageDetail("complete", nil); got != "coverage=complete" {
		t.Fatal(got)
	}
}

func TestDoctorIncidentsDBWarnsOnDeadLetters(t *testing.T) {
	path := filepath.Join(t.TempDir(), "incidents.db")
	s, err := incidentstore.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	now := time.Now().UTC()
	if err := s.EnqueueNotification(ctx, "webhook", "fp", "incident", []byte(`{}`), now); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.DrainOutbox(ctx, 1, now, func(string, string, []byte) error { return errors.New("down") }); err != nil {
		t.Fatal(err)
	}
	s.Close()
	got := checkIncidentsDB(path)
	if got.Status != doctorWarn || !strings.Contains(got.Detail, "0 pending, 1 dead-lettered") {
		t.Fatalf("%+v", got)
	}
}

func TestDoctorNotificationChecks(t *testing.T) {
	ctx := context.Background()
	if got := checkJira(ctx, "", "", "", ""); got.Status != doctorNotConfigured {
		t.Fatalf("%+v", got)
	}
	if got := checkJira(ctx, "https://jira.example.com", "", "", ""); got.Status != doctorFail {
		t.Fatalf("partial Jira flags: %+v", got)
	}
	if got := checkPagerDuty(""); got.Status != doctorNotConfigured {
		t.Fatalf("%+v", got)
	}
	key := filepath.Join(t.TempDir(), "pd")
	if err := os.WriteFile(key, []byte("k"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := checkPagerDuty(key); got.Status != doctorOK {
		t.Fatalf("%+v", got)
	}
	if err := os.Chmod(key, 0o644); err != nil {
		t.Fatal(err)
	}
	if got := checkPagerDuty(key); got.Status != doctorFail {
		t.Fatalf("world-readable key: %+v", got)
	}
	if got := checkVersions(nil, errors.New("offline")); got.Status != doctorWarn || !strings.Contains(got.Detail, "k8g ") {
		t.Fatalf("%+v", got)
	}
	if got := checkNetworkPolicyEnforcement(ctx, nil, errors.New("offline")); got.Status != doctorWarn {
		t.Fatalf("%+v", got)
	}
}

func TestDoctorFixesExplainEveryProblem(t *testing.T) {
	coverage := []domain.Coverage{
		{Resource: "/v1, Resource=nodes", Status: "unavailable", Reason: "access-denied"},
		{Resource: "/v1, Resource=events", Status: "partial", Reason: "object-budget-exhausted"},
		{Resource: "wgpolicyk8s.io/v1alpha2, Resource=policyreports", Status: "unavailable", Reason: "not-discovered"},
	}
	checks := withFixes([]doctorCheck{
		{Name: "cluster-connection", Status: doctorFail, Detail: "exec authentication requires --allow-exec-auth for a trusted kubeconfig"},
		{Name: "api-discovery", Status: doctorFail, Detail: "coverage=partial"},
		{Name: "prometheus", Status: doctorFail, Detail: "cannot query Prometheus: status 404"},
		{Name: "incidents-db", Status: doctorWarn, Detail: "1 dead-lettered"},
		{Name: "networkpolicy-enforcement", Status: doctorWarn, Detail: "not-enforced: kube-system/aws-node network policy agent is disabled"},
		{Name: "jira", Status: doctorFail, Detail: "jira project check failed: status 401"},
		{Name: "pagerduty", Status: doctorFail, Detail: "secret file must not be readable by group or others (chmod 600)"},
		{Name: "loki", Status: doctorOK, Detail: "reachable"},
	}, coverage)
	want := map[string]string{
		"cluster-connection":        "--allow-exec-auth",
		"api-discovery":             "nodes: grant list",
		"prometheus":                "missing or extra URL prefix",
		"incidents-db":              "k8g outbox retry",
		"networkpolicy-enforcement": "enableNetworkPolicy",
		"jira":                      "email:api-token",
		"pagerduty":                 "chmod 600",
	}
	for _, c := range checks {
		if c.Status == doctorOK {
			if c.Fix != "" {
				t.Fatalf("%s is ok but has a fix: %q", c.Name, c.Fix)
			}
			continue
		}
		if !strings.Contains(c.Fix, want[c.Name]) {
			t.Fatalf("%s fix %q does not mention %q", c.Name, c.Fix, want[c.Name])
		}
	}
	if fix := checks[1].Fix; !strings.Contains(fix, "events: the scope holds more objects") || !strings.Contains(fix, "policyreports: the API is not served") {
		t.Fatalf("coverage fix: %q", fix)
	}
	var out bytes.Buffer
	if err := renderDoctor(&out, checks, "table", doctorView{}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "Needs attention (7)") || !strings.Contains(out.String(), "      Fix: ") {
		t.Fatalf("summary missing:\n%s", out.String())
	}
	out.Reset()
	if err := renderDoctor(&out, []doctorCheck{{Name: "loki", Status: doctorOK}}, "table", doctorView{}); err != nil || !strings.Contains(out.String(), "Everything configured is working.") {
		t.Fatalf("%v\n%s", err, out.String())
	}
}

func TestDoctorReportsConnectionFailureInsteadOfAborting(t *testing.T) {
	output := "table"
	var out bytes.Buffer
	cmd := doctorCommand(&out, &output, func(context.Context) (domain.Bundle, error) {
		return domain.Bundle{}, errors.New("kubeconfig context not found")
	}, nil, nil)
	cmd.SilenceErrors, cmd.SilenceUsage = true, true
	cmd.SetArgs(nil)
	err := cmd.Execute()
	if err == nil {
		t.Fatal("a failed connection must fail the command")
	}
	text := out.String()
	for _, want := range []string{"cluster-connection", "fail", "kubectl config get-contexts", "Needs attention (1)", "-  api-discovery"} {
		if !strings.Contains(text, want) {
			t.Fatalf("output lacks %q:\n%s", want, text)
		}
	}
}

// The report groups checks by section, working ones first, lists what
// needs attention with failures before warnings, puts what was not
// configured last, and ends with a tally; JSON keeps the check order.
func TestDoctorReportLayout(t *testing.T) {
	checks := []doctorCheck{
		{Name: "loki", Status: doctorNotConfigured},
		{Name: "api-discovery", Status: doctorFail, Detail: "forbidden", Fix: "x"},
		{Name: "versions", Status: doctorOK},
		{Name: "prometheus", Status: doctorSkipped},
		{Name: "networkpolicy-enforcement", Status: doctorWarn, Fix: "y"},
		{Name: "cluster-connection", Status: doctorOK},
		{Name: "jira", Status: doctorFail, Fix: "z"},
		{Name: "something-new", Status: doctorOK},
	}
	var out bytes.Buffer
	if err := renderDoctor(&out, checks, "table", doctorView{Took: 1500 * time.Millisecond}); err != nil {
		t.Fatal(err)
	}
	text := out.String()
	order := []string{"[K8G] doctor", "-- Cluster", "+  versions", "+  cluster-connection", "x  api-discovery", "!  networkpolicy-enforcement",
		"-- Telemetry", "-  prometheus", "-- Notifications", "x  jira", "-- Other", "+  something-new",
		"-- Needs attention (3)", "1. x api-discovery  fail", "forbidden", "Fix: x", "2. x jira  fail", "3. ! networkpolicy-enforcement  warn",
		"-- Not configured (1)", "loki", "+ 3 ok   ! 1 warn   x 2 fail   - 1 skipped   o 1 not configured   * 8 checks in 1.5s"}
	at := 0
	for _, want := range order {
		i := strings.Index(text[at:], want)
		if i < 0 {
			t.Fatalf("%q missing or out of order:\n%s", want, text)
		}
		at += i + len(want)
	}
	if strings.Contains(text, "Everything configured is working.") {
		t.Fatal("failures and the all-clear line together")
	}
	out.Reset()
	if err := renderDoctor(&out, checks, "json", doctorView{}); err != nil {
		t.Fatal(err)
	}
	if strings.Index(out.String(), `"name": "loki"`) > strings.Index(out.String(), `"name": "versions"`) || checks[0].Name != "loki" {
		t.Fatal("JSON order or the caller's slice changed")
	}
}

// On a terminal long details are cut to the width in the list, and shown
// whole, wrapped, under "Needs attention".
func TestDoctorReportFitsTheTerminal(t *testing.T) {
	long := strings.Repeat("word ", 40)
	checks := []doctorCheck{{Name: "loki", Status: doctorWarn, Detail: long, Fix: long}, {Name: "versions", Status: doctorOK, Detail: long}}
	var out bytes.Buffer
	if err := renderDoctor(&out, checks, "table", doctorView{Width: 60}); err != nil {
		t.Fatal(err)
	}
	for _, l := range strings.Split(out.String(), "\n") {
		if n := len([]rune(l)); n > 60 {
			t.Fatalf("line of %d columns on a 60-column terminal: %q", n, l)
		}
	}
	attention := strings.Split(out.String(), "Needs attention")[1]
	if strings.Count(attention, "word") != 80 {
		t.Fatalf("attention must keep the detail and fix whole:\n%s", attention)
	}
}
