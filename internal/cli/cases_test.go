package cli

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/incidentstore"
	"github.com/luiscorreiaOps/K8G/internal/sre"
)

// casesDB returns a database holding the replay fixture's incidents (each
// with its detected case event) and the ID of one of them.
func casesDB(t *testing.T) (db, id string) {
	t.Helper()
	db = filepath.Join(t.TempDir(), "cases.db")
	if _, stderr, code := runCLI(t, "incidents", "--file", replayFixture, "--db", db, "-o", "json"); code != 0 {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	out, stderr, code := runCLI(t, "cases", "list", "--db", db, "-o", "json")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	var list struct {
		Cases []sre.Case `json:"cases"`
	}
	if err := json.Unmarshal([]byte(out), &list); err != nil || len(list.Cases) == 0 {
		t.Fatalf("%v %s", err, out)
	}
	for _, c := range list.Cases {
		if c.Status != sre.StatusOpen || len(c.Episodes) != 1 || c.Episodes[0].StartedBy != sre.KindDetected || c.Observed == nil || c.Observed.Lifecycle != "open" {
			t.Fatalf("a recorded incident starts an open case: %+v", c)
		}
	}
	return db, list.Cases[0].IncidentID
}

func TestCasesWorkflow(t *testing.T) {
	t.Setenv("K8G_ACTOR", "")
	db, id := casesDB(t)
	steps := []struct {
		args     []string
		code     int
		contains string
	}{
		{[]string{"ack", "--actor", "alice"}, 0, "open → acknowledged, by alice"},
		{[]string{"ack", "--actor", "alice"}, 4, "allowed now: mitigate, resolve, assign, note"},
		{[]string{"mitigate", "--actor", "bob", "--note", "scaled up"}, 0, "acknowledged → mitigated, by bob"},
		{[]string{"resolve", "--actor", "bob"}, 2, "requires --note"},
		{[]string{"resolve", "--actor", "bob", "--note", "fixed"}, 4, "--still-observed"},
		{[]string{"resolve", "--actor", "bob", "--note", "fixed", "--still-observed"}, 0, "mitigated → resolved"},
		{[]string{"assign", "--actor", "bob", "--owner", "team:payments"}, 0, "to team:payments (status resolved, unchanged)"},
		{[]string{"assign", "--actor", "bob", "--owner", "k8g"}, 2, "reserved"},
		{[]string{"note", "--actor", "carol", "--text", "postmortem friday"}, 0, "Noted on case"},
		{[]string{"note", "--actor", "carol"}, 2, "requires --text"},
		{[]string{"mitigate", "--actor", "carol"}, 4, "allowed now: reopen, assign, note"},
		{[]string{"reopen", "--actor", "carol", "--note", "back again"}, 0, "resolved → open"},
		{[]string{"ack", "--actor", "system:lifecycle"}, 2, "reserved"},
	}
	for _, st := range steps {
		args := append([]string{"cases", st.args[0], "--db", db, "--id", id}, st.args[1:]...)
		out, stderr, code := runCLI(t, args...)
		if code != st.code || !strings.Contains(out+stderr, st.contains) {
			t.Fatalf("%v: exit %d (want %d)\n%s%s", st.args, code, st.code, out, stderr)
		}
	}
	out, _, code := runCLI(t, "cases", "show", "--db", db, "--id", id, "-o", "json")
	if code != 0 {
		t.Fatal(out)
	}
	var c sre.Case
	if err := json.Unmarshal([]byte(out), &c); err != nil {
		t.Fatal(err)
	}
	if c.SchemaVersion != sre.CaseSchemaVersion || c.Status != sre.StatusOpen || c.Owner != "team:payments" || len(c.Episodes) != 2 || len(c.Timeline) != 7 {
		t.Fatalf("%+v", c)
	}
	ep := c.Episodes[0]
	if ep.Times.AcknowledgeSeconds == nil || ep.Times.MitigateSeconds == nil || ep.Times.ResolveSeconds == nil || !ep.StillObserved {
		t.Fatalf("episode %+v", ep)
	}
	for _, e := range c.Timeline[1:] {
		if e.Origin != sre.OriginHuman || e.RecordedBy == "" || e.RecordedBy == e.Actor {
			t.Fatalf("human event %+v", e)
		}
	}
	text, _, _ := runCLI(t, "cases", "show", "--db", db, "--id", id)
	for _, want := range []string{"cases show", "Episode 1", "Episode 2", "reopened by a person", "Timeline", "postmortem friday", "Allowed now: ack, mitigate, resolve, assign, note"} {
		if !strings.Contains(text, want) {
			t.Errorf("show lacks %q:\n%s", want, text)
		}
	}
	list, _, _ := runCLI(t, "cases", "list", "--db", db, "--owner", "team:payments")
	if !strings.Contains(list, "1 case") || !strings.Contains(list, id) {
		t.Fatalf("list by owner:\n%s", list)
	}
	if list, _, _ := runCLI(t, "cases", "list", "--db", db, "--status", "RESOLVED"); !strings.Contains(list, "No cases match") {
		t.Fatalf("status filter:\n%s", list)
	}
	if _, stderr, code := runCLI(t, "cases", "list", "--db", db, "--status", "closed"); code != 2 || !strings.Contains(stderr, "--status") {
		t.Fatalf("bad status: %d %s", code, stderr)
	}
	verify, _, code := runCLI(t, "cases", "verify", "--db", db)
	if code != 0 || !strings.Contains(verify, "verified") {
		t.Fatalf("verify %d\n%s", code, verify)
	}
}

func TestCasesRefuseBadInput(t *testing.T) {
	db, _ := casesDB(t)
	for _, tc := range []struct {
		args []string
		code int
	}{
		{[]string{"cases", "show", "--db", db}, 2},
		{[]string{"cases", "show", "--id", "abc"}, 2},
		{[]string{"cases", "show", "--db", db, "--id", "abc' OR 1=1 --"}, 2},
		{[]string{"cases", "show", "--db", db, "--id", strings.Repeat("a", 200)}, 2},
		{[]string{"cases", "show", "--db", db, "--id", "unknown-id"}, 3},
		{[]string{"cases", "ack", "--db", db, "--id", "unknown-id", "--actor", "alice"}, 3},
		{[]string{"cases", "ack", "--db", db, "--id", "unknown-id", "--actor", "al ice"}, 2},
		{[]string{"cases", "list", "--db", db, "--limit", "0"}, 2},
		{[]string{"cases", "metrics", "--db", db, "--since", "yesterday"}, 2},
	} {
		if _, stderr, code := runCLI(t, tc.args...); code != tc.code {
			t.Errorf("%v: exit %d, want %d (%s)", tc.args, code, tc.code, stderr)
		}
	}
}

func TestCasesMetricsAndReport(t *testing.T) {
	db, id := casesDB(t)
	if _, stderr, code := runCLI(t, "cases", "ack", "--db", db, "--id", id, "--actor", "alice"); code != 0 {
		t.Fatal(stderr)
	}
	out, _, code := runCLI(t, "cases", "metrics", "--db", db, "--since", "", "-o", "json")
	if code != 0 {
		t.Fatal(out)
	}
	var m sre.Metrics
	if err := json.Unmarshal([]byte(out), &m); err != nil {
		t.Fatal(err)
	}
	if m.SchemaVersion != sre.MetricsSchemaVersion || m.Episodes == 0 || len(m.Metrics) != len(sre.MetricOrder) || len(m.Limits) == 0 {
		t.Fatalf("%+v", m)
	}
	if m.Metrics[1].Metric != sre.MTTA || m.Metrics[1].N != 1 {
		t.Fatalf("MTTA %+v", m.Metrics[1])
	}
	text, _, _ := runCLI(t, "cases", "metrics", "--db", db, "--since", "")
	for _, want := range []string{"Response times", "MTTA", "Definitions", "Limits", "from earliest evidence"} {
		if !strings.Contains(text, want) {
			t.Errorf("metrics lack %q:\n%s", want, text)
		}
	}
	// The default window is the last 30 days; the fixture's incidents were
	// recorded now, so they are in it.
	if text, _, _ := runCLI(t, "cases", "metrics", "--db", db); strings.Contains(text, " 0 episodes") {
		t.Fatalf("default window:\n%s", text)
	}
	report, _, code := runCLI(t, "incidents", "report", "--db", db, "--id", id)
	if code != 0 || !strings.Contains(report, "Case response") || !strings.Contains(report, "acknowledged by alice") {
		t.Fatalf("report %d\n%s", code, report)
	}
}

func TestCasesVerifyFailsOnATamperedLog(t *testing.T) {
	db, id := casesDB(t)
	if _, _, code := runCLI(t, "cases", "note", "--db", db, "--id", id, "--actor", "alice", "--text", "first"); code != 0 {
		t.Fatal("note")
	}
	execSQL(t, db, `DROP TRIGGER incident_case_events_no_update`)
	execSQL(t, db, `UPDATE incident_case_events SET note = 'rewritten' WHERE kind = 'noted'`)
	out, stderr, code := runCLI(t, "cases", "verify", "--db", db)
	if code != 1 || !strings.Contains(out, "broken") || !strings.Contains(out, "edited") || !strings.Contains(stderr, "does not verify") {
		t.Fatalf("exit %d\n%s%s", code, out, stderr)
	}
}

// The case commands never need a cluster: they run with no kubeconfig.
func TestCasesNeedNoCluster(t *testing.T) {
	t.Setenv("KUBECONFIG", filepath.Join(t.TempDir(), "missing"))
	db, id := casesDB(t)
	if _, stderr, code := runCLI(t, "cases", "mitigate", "--db", db, "--id", id, "--actor", "alice"); code != 0 {
		t.Fatal(stderr)
	}
	store, err := incidentstore.Open(db)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	c, err := sre.LoadCase(t.Context(), store, id)
	if err != nil || c.Status != sre.StatusMitigated || time.Since(c.Timeline[len(c.Timeline)-1].At) > time.Minute {
		t.Fatalf("%+v %v", c, err)
	}
}

// A list cut by --limit says how many cases match and how to see more,
// in text and in JSON, instead of reading as the whole list.
func TestCasesListSaysWhenLimitCutsIt(t *testing.T) {
	db, _ := casesDB(t)
	out, _, code := runCLI(t, "cases", "list", "--db", db, "--limit", "2")
	if code != 0 || !strings.Contains(out, "2 of 5 cases") || !strings.Contains(out, "--limit shows up to") {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	out, _, _ = runCLI(t, "cases", "list", "--db", db, "--limit", "2", "-o", "json")
	var list struct {
		Cases    []sre.Case `json:"cases"`
		Matching int        `json:"matching"`
	}
	if err := json.Unmarshal([]byte(out), &list); err != nil || len(list.Cases) != 2 || list.Matching != 5 {
		t.Fatalf("%v %s", err, out)
	}
	out, _, _ = runCLI(t, "cases", "list", "--db", db)
	if strings.Contains(out, "of 5 cases") || strings.Contains(out, "--limit shows") || !strings.Contains(out, "5 cases") {
		t.Fatalf("an uncut list names no limit:\n%s", out)
	}
}

// --namespace takes a list: the episodes of a,b are those of a and of b,
// as the console's SRE screen counts its namespaces in one command.
func TestCasesMetricsOfSeveralNamespaces(t *testing.T) {
	db, _ := casesDB(t)
	episodes := func(ns string) int {
		t.Helper()
		out, stderr, code := runCLI(t, "cases", "metrics", "--db", db, "--since", "", "--namespace", ns, "-o", "json")
		if code != 0 {
			t.Fatalf("%s: %d %s", ns, code, stderr)
		}
		var m sre.Metrics
		if err := json.Unmarshal([]byte(out), &m); err != nil {
			t.Fatal(err)
		}
		return m.Episodes
	}
	list, _, _ := runCLI(t, "cases", "list", "--db", db, "-o", "json")
	var got struct {
		Cases []struct {
			Namespace string `json:"namespace"`
		} `json:"cases"`
	}
	if err := json.Unmarshal([]byte(list), &got); err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	var ns []string
	for _, c := range got.Cases {
		if c.Namespace != "" && !seen[c.Namespace] {
			seen[c.Namespace] = true
			ns = append(ns, c.Namespace)
		}
	}
	if len(ns) != 1 {
		t.Fatalf("the fixture records %d namespaces, want 1", len(ns))
	}
	// A second namespace, recorded as 'k8g incidents --db' records one.
	other := "teste-other"
	store, err := incidentstore.Open(db)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Add(-time.Hour)
	inc := domain.Incident{ID: "other-1", Resource: domain.ResourceRef{Kind: "Deployment", Namespace: other, Name: "api"}, Severity: "critical", Status: "complete",
		Timeline: []domain.IncidentObservation{{EvidenceID: "e1", ObservedAt: now}}}
	if err := store.Upsert(context.Background(), "c-other", other, []domain.Incident{inc}, now, true, ""); err != nil {
		t.Fatal(err)
	}
	_ = store.Close()
	ns = append(ns, other)
	a, b := episodes(ns[0]), episodes(ns[1])
	if both := episodes(ns[0] + "," + ns[1]); a == 0 || b == 0 || both != a+b {
		t.Fatalf("%s %d + %s %d, together %d", ns[0], a, ns[1], b, both)
	}
	for _, bad := range []string{"shop,Bad_Name", "shop,../x", ","} {
		if _, stderr, code := runCLI(t, "cases", "metrics", "--db", db, "--namespace", bad); code != 2 || !strings.Contains(stderr, "--namespace") {
			t.Errorf("%q: %d %s", bad, code, stderr)
		}
	}
}
