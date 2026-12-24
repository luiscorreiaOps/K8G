package incidentstore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/sre"
)

var caseT0 = time.Date(2026, 4, 1, 8, 0, 0, 0, time.UTC)

func openCaseStore(t *testing.T) (*Store, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "cases.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s, path
}

func caseIncident(id string) domain.Incident {
	return domain.Incident{ID: id, Resource: domain.ResourceRef{Kind: "Deployment", Namespace: "shop", Name: "api"}, Severity: "critical", Status: "complete",
		Timeline: []domain.IncidentObservation{
			{EvidenceID: "e1", ObservedAt: caseT0, EventTime: caseT0.Add(-7 * time.Minute).Format(time.RFC3339)},
			{EvidenceID: "e2", ObservedAt: caseT0.Add(-2 * time.Minute)},
		}}
}

func kinds(events []sre.Event) string {
	var out []string
	for _, e := range events {
		out = append(out, e.Kind)
	}
	return strings.Join(out, ",")
}

func TestUpsertWritesObservedCaseEvents(t *testing.T) {
	s, _ := openCaseStore(t)
	ctx := context.Background()
	inc := caseIncident("inc-1")
	steps := []struct {
		current  []domain.Incident
		complete bool
	}{
		{[]domain.Incident{inc}, true}, // detected
		{[]domain.Incident{inc}, true}, // still open: nothing
		{nil, false},                   // partial: never resolves
		{nil, true},                    // recovered
		{nil, true},                    // already resolved: nothing
		{[]domain.Incident{inc}, true}, // reopened
	}
	for i, st := range steps {
		if err := s.Upsert(ctx, "c1", "shop", st.current, caseT0.Add(time.Duration(i)*time.Minute), st.complete, ""); err != nil {
			t.Fatal(err)
		}
	}
	events, truncated, err := s.CaseEvents(ctx, "inc-1")
	if err != nil || truncated {
		t.Fatal(err, truncated)
	}
	if got := kinds(events); got != "detected,recovered,reopened" {
		t.Fatalf("events %s", got)
	}
	d := events[0]
	if d.Actor != sre.ActorK8G || d.Origin != sre.OriginObserved || d.RecordedBy == "" || d.Cluster != "c1" || d.Namespace != "shop" || d.Resource != "Deployment/api" {
		t.Fatalf("detected %+v", d)
	}
	if d.Onset == nil || !d.Onset.Equal(caseT0.Add(-7*time.Minute)) {
		t.Fatalf("onset %v", d.Onset)
	}
	// The reopened episode only uses evidence after the previous end
	// (resolved at T0+3m): the timeline's times are all before it.
	if events[2].Onset != nil {
		t.Fatalf("reopen onset %v", events[2].Onset)
	}
	if !events[1].At.Equal(caseT0.Add(3*time.Minute)) || events[1].Namespace != "shop" || events[1].Resource != "Deployment/api" {
		t.Fatalf("recovered %+v", events[1])
	}
	// Old behavior: the lifecycle, the occurrences and the reopen count.
	rec, err := s.Get(ctx, "inc-1")
	if err != nil || rec.Lifecycle != StatusOpen || rec.Occurrences != 3 || rec.ResolvedAt != nil {
		t.Fatalf("record %+v %v", rec, err)
	}
	var reopens int
	if err := s.db.QueryRow(`SELECT reopen_count FROM incident_reopens WHERE incident_id = ?`, "inc-1").Scan(&reopens); err != nil || reopens != 1 {
		t.Fatalf("reopens %d %v", reopens, err)
	}
	c, err := sre.LoadCase(ctx, s, "inc-1")
	if err != nil || len(c.Episodes) != 2 || c.Status != sre.StatusOpen || c.Observed == nil || c.Observed.Lifecycle != StatusOpen {
		t.Fatalf("case %+v %v", c, err)
	}
	rep, err := s.VerifyCaseChain(ctx)
	if err != nil || !rep.Verified || rep.Events != 3 || !rep.AppendOnly || rep.Head == "" {
		t.Fatalf("chain %+v %v", rep, err)
	}
}

func TestRecordCaseAction(t *testing.T) {
	s, _ := openCaseStore(t)
	ctx := context.Background()
	if err := s.Upsert(ctx, "c1", "shop", []domain.Incident{caseIncident("inc-1")}, caseT0, true, ""); err != nil {
		t.Fatal(err)
	}
	act := func(cmd string, mod func(*sre.Action)) (CaseChange, error) {
		a := sre.Action{Command: cmd, Actor: "alice", At: caseT0.Add(5 * time.Minute)}
		if mod != nil {
			mod(&a)
		}
		return s.RecordCaseAction(ctx, "inc-1", a)
	}
	ch, err := act("ack", nil)
	if err != nil || ch.From != sre.StatusOpen || ch.To != sre.StatusAcknowledged || ch.Event.RecordedBy == "" || ch.Event.Origin != sre.OriginHuman {
		t.Fatalf("%+v %v", ch, err)
	}
	if ch.Event.Cluster != "c1" || ch.Event.Namespace != "shop" || ch.Event.Resource != "Deployment/api" {
		t.Fatalf("scope %+v", ch.Event)
	}
	var refused *sre.RefusedError
	if _, err := act("ack", nil); !errors.As(err, &refused) || refused.Status != sre.StatusAcknowledged {
		t.Fatalf("second ack: %v", err)
	}
	// K8G still observes it open.
	if _, err := act("resolve", func(a *sre.Action) { a.Note = "rolled back" }); !errors.As(err, &refused) {
		t.Fatalf("resolve while observed open: %v", err)
	}
	ch, err = act("resolve", func(a *sre.Action) { a.Note = "rolled back"; a.StillObserved = true })
	if err != nil || ch.To != sre.StatusResolved || !ch.Event.StillObserved {
		t.Fatalf("%+v %v", ch, err)
	}
	if _, err := s.RecordCaseAction(ctx, "missing", sre.Action{Command: "ack", Actor: "alice", At: caseT0}); !errors.Is(err, ErrNoCase) {
		t.Fatalf("missing incident: %v", err)
	}
	if _, err := s.RecordCaseAction(ctx, "bad id;--", sre.Action{Command: "ack", Actor: "alice", At: caseT0}); !errors.Is(err, sre.ErrInvalidIncidentID) {
		t.Fatalf("bad id: %v", err)
	}
	cases, truncated, err := s.ListCases(ctx, CaseFilter{Namespace: "shop"})
	if err != nil || truncated || len(cases) != 1 || cases[0].Status != sre.StatusResolved {
		t.Fatalf("list %+v %v", cases, err)
	}
	if cases, _, _ := s.ListCases(ctx, CaseFilter{Namespace: "other"}); len(cases) != 0 {
		t.Fatalf("namespace filter: %+v", cases)
	}
	active, _, err := s.CasesActive(ctx, CaseFilter{Since: caseT0.Add(time.Minute), Until: caseT0.Add(time.Hour)})
	if err != nil || len(active) != 1 || len(active[0].Timeline) != 3 {
		t.Fatalf("active %+v %v", active, err)
	}
	if active, _, _ := s.CasesActive(ctx, CaseFilter{Since: caseT0.Add(time.Hour)}); len(active) != 0 {
		t.Fatalf("window: %+v", active)
	}
}

func TestCaseEventsAreAppendOnly(t *testing.T) {
	s, _ := openCaseStore(t)
	ctx := context.Background()
	if err := s.Upsert(ctx, "c1", "shop", []domain.Incident{caseIncident("inc-1")}, caseT0, true, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`UPDATE incident_case_events SET note = 'x'`); err == nil || !strings.Contains(err.Error(), "append-only") {
		t.Fatalf("update: %v", err)
	}
	if _, err := s.db.Exec(`DELETE FROM incident_case_events`); err == nil || !strings.Contains(err.Error(), "append-only") {
		t.Fatalf("delete: %v", err)
	}
	// Retention never touches the log.
	if _, err := s.Trim(ctx, 1); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Prune(ctx, 0, caseT0.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if rep, _ := s.VerifyCaseChain(ctx); rep.Events != 1 || !rep.Verified {
		t.Fatalf("%+v", rep)
	}
	// Reset is the one explicit exception, and keeps the triggers.
	if _, err := s.Reset(ctx); err != nil {
		t.Fatal(err)
	}
	rep, err := s.VerifyCaseChain(ctx)
	if err != nil || rep.Events != 0 || !rep.AppendOnly || !rep.Verified {
		t.Fatalf("after reset %+v %v", rep, err)
	}
	if err := s.Upsert(ctx, "c1", "shop", []domain.Incident{caseIncident("inc-1")}, caseT0, true, ""); err != nil {
		t.Fatal(err)
	}
	if rep, _ := s.VerifyCaseChain(ctx); rep.Events != 1 || !rep.Verified {
		t.Fatalf("after reset and a new event %+v", rep)
	}
}

// tamperDB opens the file behind the store's back, as someone with write
// access to it would, and drops the triggers.
func tamperDB(t *testing.T, path string) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", path+"?"+connParams)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if _, err := db.Exec(`DROP TRIGGER incident_case_events_no_update; DROP TRIGGER incident_case_events_no_delete`); err != nil {
		t.Fatal(err)
	}
	return db
}

func seedCaseLog(t *testing.T) (*Store, string) {
	t.Helper()
	s, path := openCaseStore(t)
	ctx := context.Background()
	for i := range 3 {
		if err := s.Upsert(ctx, "c1", "shop", []domain.Incident{caseIncident(fmt.Sprintf("inc-%d", i))}, caseT0, false, ""); err != nil {
			t.Fatal(err)
		}
		if _, err := s.RecordCaseAction(ctx, fmt.Sprintf("inc-%d", i), sre.Action{Command: "note", Actor: "alice", Note: "looking", At: caseT0.Add(time.Minute)}); err != nil {
			t.Fatal(err)
		}
	}
	return s, path
}

func TestVerifyCaseChainDetectsTampering(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name     string
		tamper   string
		wantSeq  int64
		wantText string
	}{
		{"edited note", `UPDATE incident_case_events SET note = 'nothing to see' WHERE seq = 4`, 4, "edited"},
		{"edited actor", `UPDATE incident_case_events SET actor = 'mallory' WHERE seq = 2`, 2, "edited"},
		{"edited time", `UPDATE incident_case_events SET at = '2026-04-01T07:00:00.000000000Z' WHERE seq = 1`, 1, "edited"},
		{"removed row", `DELETE FROM incident_case_events WHERE seq = 3`, 4, "missing"},
		{"forged link", `UPDATE incident_case_events SET prev_hash = zeroblob(32) WHERE seq = 5`, 5, "previous-hash"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s, path := seedCaseLog(t)
			if rep, err := s.VerifyCaseChain(ctx); err != nil || !rep.Verified || rep.Events != 6 {
				t.Fatalf("before: %+v %v", rep, err)
			}
			db := tamperDB(t, path)
			if _, err := db.Exec(tc.tamper); err != nil {
				t.Fatal(err)
			}
			rep, err := s.VerifyCaseChain(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if rep.Verified || rep.FirstBrokenSeq != tc.wantSeq || !strings.Contains(rep.Problem, tc.wantText) || rep.AppendOnly {
				t.Fatalf("%+v", rep)
			}
		})
	}
}

func TestImportRefusesAForeignTriggerBody(t *testing.T) {
	ctx := context.Background()
	_, path := seedCaseLog(t)
	db := tamperDB(t, path)
	// Same name as K8G's trigger, a body that silently allows updates.
	if _, err := db.Exec(`CREATE TRIGGER incident_case_events_no_update BEFORE UPDATE ON incident_case_events BEGIN SELECT 1; END`); err != nil {
		t.Fatal(err)
	}
	err := Import(ctx, path, filepath.Join(t.TempDir(), "copy.db"))
	if err == nil || !strings.Contains(err.Error(), "body") {
		t.Fatalf("import: %v", err)
	}
	// A database with K8G's own triggers imports.
	_, good := seedCaseLog(t)
	if err := Import(ctx, good, filepath.Join(t.TempDir(), "copy.db")); err != nil {
		t.Fatal(err)
	}
}

func TestRecorderIdentity(t *testing.T) {
	env := func(vars map[string]string, nsFile string) recorderEnv {
		return recorderEnv{
			getenv: func(k string) string { return vars[k] },
			readFile: func(string) ([]byte, error) {
				if nsFile == "" {
					return nil, os.ErrNotExist
				}
				return []byte(nsFile), nil
			},
			hostname: func() (string, error) { return "k8g-watch-7d9f-abcde", nil },
			osUser:   func() string { return "os:alice" },
			uid:      65532,
		}
	}
	cases := []struct {
		name string
		env  recorderEnv
		want string
	}{
		{"workstation", env(nil, ""), "os:alice"},
		{"pod", env(map[string]string{"KUBERNETES_SERVICE_HOST": "10.0.0.1"}, "k8g\n"), "k8s:pod/k8g/k8g-watch-7d9f-abcde"},
		{"pod with downward API", env(map[string]string{"KUBERNETES_SERVICE_HOST": "10.0.0.1", "K8G_POD_NAME": "watch-0", "K8G_POD_SERVICE_ACCOUNT": "k8g-watch"}, "k8g"), "k8s:pod/k8g/watch-0 sa=k8g-watch"},
		{"hostile names are reduced to name characters", env(map[string]string{"KUBERNETES_SERVICE_HOST": "x", "K8G_POD_NAME": "w\x1b[31m\u202e0", "K8G_POD_SERVICE_ACCOUNT": "a b"}, "ns\x00"), "k8s:pod/ns/w31m0 sa=ab"},
		{"service host without the namespace file", env(map[string]string{"KUBERNETES_SERVICE_HOST": "10.0.0.1"}, ""), "os:alice"},
	}
	for _, tc := range cases {
		if got := recorderIdentity(tc.env); got != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
	nameless := env(nil, "")
	nameless.osUser = func() string { return "os:unknown" }
	if got := recorderIdentity(nameless); got != "os:uid=65532" {
		t.Errorf("nameless user: %q", got)
	}
}

// helperCase does what a watch and a person at another terminal do to one
// case log: Upserts that detect, recover and reopen this process's own
// incidents, and notes on one shared incident. arg is the process number.
func helperCase(ctx context.Context, s *Store, arg string) error {
	for round := 0; round < 10; round++ {
		now := caseT0.Add(time.Duration(round) * time.Minute)
		var current []domain.Incident
		if round%2 == 0 {
			for k := 0; k < 2; k++ {
				current = append(current, caseIncident(fmt.Sprintf("p%s-%d", arg, k)))
			}
		}
		if err := s.Upsert(ctx, "c1", "ns-"+arg, current, now, true, ""); err != nil {
			return fmt.Errorf("upsert: %w", err)
		}
		if _, err := s.RecordCaseAction(ctx, "shared", sre.Action{Command: "note", Actor: "user-" + arg, Note: "round " + strconv.Itoa(round), At: now}); err != nil {
			return fmt.Errorf("note: %w", err)
		}
	}
	return nil
}

// Several processes append observed and human case events to one --db at
// once: no event is lost and the chain verifies.
func TestProcessesAppendingCaseEventsKeepTheChain(t *testing.T) {
	if testing.Short() {
		t.Skip("starts helper processes")
	}
	s, db := openCaseStore(t)
	ctx := context.Background()
	if err := s.Upsert(ctx, "c1", "shared", []domain.Incident{caseIncident("shared")}, caseT0, true, ""); err != nil {
		t.Fatal(err)
	}
	const procs = 4
	waitHelpers(t, startHelpers(t, procs, "case", db, strconv.Itoa))

	rep, err := s.VerifyCaseChain(ctx)
	if err != nil || !rep.Verified {
		t.Fatalf("chain %+v %v", rep, err)
	}
	// 1 detected + per process: 10 notes and 10 observed transitions
	// (detected, recovered, reopened, ... for 2 incidents every round).
	want := int64(1 + procs*(10+2*10))
	if rep.Events != want {
		t.Fatalf("expected %d events, got %d", want, rep.Events)
	}
	shared, err := sre.LoadCase(ctx, s, "shared")
	if err != nil {
		t.Fatal(err)
	}
	notes := map[string]int{}
	for _, e := range shared.Timeline {
		if e.Kind == sre.KindNoted {
			notes[e.Actor]++
		}
	}
	for p := range procs {
		if notes["user-"+strconv.Itoa(p)] != 10 {
			t.Fatalf("notes per actor %v", notes)
		}
	}
	for p := range procs {
		c, err := sre.LoadCase(ctx, s, fmt.Sprintf("p%d-0", p))
		if err != nil || len(c.Episodes) != 5 || kinds(c.Timeline) != "detected,recovered,reopened,recovered,reopened,recovered,reopened,recovered,reopened,recovered" {
			t.Fatalf("process %d case %s %v", p, kinds(c.Timeline), err)
		}
	}
}

func TestHumanActionRefusesATamperedCaseLog(t *testing.T) {
	ctx := context.Background()
	note := sre.Action{Command: "note", Actor: "bob", Note: "after", At: caseT0.Add(time.Hour)}
	t.Run("triggers dropped", func(t *testing.T) {
		s, path := seedCaseLog(t)
		tamperDB(t, path)
		if _, err := s.RecordCaseAction(ctx, "inc-0", note); !errors.Is(err, ErrCaseLogTampered) {
			t.Fatalf("an action over a log without its triggers: %v", err)
		}
	})
	for name, tc := range map[string]struct {
		tamper, on string
	}{
		"edited row of this case": {`UPDATE incident_case_events SET note = 'nothing to see' WHERE seq = 2`, "inc-0"},
		"edited last row":         {`UPDATE incident_case_events SET actor = 'mallory' WHERE seq = 6`, "inc-0"},
		"forged last link":        {`UPDATE incident_case_events SET prev_hash = zeroblob(32) WHERE seq = 6`, "inc-1"},
	} {
		t.Run(name, func(t *testing.T) {
			s, path := seedCaseLog(t)
			db := tamperDB(t, path)
			if _, err := db.Exec(tc.tamper); err != nil {
				t.Fatal(err)
			}
			// Put the triggers back, as a careful tamperer would.
			if _, err := db.Exec(caseEventsTriggers); err != nil {
				t.Fatal(err)
			}
			before, _, _ := s.CaseEvents(ctx, tc.on)
			if _, err := s.RecordCaseAction(ctx, tc.on, note); !errors.Is(err, ErrCaseLogTampered) {
				t.Fatalf("an action over a tampered log: %v", err)
			}
			if after, _, _ := s.CaseEvents(ctx, tc.on); len(after) != len(before) {
				t.Fatal("a refused action must not append")
			}
		})
	}
	t.Run("untouched log", func(t *testing.T) {
		s, _ := seedCaseLog(t)
		if _, err := s.RecordCaseAction(ctx, "inc-2", note); err != nil {
			t.Fatal(err)
		}
	})
}

// The triggers on the log must be exactly the ones K8G creates: an extra
// trigger that drops inserts, or a no-op body under K8G's trigger name,
// makes actions refuse and verify report the log as not append-only.
func TestCaseLogTriggersMustBeExactlyK8Gs(t *testing.T) {
	ctx := context.Background()
	ack := sre.Action{Command: "ack", Actor: "alice", At: caseT0.Add(time.Hour)}
	for _, tc := range []struct {
		name, ddl, want string
	}{
		{"extra trigger dropping inserts", `CREATE TRIGGER zz_drop BEFORE INSERT ON incident_case_events BEGIN SELECT RAISE(IGNORE); END`, `"zz_drop" that K8G does not create`},
		{"extra trigger after insert", `CREATE TRIGGER zz_after AFTER INSERT ON incident_case_events BEGIN SELECT 1; END`, `"zz_after" that K8G does not create`},
		{"no-op body under K8G's name", `DROP TRIGGER incident_case_events_no_update; CREATE TRIGGER incident_case_events_no_update BEFORE UPDATE ON incident_case_events BEGIN SELECT 1; END`, `"incident_case_events_no_update" has a body K8G does not create`},
		{"one trigger missing", `DROP TRIGGER incident_case_events_no_delete`, `"incident_case_events_no_delete" is missing`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, _ := seedCaseLog(t)
			if _, err := s.db.Exec(tc.ddl); err != nil {
				t.Fatal(err)
			}
			before, _, _ := s.CaseEvents(ctx, "inc-0")
			if _, err := s.RecordCaseAction(ctx, "inc-0", ack); !errors.Is(err, ErrCaseLogTampered) || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("an action over a log with foreign triggers: %v", err)
			}
			if after, _, _ := s.CaseEvents(ctx, "inc-0"); len(after) != len(before) {
				t.Fatalf("events %d -> %d", len(before), len(after))
			}
			rep, err := s.VerifyCaseChain(ctx)
			if err != nil || rep.AppendOnly || !strings.Contains(rep.Triggers, tc.want) {
				t.Fatalf("verify %+v %v", rep, err)
			}
		})
	}
	t.Run("untouched log", func(t *testing.T) {
		s, _ := seedCaseLog(t)
		if rep, err := s.VerifyCaseChain(ctx); err != nil || !rep.AppendOnly || rep.Triggers != "" {
			t.Fatalf("%+v %v", rep, err)
		}
	})
}

// An insert a trigger silently drops is an error for every writer, also
// detection, which does not run checkCaseLog first.
func TestAppendCaseEventsRefusesADroppedRow(t *testing.T) {
	ctx := context.Background()
	s, _ := seedCaseLog(t)
	if _, err := s.db.Exec(`CREATE TRIGGER zz_drop BEFORE INSERT ON incident_case_events BEGIN SELECT RAISE(IGNORE); END`); err != nil {
		t.Fatal(err)
	}
	if err := s.Upsert(ctx, "c1", "shop", []domain.Incident{caseIncident("inc-new")}, caseT0.Add(time.Hour), false, ""); !errors.Is(err, ErrCaseLogTampered) {
		t.Fatalf("detection over a log that drops rows: %v", err)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	ev := observedEvent(sre.KindDetected, "inc-x", "c1", domain.ResourceRef{Kind: "Deployment", Namespace: "shop", Name: "api"}, caseT0, nil)
	if _, err := appendCaseEvents(ctx, tx, []sre.Event{ev}); !errors.Is(err, ErrCaseLogTampered) {
		t.Fatalf("append: %v", err)
	}
}
