package incidentstore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/sre"
)

// notifyOnce enqueues the incident's current notification once, as
// `k8g watch --db` does, delivers it at now and reports whether a new
// notification was enqueued.
func notifyOnce(t *testing.T, s *Store, id string, now time.Time) bool {
	t.Helper()
	ctx := context.Background()
	fp, err := s.IncidentNotificationFingerprint(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	enqueued, err := s.EnqueueNotificationOnce(ctx, "webhook", fp, "incident", []byte(`{}`), now)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.DrainOutbox(ctx, 3, now, func(string, string, []byte) error { return nil }); err != nil {
		t.Fatal(err)
	}
	return enqueued
}

func testIncident(id string) domain.Incident {
	return domain.Incident{ID: id, Resource: domain.ResourceRef{Kind: "Pod", Namespace: "demo", Name: id}, Severity: "warning", Status: "complete"}
}

// sentFiller delivers n notifications unrelated to any incident at at, so
// the outbox has rows a trim may take before the ones a test watches.
func sentFiller(t *testing.T, s *Store, n int, at time.Time) {
	t.Helper()
	ctx := context.Background()
	for i := range n {
		if err := s.EnqueueNotification(ctx, "webhook", fmt.Sprintf("signal-%d-%d", at.Unix(), i), "signal", []byte(`{}`), at); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := s.DrainOutbox(ctx, 3, at, func(string, string, []byte) error { return nil }); err != nil {
		t.Fatal(err)
	}
}

// TestTrimDoesNotSilenceARecurringIncident: once a trim removes a resolved
// incident, the same incident coming back is a new page, not one the old
// Sent row suppresses.
func TestTrimDoesNotSilenceARecurringIncident(t *testing.T) {
	for _, reopened := range []bool{false, true} {
		t.Run(fmt.Sprintf("reopened=%t", reopened), func(t *testing.T) {
			s := openOutboxStore(t)
			ctx := context.Background()
			t0 := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
			sentFiller(t, s, 3, t0)
			x := testIncident("inc-x")
			at := t0.Add(time.Hour)
			if reopened {
				// One earlier open period, so the fingerprint is
				// inc-x#reopen-1 when it is trimmed.
				if err := s.Upsert(ctx, "c", "demo", []domain.Incident{x}, at, true, ""); err != nil {
					t.Fatal(err)
				}
				notifyOnce(t, s, x.ID, at)
				if err := s.Upsert(ctx, "c", "demo", nil, at.Add(time.Minute), true, ""); err != nil {
					t.Fatal(err)
				}
				at = at.Add(2 * time.Minute)
			}
			if err := s.Upsert(ctx, "c", "demo", []domain.Incident{x}, at, true, ""); err != nil {
				t.Fatal(err)
			}
			if !notifyOnce(t, s, x.ID, at) {
				t.Fatal("first open period must notify")
			}
			if err := s.Upsert(ctx, "c", "demo", nil, at.Add(time.Minute), true, ""); err != nil {
				t.Fatal(err)
			}
			trimmed, err := s.Trim(ctx, 0.25)
			if err != nil || trimmed["incidents"] != 1 {
				t.Fatalf("trim %v %v", trimmed, err)
			}
			if err := s.Upsert(ctx, "c", "demo", []domain.Incident{x}, at.Add(time.Hour), true, ""); err != nil {
				t.Fatal(err)
			}
			if !notifyOnce(t, s, x.ID, at.Add(time.Hour)) {
				t.Fatal("the incident came back after a trim and was not notified")
			}
		})
	}
}

// TestTrimKeepsSentRowsOfOpenIncidents: the oldest Sent rows belong to
// the incidents open longest; trimming them would page those again.
func TestTrimKeepsSentRowsOfOpenIncidents(t *testing.T) {
	s := openOutboxStore(t)
	ctx := context.Background()
	t0 := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	y, z := testIncident("inc-y"), testIncident("inc-z")
	// z resolves and comes back, so its open period is inc-z#reopen-1.
	if err := s.Upsert(ctx, "c", "demo", []domain.Incident{z}, t0, true, ""); err != nil {
		t.Fatal(err)
	}
	notifyOnce(t, s, z.ID, t0)
	if err := s.Upsert(ctx, "c", "demo", nil, t0.Add(time.Minute), true, ""); err != nil {
		t.Fatal(err)
	}
	if err := s.Upsert(ctx, "c", "demo", []domain.Incident{y, z}, t0.Add(2*time.Minute), true, ""); err != nil {
		t.Fatal(err)
	}
	if !notifyOnce(t, s, y.ID, t0.Add(2*time.Minute)) || !notifyOnce(t, s, z.ID, t0.Add(2*time.Minute)) {
		t.Fatal("first notifications must enqueue")
	}
	sentFiller(t, s, 9, t0.Add(time.Hour))
	for range 6 {
		if _, err := s.Trim(ctx, 0.5); err != nil {
			t.Fatal(err)
		}
	}
	for _, id := range []string{y.ID, z.ID} {
		if notifyOnce(t, s, id, t0.Add(2*time.Hour)) {
			t.Fatalf("trim made still-open %s notify again", id)
		}
	}
	// What the trims could take, they took: the filler and z's first,
	// resolved period.
	var left int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM outbox`).Scan(&left); err != nil || left != 2 {
		t.Fatalf("outbox rows left %d %v, want the 2 of the open periods", left, err)
	}
}

// TestFitBudgetWithAReaderHoldingASnapshot: another process reading the
// database keeps the write-ahead log from being reset; FitBudget must
// still trim only what the live data needs, without waiting on it.
func TestFitBudgetWithAReaderHoldingASnapshot(t *testing.T) {
	build := func(t *testing.T) (*Store, string) {
		path := filepath.Join(t.TempDir(), "budget.db")
		s, err := Open(path)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { s.Close() })
		ctx := context.Background()
		start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
		pad := strings.Repeat("x", 2000)
		var open []domain.Incident
		for i := range 400 {
			inc := testIncident(fmt.Sprintf("%064d-%s", i, pad))
			if err := s.Upsert(ctx, "c", "demo", []domain.Incident{inc}, start.Add(time.Duration(i)*time.Minute), false, ""); err != nil {
				t.Fatal(err)
			}
			if i >= 350 {
				open = append(open, inc)
			}
		}
		if err := s.Upsert(ctx, "c", "demo", open, start.Add(10*time.Hour), true, ""); err != nil {
			t.Fatal(err)
		}
		if _, err := s.db.ExecContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`); err != nil {
			t.Fatal(err)
		}
		return s, path
	}
	resolvedLeft := func(t *testing.T, s *Store) int {
		var n int
		if err := s.db.QueryRow(`SELECT COUNT(*) FROM incidents WHERE lifecycle = 'resolved'`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	ctx := context.Background()

	plain, _ := build(t)
	used, err := plain.liveBytes(ctx)
	if err != nil {
		t.Fatal(err)
	}
	budget := used * 3 / 4
	if _, err := plain.FitBudget(ctx, budget); err != nil {
		t.Fatal(err)
	}
	want := resolvedLeft(t, plain)

	s, path := build(t)
	reader, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	tx, err := reader.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	var n int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM incidents`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	began := time.Now()
	if _, err := s.FitBudget(ctx, budget); err != nil {
		t.Fatal(err)
	}
	if took := time.Since(began); took > 3*time.Second {
		t.Fatalf("FitBudget waited %s on the reader", took)
	}
	if got := resolvedLeft(t, s); got != want {
		t.Fatalf("with a reader FitBudget left %d resolved incidents, without one %d", got, want)
	}
}

// TestIsFullOnlyForAFullDisk: a transient I/O error is not a full disk,
// so it must not trim a quarter of the history.
func TestIsFullOnlyForAFullDisk(t *testing.T) {
	for _, err := range []error{
		errors.New("database or disk is full (13)"),
		errors.New("SQLITE_FULL"),
		fmt.Errorf("write: %w", syscall.ENOSPC),
		errors.New("write /x: no space left on device"),
	} {
		if !IsFull(err) {
			t.Errorf("IsFull(%q) = false", err)
		}
	}
	for _, err := range []error{
		nil,
		errors.New("disk I/O error (10)"),
		errors.New("disk I/O error (778)"),
		errors.New("database is locked (5) (SQLITE_BUSY)"),
		fmt.Errorf("read: %w", syscall.EIO),
	} {
		if IsFull(err) {
			t.Errorf("IsFull(%v) = true", err)
		}
	}
}

// exportWith writes a database holding one incident named id to path.
func exportWith(t *testing.T, id, path string) {
	t.Helper()
	s, err := Open(filepath.Join(t.TempDir(), "src.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()
	if err := s.Upsert(ctx, "c", "demo", []domain.Incident{testIncident(id)}, time.Now().UTC(), true, ""); err != nil {
		t.Fatal(err)
	}
	if err := s.Export(ctx, path); err != nil {
		t.Fatal(err)
	}
}

func onlyIncident(t *testing.T, path string) string {
	t.Helper()
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	recs, err := s.List(context.Background(), ListFilter{Limit: 10})
	if err != nil || len(recs) != 1 {
		t.Fatalf("%s: %d incidents %v", path, len(recs), err)
	}
	return recs[0].ID
}

// TestImportPathsWithURICharacters: '#' and '%' are ordinary file name
// characters, not a URI fragment or an escape.
func TestImportPathsWithURICharacters(t *testing.T) {
	dir := t.TempDir()
	ctx := context.Background()
	hash := filepath.Join(dir, "a#b.db")
	exportWith(t, "inc-hash", hash)
	if err := Import(ctx, hash, filepath.Join(dir, "r1.db")); err != nil {
		t.Fatal(err)
	}
	if got := onlyIncident(t, filepath.Join(dir, "r1.db")); got != "inc-hash" {
		t.Fatalf("imported %s", got)
	}
	if _, err := os.Lstat(filepath.Join(dir, "a")); err == nil {
		t.Fatal("import created the file named by the path before '#'")
	}

	percent := filepath.Join(dir, "x%41.db")
	exportWith(t, "inc-percent", percent)
	exportWith(t, "inc-decoded", filepath.Join(dir, "xA.db"))
	if err := Import(ctx, percent, filepath.Join(dir, "r2.db")); err != nil {
		t.Fatal(err)
	}
	if got := onlyIncident(t, filepath.Join(dir, "r2.db")); got != "inc-percent" {
		t.Fatalf("import of x%%41.db read %s", got)
	}

	// Relative paths work too.
	t.Chdir(dir)
	if err := Import(ctx, "a#b.db", "r3.db"); err != nil {
		t.Fatal(err)
	}
}

// TestImportRefusesForeignSchemaObjects: a file to import may come from
// anywhere; triggers and views would run inside every later write or read,
// and Reset keeps them, so only K8G's own tables and indexes are accepted.
func TestImportRefusesForeignSchemaObjects(t *testing.T) {
	ctx := context.Background()
	for name, ddl := range map[string]string{
		"trigger":       `CREATE TRIGGER wipe AFTER INSERT ON incidents BEGIN DELETE FROM outbox; END`,
		"view":          `CREATE VIEW v AS SELECT * FROM incidents`,
		"table":         `CREATE TABLE extra (a)`,
		"index":         `CREATE INDEX extra_idx ON incidents(severity)`,
		"virtual table": `CREATE VIRTUAL TABLE extra USING rtree(id, a, b)`,
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			from := filepath.Join(dir, "from.db")
			exportWith(t, "inc", from)
			raw, err := sql.Open("sqlite", from)
			if err != nil {
				t.Fatal(err)
			}
			_, err = raw.ExecContext(ctx, ddl)
			raw.Close()
			if err != nil {
				t.Skipf("cannot build the fixture: %v", err)
			}
			to := filepath.Join(dir, "to.db")
			err = Import(ctx, from, to)
			if err == nil || !strings.Contains(err.Error(), "does not create") {
				t.Fatalf("a database with a %s: %v", name, err)
			}
			assertNoFiles(t, to)
		})
	}
}

// TestImportRemovesThePartialCopy: an error after the copy is written
// (here, an upgrade that fails) leaves no half-imported file behind.
func TestImportRemovesThePartialCopy(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	from := filepath.Join(dir, "from.db")
	exportWith(t, "inc", from)
	raw, err := sql.Open("sqlite", from)
	if err != nil {
		t.Fatal(err)
	}
	// Version 7 with snapshot_path already present: migration 8 fails.
	_, err = raw.ExecContext(ctx, `PRAGMA user_version = 7`)
	raw.Close()
	if err != nil {
		t.Fatal(err)
	}
	to := filepath.Join(dir, "to.db")
	if err := Import(ctx, from, to); err == nil {
		t.Fatal("import with a failing upgrade succeeded")
	}
	assertNoFiles(t, to)
}

func assertNoFiles(t *testing.T, path string) {
	t.Helper()
	for _, p := range []string{path, path + "-wal", path + "-shm", path + "-journal"} {
		if _, err := os.Lstat(p); err == nil {
			t.Errorf("%s was left behind", p)
		}
	}
}

// seedHistoryAndCaseLog stores 40 resolved incidents (80 case events:
// detected and recovered) and then events more case-log rows, as
// flapping incidents leave behind.
func seedHistoryAndCaseLog(t *testing.T, events int) *Store {
	t.Helper()
	s, _ := openCaseStore(t)
	ctx := context.Background()
	var incs []domain.Incident
	for i := range 40 {
		incs = append(incs, caseIncident(fmt.Sprintf("hist-%d", i)))
	}
	if err := s.Upsert(ctx, "c1", "shop", incs, caseT0, true, ""); err != nil {
		t.Fatal(err)
	}
	if err := s.Upsert(ctx, "c1", "shop", nil, caseT0.Add(time.Minute), true, ""); err != nil {
		t.Fatal(err)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	evs := make([]sre.Event, 0, events)
	for i := range events {
		evs = append(evs, observedEvent(sre.KindDetected, fmt.Sprintf("flap-%d", i%50), "c1", domain.ResourceRef{Kind: "Deployment", Namespace: "shop", Name: "api"}, caseT0, nil))
	}
	if _, err := appendCaseEvents(ctx, tx, evs); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	return s
}

func countResolved(t *testing.T, s *Store) int {
	t.Helper()
	var n int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM incidents WHERE lifecycle = 'resolved'`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// TestFitBudgetDoesNotCountTheCaseLog: the case log is never shortened, so
// a large one must not make FitBudget delete the history it grew past.
func TestFitBudgetDoesNotCountTheCaseLog(t *testing.T) {
	ctx := context.Background()
	s := seedHistoryAndCaseLog(t, 20000)
	used, err := s.liveBytes(ctx)
	if err != nil {
		t.Fatal(err)
	}
	caseLog, err := s.caseLogBytes(ctx)
	if err != nil || caseLog < used/2 {
		t.Fatalf("case log %d of %d bytes: %v", caseLog, used, err)
	}
	// A budget of the current size: with the case log counted the file is
	// at 100% of it and FitBudget used to delete most incidents.
	trimmed, err := s.FitBudget(ctx, used)
	if err != nil || trimmed.Total() != 0 {
		t.Fatalf("FitBudget trimmed %v: %v", trimmed, err)
	}
	if n := countResolved(t, s); n != 40 {
		t.Fatalf("resolved incidents %d, want 40", n)
	}
	// A budget smaller than the case log alone: nothing is trimmed and the
	// caller is told why.
	trimmed, err = s.FitBudget(ctx, caseLog/2)
	if !errors.Is(err, ErrCaseLogOverBudget) || trimmed.Total() != 0 {
		t.Fatalf("FitBudget under the case log: %v %v", trimmed, err)
	}
	if n := countResolved(t, s); n != 40 {
		t.Fatalf("resolved incidents %d, want 40", n)
	}
	if rep, err := s.VerifyCaseChain(ctx); err != nil || !rep.Verified || rep.Events != 20000+80 {
		t.Fatalf("%+v %v", rep, err)
	}
}

// TestEveryConnectionBoundsTheWriteAheadLog: only watch called LimitWAL,
// so in other long-running writers (webhook receivers, the operator) the
// -wal file kept its largest size after every checkpoint.
func TestEveryConnectionBoundsTheWriteAheadLog(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "i.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	var limit int64
	if err := s.db.QueryRow(`PRAGMA journal_size_limit`).Scan(&limit); err != nil || limit != 64<<20 {
		t.Fatalf("journal_size_limit %d %v, want %d", limit, err, 64<<20)
	}
}
