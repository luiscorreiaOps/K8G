package incidentstore

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
)

// These tests run several real processes on one --db file, as a user does
// with 'k8g watch --db' in one terminal and 'k8g incidents', 'k8g ranking'
// or another watch in others. Each process is this test binary re-run as
// a helper (TestIncidentstoreHelperProcess), selected by environment.

const (
	helperRoleEnv = "K8G_INCIDENTSTORE_HELPER"
	helperDBEnv   = "K8G_INCIDENTSTORE_HELPER_DB"
	helperArgEnv  = "K8G_INCIDENTSTORE_HELPER_ARG"
	helperGoEnv   = "K8G_INCIDENTSTORE_HELPER_GO"
)

// startHelpers starts n helper processes running role on db. Each waits
// for the file named by its go path to exist, so they start their work at
// the same moment; startHelpers creates it once all are running.
func startHelpers(t *testing.T, n int, role, db string, arg func(i int) string) []*exec.Cmd {
	t.Helper()
	gate := filepath.Join(t.TempDir(), "go")
	cmds := make([]*exec.Cmd, n)
	for i := range cmds {
		cmd := exec.Command(os.Args[0], "-test.run=^TestIncidentstoreHelperProcess$", "-test.count=1")
		cmd.Env = append(os.Environ(), helperRoleEnv+"="+role, helperDBEnv+"="+db, helperGoEnv+"="+gate, helperArgEnv+"="+arg(i), "K8G_NO_WELCOME=1")
		var out bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &out
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if cmd.ProcessState == nil {
				_ = cmd.Process.Kill()
				_ = cmd.Wait()
			}
		})
		cmds[i] = cmd
	}
	if err := os.WriteFile(gate, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	return cmds
}

// waitHelpers waits for every helper and fails the test with its output
// when one did not exit 0.
func waitHelpers(t *testing.T, cmds []*exec.Cmd) {
	t.Helper()
	for i, cmd := range cmds {
		if err := cmd.Wait(); err != nil {
			t.Errorf("helper process %d failed: %v\n%s", i, err, cmd.Stdout.(*bytes.Buffer).String())
		}
	}
	if t.Failed() {
		t.FailNow()
	}
}

// TestIncidentstoreHelperProcess is not a test: it is the body of a helper
// process started by the tests below.
func TestIncidentstoreHelperProcess(t *testing.T) {
	role := os.Getenv(helperRoleEnv)
	if role == "" {
		t.Skip("helper process only")
	}
	deadline := time.Now().Add(20 * time.Second)
	for {
		if _, err := os.Stat(os.Getenv(helperGoEnv)); err == nil {
			break
		}
		if time.Now().After(deadline) {
			fmt.Println("start gate never opened")
			os.Exit(2)
		}
		time.Sleep(2 * time.Millisecond)
	}
	if err := runHelper(role, os.Getenv(helperDBEnv), os.Getenv(helperArgEnv)); err != nil {
		fmt.Println(role+":", err)
		os.Exit(1)
	}
	os.Exit(0)
}

func runHelper(role, db, arg string) error {
	ctx := context.Background()
	s, err := Open(db)
	if err != nil {
		return fmt.Errorf("open: %w", err)
	}
	defer s.Close()
	switch role {
	case "open":
		return nil
	case "write":
		return helperWrite(ctx, s, arg)
	case "drain":
		return helperDrain(ctx, s, arg)
	case "case":
		return helperCase(ctx, s, arg)
	}
	return fmt.Errorf("unknown role %q", role)
}

// helperWrite does what the commands of one terminal do to the database:
// a watch sample (incidents and notifications), ranking feedback and a
// trim, several rounds. arg is the process number.
func helperWrite(ctx context.Context, s *Store, arg string) error {
	t0 := time.Date(2026, 12, 24, 9, 0, 0, 0, time.UTC)
	for round := 0; round < 12; round++ {
		now := t0.Add(time.Duration(round) * time.Minute)
		var incs []domain.Incident
		for k := 0; k < 4; k++ {
			incs = append(incs, domain.Incident{ID: fmt.Sprintf("p%s-inc-%d", arg, k), Resource: domain.ResourceRef{Kind: "Deployment", Name: fmt.Sprintf("app-%d", k)}, Severity: "warning"})
		}
		if err := s.Upsert(ctx, "c1", "ns-"+arg, incs, now, true, ""); err != nil {
			return fmt.Errorf("upsert: %w", err)
		}
		// Every process notifies the same shared fingerprints, as two
		// watch runs on one cluster do: each must be queued once.
		for k := 0; k < 4; k++ {
			if _, err := s.EnqueueNotificationOnce(ctx, "webhook", fmt.Sprintf("shared-%d", k), "opened", []byte(`{}`), now); err != nil {
				return fmt.Errorf("enqueue once: %w", err)
			}
			if err := s.EnqueueNotification(ctx, "slack", fmt.Sprintf("shared-%d", k), "opened", []byte(`{}`), now); err != nil {
				return fmt.Errorf("enqueue: %w", err)
			}
		}
		if _, err := s.RecordFeedback(ctx, FeedbackRecord{IncidentID: fmt.Sprintf("p%s-inc-%d", arg, round%4), Label: []string{"actionable", "noise"}[round%2], Source: "operator", Weight: 1, Actor: "user-" + arg, FeatureSet: "fs", Features: json.RawMessage(`{}`), FeaturesOrigin: "snapshot", CreatedAt: now}); err != nil {
			return fmt.Errorf("feedback: %w", err)
		}
		if round%4 == 3 {
			if _, err := s.Trim(ctx, 0.1); err != nil {
				return fmt.Errorf("trim: %w", err)
			}
		}
	}
	return nil
}

// helperDrain drains the outbox to the receiver URL in arg until no row is
// Pending, as 'k8g watch --db' does once per sample.
func helperDrain(ctx context.Context, s *Store, url string) error {
	d := &OutboxDrainer{Store: s, Budget: 10 * time.Second, BackoffBase: time.Millisecond, BackoffMax: time.Millisecond}
	client := &http.Client{Timeout: 5 * time.Second}
	send := func(ctx context.Context, destination, _ string, payload []byte) error {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, url+"/"+destination, bytes.NewReader(payload))
		if err != nil {
			return err
		}
		resp, err := client.Do(req)
		if err != nil {
			return err
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("status %d", resp.StatusCode)
		}
		return nil
	}
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := d.Drain(ctx, time.Now().UTC(), send); err != nil {
			return err
		}
		n, err := s.CountOutbox(ctx, OutboxPending)
		if err != nil {
			return err
		}
		if n == 0 {
			return nil
		}
		time.Sleep(5 * time.Millisecond)
	}
	return fmt.Errorf("rows still pending after the deadline")
}

// Two or more 'k8g watch --db' processes on one file drain one outbox:
// every row must reach the receiver exactly once, in order per
// destination.
func TestProcessesDrainingOneOutboxSendEachRowOnce(t *testing.T) {
	if testing.Short() {
		t.Skip("starts helper processes")
	}
	db := filepath.Join(t.TempDir(), "incidents.db")
	s, err := Open(db)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()
	t0 := time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)
	destinations := []string{"a", "b", "c"}
	const perDestination = 15
	for i := 0; i < perDestination; i++ {
		for _, d := range destinations {
			payload := fmt.Sprintf(`{"dest":%q,"n":%d}`, d, i)
			if err := s.EnqueueNotification(ctx, d, d+"-"+strconv.Itoa(i), "opened", []byte(payload), t0.Add(time.Duration(i)*time.Millisecond)); err != nil {
				t.Fatal(err)
			}
		}
	}

	var mu sync.Mutex
	got := map[string][]int{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Dest string `json:"dest"`
			N    int    `json:"n"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, "bad body", http.StatusBadRequest)
			return
		}
		// A short delay keeps several drains in flight at once.
		time.Sleep(3 * time.Millisecond)
		mu.Lock()
		got[body.Dest] = append(got[body.Dest], body.N)
		mu.Unlock()
	}))
	defer srv.Close()

	waitHelpers(t, startHelpers(t, 3, "drain", db, func(int) string { return srv.URL }))

	mu.Lock()
	defer mu.Unlock()
	for _, d := range destinations {
		if len(got[d]) != perDestination {
			t.Errorf("destination %s received %d deliveries for %d rows: %v", d, len(got[d]), perDestination, got[d])
			continue
		}
		for i, n := range got[d] {
			if n != i {
				t.Errorf("destination %s received rows out of order: %v", d, got[d])
				break
			}
		}
	}
	if n, err := s.CountOutbox(ctx, OutboxSent); err != nil || n != perDestination*len(destinations) {
		t.Fatalf("expected every row Sent, got %d (%v)", n, err)
	}
	var claimed int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM outbox WHERE claim_owner IS NOT NULL OR claim_until IS NOT NULL`).Scan(&claimed); err != nil || claimed != 0 {
		t.Fatalf("expected no claim left on a sent row, got %d (%v)", claimed, err)
	}
}

// Several processes open a database that does not exist yet at the same
// moment: one creates and migrates it, the others wait and find it
// current. The ranking log gets one genesis event, not one per process.
func TestProcessesOpeningANewDatabaseAtOnceMigrateItOnce(t *testing.T) {
	if testing.Short() {
		t.Skip("starts helper processes")
	}
	db := filepath.Join(t.TempDir(), "incidents.db")
	waitHelpers(t, startHelpers(t, 6, "open", db, func(int) string { return "" }))

	s, err := Open(db)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	var version, genesis int
	if err := s.db.QueryRow(`PRAGMA user_version`).Scan(&version); err != nil || version != schemaVersion {
		t.Fatalf("expected schema version %d, got %d (%v)", schemaVersion, version, err)
	}
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM ranking_events WHERE kind = ?`, EventGenesis).Scan(&genesis); err != nil || genesis != 1 {
		t.Fatalf("expected one genesis event, got %d (%v)", genesis, err)
	}
	report, err := s.RankingLedger(context.Background())
	if err != nil || !report.Verified {
		t.Fatalf("expected a verified ranking log, got %+v (%v)", report, err)
	}
}

// Several processes write one database at once: incidents, notifications,
// ranking feedback and trims. None may see "database is locked", shared
// notifications are queued once, and the ranking event chain verifies.
func TestProcessesWritingOneDatabaseAtOnceKeepItConsistent(t *testing.T) {
	if testing.Short() {
		t.Skip("starts helper processes")
	}
	db := filepath.Join(t.TempDir(), "incidents.db")
	const procs = 4
	waitHelpers(t, startHelpers(t, procs, "write", db, strconv.Itoa))

	s, err := Open(db)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()
	for _, dest := range []string{"webhook", "slack"} {
		var dup int
		if err := s.db.QueryRow(`SELECT COUNT(*) FROM (SELECT fingerprint FROM outbox WHERE destination = ? AND status = ? GROUP BY fingerprint HAVING COUNT(*) > 1)`, dest, OutboxPending).Scan(&dup); err != nil || dup != 0 {
			t.Fatalf("expected each shared fingerprint queued once for %s, %d were queued more than once (%v)", dest, dup, err)
		}
		var rows int
		if err := s.db.QueryRow(`SELECT COUNT(*) FROM outbox WHERE destination = ?`, dest).Scan(&rows); err != nil || rows != 4 {
			t.Fatalf("expected 4 rows for %s, got %d (%v)", dest, rows, err)
		}
	}
	report, err := s.RankingLedger(ctx)
	if err != nil || !report.Verified || report.UnrecordedLabels != 0 || report.AlteredLabels != 0 {
		t.Fatalf("expected a verified ranking log after concurrent appends, got %+v (%v)", report, err)
	}
	if report.LabelEvents != procs*12 {
		t.Fatalf("expected %d label events, got %d", procs*12, report.LabelEvents)
	}
	recs, err := s.List(ctx, ListFilter{})
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != procs*4 {
		t.Fatalf("expected %d incidents, got %d", procs*4, len(recs))
	}
}
