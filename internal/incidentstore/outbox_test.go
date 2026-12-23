package incidentstore

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
)

func openOutboxStore(t *testing.T) *Store {
	t.Helper()
	path := filepath.Join(t.TempDir(), "outbox.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func TestEnqueueThenDrainDeliversAndMarksSent(t *testing.T) {
	s := openOutboxStore(t)
	ctx := context.Background()
	t0 := time.Date(2026, 12, 11, 10, 0, 0, 0, time.UTC)

	if err := s.EnqueueNotification(ctx, "webhook", "inc-1", "incident", []byte(`{"id":"inc-1"}`), t0); err != nil {
		t.Fatal(err)
	}
	var delivered []string
	sent, dead, err := s.DrainOutbox(ctx, 3, t0.Add(time.Second), func(destination, event string, payload []byte) error {
		delivered = append(delivered, destination+":"+event)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if sent != 1 || dead != 0 {
		t.Fatalf("expected 1 sent 0 dead, got sent=%d dead=%d", sent, dead)
	}
	if len(delivered) != 1 || delivered[0] != "webhook:incident" {
		t.Fatalf("expected the real destination/event to reach send, got %v", delivered)
	}
	rows, err := s.ListOutbox(ctx, OutboxFilter{Status: OutboxSent})
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].Status != OutboxSent {
		t.Fatalf("expected exactly 1 sent row, got %+v", rows)
	}
}

func TestDrainRetriesThenDeadLettersAfterMaxAttempts(t *testing.T) {
	s := openOutboxStore(t)
	ctx := context.Background()
	t0 := time.Date(2026, 12, 11, 10, 0, 0, 0, time.UTC)

	if err := s.EnqueueNotification(ctx, "webhook", "inc-1", "incident", []byte(`{}`), t0); err != nil {
		t.Fatal(err)
	}
	failing := func(destination, event string, payload []byte) error { return errors.New("destination unreachable") }

	for i := 0; i < 2; i++ {
		sent, dead, err := s.DrainOutbox(ctx, 3, t0.Add(time.Duration(i+1)*time.Second), failing)
		if err != nil {
			t.Fatal(err)
		}
		if sent != 0 || dead != 0 {
			t.Fatalf("attempt %d: expected 0 sent 0 dead (still under budget), got sent=%d dead=%d", i, sent, dead)
		}
	}
	// Third failing attempt reaches maxAttempts=3.
	sent, dead, err := s.DrainOutbox(ctx, 3, t0.Add(3*time.Second), failing)
	if err != nil {
		t.Fatal(err)
	}
	if sent != 0 || dead != 1 {
		t.Fatalf("expected the row to be dead-lettered on the 3rd failure, got sent=%d dead=%d", sent, dead)
	}
	rows, err := s.ListOutbox(ctx, OutboxFilter{Status: OutboxDead})
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].Attempts != 3 || rows[0].LastError == "" {
		t.Fatalf("expected 1 dead row with attempts=3 and a recorded error, got %+v", rows)
	}

	// A further drain must not touch an already-Dead row.
	sent, dead, err = s.DrainOutbox(ctx, 3, t0.Add(4*time.Second), failing)
	if err != nil {
		t.Fatal(err)
	}
	if sent != 0 || dead != 0 {
		t.Fatalf("expected drain to skip an already-dead row, got sent=%d dead=%d", sent, dead)
	}
}

func TestRetryDeadLetterResetsAttemptsAndAllowsRedelivery(t *testing.T) {
	s := openOutboxStore(t)
	ctx := context.Background()
	t0 := time.Date(2026, 12, 11, 10, 0, 0, 0, time.UTC)

	if err := s.EnqueueNotification(ctx, "webhook", "inc-1", "incident", []byte(`{}`), t0); err != nil {
		t.Fatal(err)
	}
	failing := func(destination, event string, payload []byte) error { return errors.New("down") }
	if _, _, err := s.DrainOutbox(ctx, 1, t0.Add(time.Second), failing); err != nil {
		t.Fatal(err)
	}
	dead, err := s.ListOutbox(ctx, OutboxFilter{Status: OutboxDead})
	if err != nil || len(dead) != 1 {
		t.Fatalf("expected exactly 1 dead row, got %v %v", dead, err)
	}

	if err := s.RetryDeadLetter(ctx, dead[0].ID, t0.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	succeeding := func(destination, event string, payload []byte) error { return nil }
	sent, _, err := s.DrainOutbox(ctx, 1, t0.Add(2*time.Minute), succeeding)
	if err != nil {
		t.Fatal(err)
	}
	if sent != 1 {
		t.Fatalf("expected the retried row to be delivered, got sent=%d", sent)
	}
}

func TestRetryDeadLetterRejectsUnknownOrNonDeadID(t *testing.T) {
	s := openOutboxStore(t)
	ctx := context.Background()
	t0 := time.Date(2026, 12, 11, 10, 0, 0, 0, time.UTC)
	if err := s.RetryDeadLetter(ctx, "does-not-exist", t0); err == nil {
		t.Fatal("expected retrying an unknown ID to fail")
	}
	if err := s.EnqueueNotification(ctx, "webhook", "inc-1", "incident", []byte(`{}`), t0); err != nil {
		t.Fatal(err)
	}
	pending, err := s.ListOutbox(ctx, OutboxFilter{Status: OutboxPending})
	if err != nil || len(pending) != 1 {
		t.Fatalf("expected exactly 1 pending row, got %v %v", pending, err)
	}
	if err := s.RetryDeadLetter(ctx, pending[0].ID, t0); err == nil {
		t.Fatal("expected retrying a non-dead row to be rejected")
	}
}

// TestRecurringFingerprintGetsAFreshRowOnceTheFirstIsTerminal checks that a
// reopened incident with the same fingerprint is notified again.
func TestRecurringFingerprintGetsAFreshRowOnceTheFirstIsTerminal(t *testing.T) {
	s := openOutboxStore(t)
	ctx := context.Background()
	t0 := time.Date(2026, 12, 11, 10, 0, 0, 0, time.UTC)

	if err := s.EnqueueNotification(ctx, "webhook", "inc-1", "incident", []byte(`{"state":"first"}`), t0); err != nil {
		t.Fatal(err)
	}
	// Enqueueing again while the first is still pending must not create
	// a duplicate row.
	if err := s.EnqueueNotification(ctx, "webhook", "inc-1", "incident", []byte(`{"state":"duplicate"}`), t0.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	all, err := s.ListOutbox(ctx, OutboxFilter{})
	if err != nil || len(all) != 1 {
		t.Fatalf("expected still exactly 1 row while the first is pending, got %v %v", all, err)
	}

	succeeding := func(destination, event string, payload []byte) error { return nil }
	if _, _, err := s.DrainOutbox(ctx, 3, t0.Add(2*time.Second), succeeding); err != nil {
		t.Fatal(err)
	}

	// The incident recurs under the same fingerprint; the prior row is
	// Sent, so a new enqueue must create a new row.
	if err := s.EnqueueNotification(ctx, "webhook", "inc-1", "incident", []byte(`{"state":"reopened"}`), t0.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	all, err = s.ListOutbox(ctx, OutboxFilter{})
	if err != nil || len(all) != 2 {
		t.Fatalf("expected a fresh row after the first reached a terminal state, got %v %v", all, err)
	}
	pending, err := s.ListOutbox(ctx, OutboxFilter{Status: OutboxPending})
	if err != nil || len(pending) != 1 || string(pending[0].Payload) != `{"state":"reopened"}` {
		t.Fatalf("expected exactly 1 fresh pending row for the reopened incident, got %v %v", pending, err)
	}
}

// TestEnqueueNotificationOnceSkipsPendingAndSentButRetriesDead checks that
// a fingerprint is delivered once: a Pending or Sent row suppresses a new
// one, a Dead row does not.
func TestEnqueueNotificationOnceSkipsPendingAndSentButRetriesDead(t *testing.T) {
	s := openOutboxStore(t)
	ctx := context.Background()
	t0 := time.Date(2026, 12, 11, 10, 0, 0, 0, time.UTC)

	enqueue := func(fp string, at time.Time) bool {
		t.Helper()
		ok, err := s.EnqueueNotificationOnce(ctx, "slack", fp, "incident", []byte(`{}`), at)
		if err != nil {
			t.Fatal(err)
		}
		return ok
	}
	if !enqueue("inc-1", t0) {
		t.Fatal("expected the first enqueue to record a row")
	}
	if enqueue("inc-1", t0.Add(time.Second)) {
		t.Fatal("expected a pending row to suppress a second one")
	}
	if _, _, err := s.DrainOutbox(ctx, 3, t0.Add(2*time.Second), func(string, string, []byte) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if enqueue("inc-1", t0.Add(time.Minute)) {
		t.Fatal("expected a sent row to suppress a re-send of the same fingerprint")
	}

	if !enqueue("inc-2", t0) {
		t.Fatal("expected the first enqueue of inc-2 to record a row")
	}
	failing := func(string, string, []byte) error { return errors.New("down") }
	if _, dead, err := s.DrainOutbox(ctx, 1, t0.Add(time.Second), failing); err != nil || dead != 1 {
		t.Fatalf("expected inc-2 dead-lettered, got dead=%d err=%v", dead, err)
	}
	if !enqueue("inc-2", t0.Add(time.Hour)) {
		t.Fatal("expected a dead row not to suppress a new attempt")
	}
}

// TestIncidentNotificationFingerprintChangesOnlyOnReopen checks that the
// fingerprint is stable while an incident stays open and changes once it
// resolved and came back.
func TestIncidentNotificationFingerprintChangesOnlyOnReopen(t *testing.T) {
	s := openOutboxStore(t)
	ctx := context.Background()
	t0 := time.Date(2026, 12, 11, 10, 0, 0, 0, time.UTC)
	inc := domain.Incident{ID: "inc-1", Severity: "warning", Resource: domain.ResourceRef{Kind: "Pod", Namespace: "demo", Name: "web"}}
	fingerprint := func() string {
		t.Helper()
		fp, err := s.IncidentNotificationFingerprint(ctx, inc.ID)
		if err != nil {
			t.Fatal(err)
		}
		return fp
	}
	if err := s.Upsert(ctx, "c", "demo", []domain.Incident{inc}, t0, true, ""); err != nil {
		t.Fatal(err)
	}
	if err := s.Upsert(ctx, "c", "demo", []domain.Incident{inc}, t0.Add(time.Minute), true, ""); err != nil {
		t.Fatal(err)
	}
	if got := fingerprint(); got != "inc-1" {
		t.Fatalf("expected the plain incident ID while it stays open, got %q", got)
	}
	if err := s.Upsert(ctx, "c", "demo", nil, t0.Add(2*time.Minute), true, ""); err != nil {
		t.Fatal(err)
	}
	if err := s.Upsert(ctx, "c", "demo", []domain.Incident{inc}, t0.Add(3*time.Minute), true, ""); err != nil {
		t.Fatal(err)
	}
	if got := fingerprint(); got != "inc-1#reopen-1" {
		t.Fatalf("expected a new fingerprint after the incident reopened, got %q", got)
	}
}
