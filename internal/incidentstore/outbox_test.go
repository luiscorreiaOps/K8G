package incidentstore

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"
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

// TestRecurringFingerprintGetsAFreshRowOnceTheFirstIsTerminal reproduces
// the exact gap this package closes: a resolved-then-reopened incident
// under the SAME fingerprint must be notified again, not suppressed
// forever by its own already-delivered row.
func TestRecurringFingerprintGetsAFreshRowOnceTheFirstIsTerminal(t *testing.T) {
	s := openOutboxStore(t)
	ctx := context.Background()
	t0 := time.Date(2026, 12, 11, 10, 0, 0, 0, time.UTC)

	if err := s.EnqueueNotification(ctx, "webhook", "inc-1", "incident", []byte(`{"state":"first"}`), t0); err != nil {
		t.Fatal(err)
	}
	// Enqueueing again while the first is still PENDING must not create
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

	// The incident "recurs" (resolved, then reopened) under the same
	// fingerprint -- now that the prior row is terminal (Sent), a new
	// enqueue must create a genuinely new row, not be swallowed.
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
