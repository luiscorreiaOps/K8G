package incidentstore

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
)

// TestOutboxDrainPagesALongQueueInOrder pins that a queue longer than one
// page is still sent whole and in order, and that rows queued while a
// drain runs wait for the next drain, so a busy producer cannot keep one
// drain going forever.
func TestOutboxDrainPagesALongQueueInOrder(t *testing.T) {
	s := openOutboxStore(t)
	t0 := time.Date(2026, 12, 11, 10, 0, 0, 0, time.UTC)
	n := 2*outboxPageSize + 7
	enqueueN(t, s, "webhook", n, t0)
	enqueueN(t, s, "slack", 3, t0)

	var mu sync.Mutex
	got := map[string][]string{}
	extra := 0
	d := &OutboxDrainer{Store: s}
	res, err := d.Drain(context.Background(), t0.Add(time.Second), func(ctx context.Context, destination, _ string, payload []byte) error {
		mu.Lock()
		got[destination] = append(got[destination], string(payload))
		queue := destination == "webhook" && extra < 2
		if destination == "webhook" {
			extra++
		}
		mu.Unlock()
		if queue {
			return s.EnqueueNotification(ctx, "webhook", fmt.Sprintf("late-%d", extra), "incident", []byte(`{"late":true}`), t0)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Sent != n+3 || len(got["webhook"]) != n {
		t.Fatalf("sent %d (webhook %d), want %d (webhook %d)", res.Sent, len(got["webhook"]), n+3, n)
	}
	for i, p := range got["webhook"] {
		if p != fmt.Sprintf(`{"n":%d}`, i) {
			t.Fatalf("row %d sent as %s: order lost across pages", i, p)
		}
	}
	if pending, err := s.CountOutbox(context.Background(), OutboxPending); err != nil || pending != 2 {
		t.Fatalf("rows queued during the drain: %d pending (%v), want 2 left for the next drain", pending, err)
	}
}

// TestOutboxPageReadsOnlyItsDestination pins the index the page query
// uses, so the rows of a destination that is down are not scanned to find
// another destination's next page.
func TestOutboxPageReadsOnlyItsDestination(t *testing.T) {
	s := openOutboxStore(t)
	rows, err := s.db.Query(`EXPLAIN QUERY PLAN SELECT rowid, id FROM outbox WHERE status = ? AND destination = ? AND rowid > ? AND rowid <= ? ORDER BY rowid ASC LIMIT ?`, OutboxPending, "webhook", 0, 10, outboxPageSize)
	if err != nil {
		t.Fatal(err)
	}
	var plan []string
	if err := eachRow(rows, func() error {
		var id, parent, unused int
		var detail string
		if err := rows.Scan(&id, &parent, &unused, &detail); err != nil {
			return err
		}
		plan = append(plan, detail)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(plan, "; ")
	if !strings.Contains(joined, "idx_outbox_status_destination (status=? AND destination=? AND rowid>? AND rowid<?)") {
		t.Fatalf("page query plan %q does not seek by status, destination and rowid", joined)
	}
}
