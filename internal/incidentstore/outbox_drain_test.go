package incidentstore

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"
)

func enqueueN(t *testing.T, s *Store, destination string, n int, at time.Time) {
	t.Helper()
	for i := 0; i < n; i++ {
		if err := s.EnqueueNotification(context.Background(), destination, fmt.Sprintf("%s-%d", destination, i), "incident", []byte(fmt.Sprintf(`{"n":%d}`, i)), at); err != nil {
			t.Fatal(err)
		}
	}
}

func outboxAttempts(t *testing.T, s *Store, destination string) map[string]int {
	t.Helper()
	rows, err := s.ListOutbox(context.Background(), OutboxFilter{})
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]int{}
	for _, r := range rows {
		if r.Destination == destination {
			out[r.Fingerprint+"/"+r.Status] = r.Attempts
		}
	}
	return out
}

func TestOutboxDrainerKeepsOrderAndStopsDestinationAtFirstFailure(t *testing.T) {
	s := openOutboxStore(t)
	t0 := time.Date(2026, 12, 11, 10, 0, 0, 0, time.UTC)
	enqueueN(t, s, "webhook", 4, t0)

	var got []string
	d := &OutboxDrainer{Store: s, MaxAttempts: 3}
	res, err := d.Drain(context.Background(), t0.Add(time.Second), func(_ context.Context, _, _ string, payload []byte) error {
		got = append(got, string(payload))
		if len(got) == 2 {
			return errors.New("status 503")
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(got) != `[{"n":0} {"n":1}]` {
		t.Fatalf("rows must go oldest first and stop at the first failure, sent %v", got)
	}
	if res.Sent != 1 || len(res.Destinations) != 1 || res.Destinations[0].Pending != 3 || res.Destinations[0].Err == nil {
		t.Fatalf("unexpected result %+v", res)
	}
	attempts := outboxAttempts(t, s, "webhook")
	if attempts["webhook-1/pending"] != 1 || attempts["webhook-2/pending"] != 0 || attempts["webhook-3/pending"] != 0 {
		t.Fatalf("only the failed row may count an attempt, got %v", attempts)
	}
}

func TestOutboxDrainerHangingDestinationDoesNotHoldUpOthers(t *testing.T) {
	s := openOutboxStore(t)
	t0 := time.Date(2026, 12, 11, 10, 0, 0, 0, time.UTC)
	enqueueN(t, s, "webhook", 5, t0)
	enqueueN(t, s, "slack", 5, t0)

	var mu sync.Mutex
	delivered := map[string]int{}
	d := &OutboxDrainer{Store: s, MaxAttempts: 10, Budget: 300 * time.Millisecond}
	started := time.Now()
	res, err := d.Drain(context.Background(), t0.Add(time.Second), func(ctx context.Context, destination, _ string, _ []byte) error {
		if destination == "webhook" {
			<-ctx.Done() // a destination that accepts and never answers
			return ctx.Err()
		}
		mu.Lock()
		delivered[destination]++
		mu.Unlock()
		return nil
	})
	elapsed := time.Since(started)
	if err != nil {
		t.Fatal(err)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("drain took %s; the budget is 300ms", elapsed)
	}
	if delivered["slack"] != 5 || res.Sent != 5 {
		t.Fatalf("the healthy destination must be drained, got %v (%+v)", delivered, res)
	}
	attempts := outboxAttempts(t, s, "webhook")
	total := 0
	for _, n := range attempts {
		total += n
	}
	if total != 1 {
		t.Fatalf("a hanging destination costs one attempt per drain, got %v", attempts)
	}
}

func TestOutboxDrainerBacksOffAFailingDestination(t *testing.T) {
	s := openOutboxStore(t)
	t0 := time.Date(2026, 12, 11, 10, 0, 0, 0, time.UTC)
	enqueueN(t, s, "webhook", 1, t0)
	calls := 0
	failing := func(context.Context, string, string, []byte) error { calls++; return errors.New("connection refused") }
	d := &OutboxDrainer{Store: s, MaxAttempts: 10, BackoffBase: 10 * time.Second, BackoffMax: 25 * time.Second}

	now := t0.Add(time.Second)
	res, _ := d.Drain(context.Background(), now, failing)
	if calls != 1 || !res.Destinations[0].RetryAt.Equal(now.Add(10*time.Second)) {
		t.Fatalf("first failure: calls=%d retryAt=%s", calls, res.Destinations[0].RetryAt)
	}
	res, _ = d.Drain(context.Background(), now.Add(5*time.Second), failing)
	if calls != 1 || !res.Destinations[0].Deferred {
		t.Fatalf("a destination in backoff must not be tried, calls=%d %+v", calls, res.Destinations[0])
	}
	now = now.Add(10 * time.Second)
	res, _ = d.Drain(context.Background(), now, failing)
	if calls != 2 || !res.Destinations[0].RetryAt.Equal(now.Add(20*time.Second)) {
		t.Fatalf("second failure doubles the wait: calls=%d retryAt=%s", calls, res.Destinations[0].RetryAt)
	}
	now = now.Add(20 * time.Second)
	res, _ = d.Drain(context.Background(), now, failing)
	if !res.Destinations[0].RetryAt.Equal(now.Add(25 * time.Second)) {
		t.Fatalf("the wait is capped at BackoffMax, retryAt=%s", res.Destinations[0].RetryAt)
	}
	now = now.Add(25 * time.Second)
	if _, err := d.Drain(context.Background(), now, func(context.Context, string, string, []byte) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if rows, _ := s.ListOutbox(context.Background(), OutboxFilter{Status: OutboxSent}); len(rows) != 1 {
		t.Fatalf("delivery after the backoff must succeed, sent rows %d", len(rows))
	}
}

func TestOutboxDrainerLeavesUntriedRowsWhenTheBudgetEnds(t *testing.T) {
	s := openOutboxStore(t)
	t0 := time.Date(2026, 12, 11, 10, 0, 0, 0, time.UTC)
	enqueueN(t, s, "webhook", 3, t0)
	d := &OutboxDrainer{Store: s, MaxAttempts: 10, Budget: 50 * time.Millisecond}
	res, err := d.Drain(context.Background(), t0.Add(time.Second), func(ctx context.Context, _, _ string, _ []byte) error {
		time.Sleep(80 * time.Millisecond) // slower than the budget, but it answers
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	r := res.Destinations[0]
	if r.Sent != 1 || r.Pending != 2 || !r.OutOfTime || r.Err != nil {
		t.Fatalf("expected one row sent and two left untried, got %+v", r)
	}
	for k, n := range outboxAttempts(t, s, "webhook") {
		if n != 0 {
			t.Fatalf("an untried row must keep its attempt count, %s has %d", k, n)
		}
	}
}

func TestOutboxDrainerBoundsConcurrentDestinations(t *testing.T) {
	s := openOutboxStore(t)
	t0 := time.Date(2026, 12, 11, 10, 0, 0, 0, time.UTC)
	for _, dest := range []string{"a", "b", "c", "d", "e", "f"} {
		enqueueN(t, s, dest, 2, t0)
	}
	var mu sync.Mutex
	active, peak := 0, 0
	d := &OutboxDrainer{Store: s, Concurrency: 2}
	if _, err := d.Drain(context.Background(), t0.Add(time.Second), func(context.Context, string, string, []byte) error {
		mu.Lock()
		active++
		peak = max(peak, active)
		mu.Unlock()
		time.Sleep(10 * time.Millisecond)
		mu.Lock()
		active--
		mu.Unlock()
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if peak > 2 {
		t.Fatalf("at most 2 destinations may be drained at once, saw %d", peak)
	}
}

// A destination that gets its slot late, when the budget is nearly spent,
// is cut off by the clock: its row must not count an attempt, or a healthy
// destination's rows would go dead behind a slow neighbour.
func TestOutboxDrainerLateSlotCutOffIsNotAFailure(t *testing.T) {
	s := openOutboxStore(t)
	t0 := time.Date(2026, 12, 11, 10, 0, 0, 0, time.UTC)
	enqueueN(t, s, "a", 1, t0)
	enqueueN(t, s, "b", 1, t0)
	// Whichever destination gets the one slot first takes 300ms of the
	// 400ms budget; the other, which needs 200ms, starts with 100ms left.
	var mu sync.Mutex
	var order []string
	d := &OutboxDrainer{Store: s, MaxAttempts: 1, Concurrency: 1, Budget: 400 * time.Millisecond}
	res, err := d.Drain(context.Background(), t0.Add(time.Second), func(ctx context.Context, destination, _ string, _ []byte) error {
		mu.Lock()
		order = append(order, destination)
		first := len(order) == 1
		mu.Unlock()
		need := 200 * time.Millisecond
		if first {
			need = 300 * time.Millisecond
		}
		select {
		case <-time.After(need):
			return nil
		case <-ctx.Done():
			return errors.New("timed out") // reduced, as the real sender does
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(order) != 2 {
		t.Fatalf("both destinations must get the slot in turn, got %v", order)
	}
	byName := map[string]OutboxDestinationResult{}
	for _, r := range res.Destinations {
		byName[r.Destination] = r
	}
	early, late := byName[order[0]], byName[order[1]]
	if early.Sent != 1 {
		t.Fatalf("the destination served first must be delivered, got %+v", early)
	}
	if late.Err != nil || !late.OutOfTime || late.Pending != 1 || late.Dead != 0 {
		t.Fatalf("the late destination was cut off by the budget, not by its own failure: %+v", late)
	}
	if got := outboxAttempts(t, s, order[1]); got[order[1]+"-0/pending"] != 0 || len(got) != 1 {
		t.Fatalf("the late row must stay pending with no attempt, got %v", got)
	}
	rows, err := s.ListOutbox(context.Background(), OutboxFilter{Status: OutboxPending})
	if err != nil || len(rows) != 1 || rows[0].LastError != "" {
		t.Fatalf("no error may be recorded for an untried row: %+v %v", rows, err)
	}
	// No backoff either: the next drain tries it at once.
	if res, _ := d.Drain(context.Background(), t0.Add(2*time.Second), func(context.Context, string, string, []byte) error { return nil }); res.Sent != 1 {
		t.Fatalf("the late row must be tried by the next drain, got %+v", res)
	}
}

// A caller that stops the drain (Ctrl-C) cuts its sends off; the rows in
// flight stay pending without an attempt, and a send that succeeded is
// still recorded.
func TestOutboxDrainerStoppedByCallerKeepsRowsPending(t *testing.T) {
	s := openOutboxStore(t)
	t0 := time.Date(2026, 12, 11, 10, 0, 0, 0, time.UTC)
	enqueueN(t, s, "webhook", 2, t0)
	ctx, cancel := context.WithCancel(context.Background())
	calls := 0
	d := &OutboxDrainer{Store: s, MaxAttempts: 1, Budget: time.Minute}
	res, err := d.Drain(ctx, t0.Add(time.Second), func(ctx context.Context, _, _ string, _ []byte) error {
		calls++
		if calls == 1 {
			cancel() // the stop arrives once the first row is delivered
			return nil
		}
		<-ctx.Done()
		return errors.New("cancelled")
	})
	if err != nil {
		t.Fatal(err)
	}
	r := res.Destinations[0]
	if r.Sent != 1 || r.Err != nil || r.Dead != 0 || !r.OutOfTime || r.Pending != 1 {
		t.Fatalf("expected one row sent and one left pending, got %+v", r)
	}
	if got := outboxAttempts(t, s, "webhook"); got["webhook-0/sent"] != 0 || got["webhook-1/pending"] != 0 || len(got) != 2 {
		t.Fatalf("rows after a stop: %v", got)
	}
}

// A row another drain is sending is left to it; once that drain's claim
// has expired (it died mid-send), the row is claimed and sent again.
func TestOutboxDrainerLeavesAClaimedRowAndTakesItOverWhenTheClaimExpires(t *testing.T) {
	s := openOutboxStore(t)
	t0 := time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)
	enqueueN(t, s, "webhook", 2, t0)
	future := time.Now().Add(time.Hour).UnixNano()
	if _, err := s.db.Exec(`UPDATE outbox SET claim_owner = 'other', claim_until = ? WHERE fingerprint = 'webhook-0'`, future); err != nil {
		t.Fatal(err)
	}
	var sent []string
	send := func(_ context.Context, _, _ string, payload []byte) error {
		sent = append(sent, string(payload))
		return nil
	}
	d := &OutboxDrainer{Store: s}
	res, err := d.Drain(context.Background(), t0, send)
	if err != nil {
		t.Fatal(err)
	}
	if len(sent) != 0 || !res.Destinations[0].Claimed {
		t.Fatalf("a row claimed by another drain must hold back its destination, sent %v, result %+v", sent, res)
	}
	past := time.Now().Add(-time.Second).UnixNano()
	if _, err := s.db.Exec(`UPDATE outbox SET claim_until = ? WHERE fingerprint = 'webhook-0'`, past); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Drain(context.Background(), t0, send); err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(sent) != `[{"n":0} {"n":1}]` {
		t.Fatalf("an expired claim must be taken over, in order, sent %v", sent)
	}
}

// A send the budget cuts off releases its claim, so the next drain of the
// same process tries the row at once instead of after the claim expires.
func TestOutboxDrainerReleasesTheClaimOfARowCutOffByTheBudget(t *testing.T) {
	s := openOutboxStore(t)
	t0 := time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)
	enqueueN(t, s, "webhook", 1, t0)
	d := &OutboxDrainer{Store: s, Budget: 50 * time.Millisecond}
	ctx, cancel := context.WithCancel(context.Background())
	res, err := d.Drain(ctx, t0, func(ctx context.Context, _, _ string, _ []byte) error {
		cancel() // the caller stops the drain mid-send
		<-ctx.Done()
		return ctx.Err()
	})
	if err != nil || !res.Destinations[0].OutOfTime {
		t.Fatalf("expected the send cut off, got %+v (%v)", res, err)
	}
	var claimed int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM outbox WHERE claim_owner IS NOT NULL`).Scan(&claimed); err != nil || claimed != 0 {
		t.Fatalf("expected the claim released, %d row(s) still claimed (%v)", claimed, err)
	}
	res, err = d.Drain(context.Background(), t0, func(context.Context, string, string, []byte) error { return nil })
	if err != nil || res.Sent != 1 {
		t.Fatalf("expected the next drain to send the row, got %+v (%v)", res, err)
	}
}
