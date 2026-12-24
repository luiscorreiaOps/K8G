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
