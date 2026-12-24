package incidentstore

import (
	"context"
	"errors"
	"sort"
	"sync"
	"time"
)

// OutboxSend delivers one outbox row. ctx ends when the drain's time
// budget does, so a destination that hangs is cut off with the drain.
type OutboxSend func(ctx context.Context, destination, event string, payload []byte) error

// Defaults of an OutboxDrainer field left at zero.
const (
	DefaultOutboxMaxAttempts = 5
	DefaultOutboxConcurrency = 4
	DefaultOutboxBackoffBase = 30 * time.Second
	DefaultOutboxBackoffMax  = 5 * time.Minute
)

// OutboxDrainer delivers the Pending rows of the outbox. One drain:
//
//   - keeps the order of each destination: its rows go oldest first, one
//     at a time, and the first failure stops that destination for the rest
//     of the drain, so a later row never overtakes an earlier one;
//   - drains destinations at the same time, at most Concurrency at once,
//     so a destination that hangs never holds up the others;
//   - ends after Budget, wherever it is: rows not tried stay Pending and
//     keep their attempt count;
//   - after a failure, skips that destination until its backoff (Base,
//     doubling per failed drain, at most Max) has passed. The backoff lives
//     in this value, so it is per process: a restart tries again at once.
//
// A row that fails is retried by a later drain until MaxAttempts, then it
// is Dead. Rows only skipped (backoff, budget, an earlier failure of the
// same destination) keep their attempt count. A send the budget cuts off
// counts as a failure only when it started with at least half the budget
// left: the destination was slow. One that started late (it waited for a
// slot, or for its earlier rows) was cut off by the clock, not by the
// destination, so its row stays Pending as if untried. The same holds for
// every send in flight when ctx ends: the caller stopped the drain.
// Drain is safe for concurrent use, but one drain at a time is the
// intended use.
type OutboxDrainer struct {
	Store       *Store
	MaxAttempts int
	Concurrency int
	// Budget bounds one drain; zero means only ctx bounds it.
	Budget      time.Duration
	BackoffBase time.Duration
	BackoffMax  time.Duration

	mu    sync.Mutex
	state map[string]*outboxBackoff
}

type outboxBackoff struct {
	failures int
	retryAt  time.Time
}

// OutboxDestinationResult is what one drain did for one destination.
type OutboxDestinationResult struct {
	Destination string
	Sent        int
	Dead        int
	// Pending is how many rows of the destination are still queued.
	Pending int
	// Err is the delivery error that stopped the destination; nil when
	// every row was sent or the destination was not tried.
	Err error
	// Deferred means the destination was not tried: its backoff from an
	// earlier failure runs until RetryAt.
	Deferred bool
	// OutOfTime means the drain's budget, or ctx, ended before every row
	// was sent or failed; the rows left keep their attempt count.
	OutOfTime bool
	// RetryAt is when a failed or deferred destination is tried again.
	RetryAt time.Time
}

// OutboxDrainResult sums one drain. Destinations lists every destination
// with Pending rows at the start, by name.
type OutboxDrainResult struct {
	Sent, Dead   int
	Destinations []OutboxDestinationResult
}

type outboxRow struct {
	id, destination, event, payload string
	attempts                        int
}

func (d *OutboxDrainer) maxAttempts() int {
	if d.MaxAttempts < 1 {
		return DefaultOutboxMaxAttempts
	}
	return d.MaxAttempts
}

func (d *OutboxDrainer) concurrency() int {
	if d.Concurrency < 1 {
		return DefaultOutboxConcurrency
	}
	return d.Concurrency
}

// backoff is the wait after the nth consecutive failed drain (n >= 1).
func (d *OutboxDrainer) backoff(n int) time.Duration {
	base, ceiling := d.BackoffBase, d.BackoffMax
	if base <= 0 {
		base = DefaultOutboxBackoffBase
	}
	if ceiling <= 0 {
		ceiling = DefaultOutboxBackoffMax
	}
	wait := base
	for i := 1; i < n && wait < ceiling; i++ {
		wait *= 2
	}
	return min(wait, ceiling)
}

// retryAt reports when destination may be tried again, if it is in
// backoff at now.
func (d *OutboxDrainer) retryAt(destination string, now time.Time) (time.Time, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if st := d.state[destination]; st != nil && now.Before(st.retryAt) {
		return st.retryAt, true
	}
	return time.Time{}, false
}

func (d *OutboxDrainer) record(destination string, failed bool, now time.Time) time.Time {
	d.mu.Lock()
	defer d.mu.Unlock()
	if !failed {
		delete(d.state, destination)
		return time.Time{}
	}
	if d.state == nil {
		d.state = map[string]*outboxBackoff{}
	}
	st := d.state[destination]
	if st == nil {
		st = &outboxBackoff{}
		d.state[destination] = st
	}
	st.failures++
	st.retryAt = now.Add(d.backoff(st.failures))
	return st.retryAt
}

// Drain makes one delivery pass over the Pending rows (see OutboxDrainer).
// now stamps the rows and starts the backoffs. The error is a database
// error; delivery errors are in the per-destination results.
func (d *OutboxDrainer) Drain(ctx context.Context, now time.Time, send OutboxSend) (OutboxDrainResult, error) {
	var res OutboxDrainResult
	if d.Store == nil {
		return res, errors.New("outbox drainer has no store")
	}
	rows, err := d.Store.db.QueryContext(ctx, `SELECT id, destination, event, payload, attempts FROM outbox WHERE status = ? ORDER BY created_at ASC, rowid ASC`, OutboxPending)
	if err != nil {
		return res, err
	}
	byDestination := map[string][]outboxRow{}
	if err := eachRow(rows, func() error {
		var r outboxRow
		if err := rows.Scan(&r.id, &r.destination, &r.event, &r.payload, &r.attempts); err != nil {
			return err
		}
		byDestination[r.destination] = append(byDestination[r.destination], r)
		return nil
	}); err != nil {
		return res, err
	}
	names := make([]string, 0, len(byDestination))
	for name := range byDestination {
		names = append(names, name)
	}
	sort.Strings(names)

	sendCtx := ctx
	if d.Budget > 0 {
		var cancel context.CancelFunc
		sendCtx, cancel = context.WithTimeout(ctx, d.Budget)
		defer cancel()
	}
	results := make([]OutboxDestinationResult, len(names))
	errs := make([]error, len(names))
	slots := make(chan struct{}, d.concurrency())
	var wg sync.WaitGroup
	for i, name := range names {
		pending := byDestination[name]
		results[i] = OutboxDestinationResult{Destination: name, Pending: len(pending)}
		if at, waiting := d.retryAt(name, now); waiting {
			results[i].Deferred, results[i].RetryAt = true, at
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			select {
			case slots <- struct{}{}:
				defer func() { <-slots }()
			case <-sendCtx.Done():
				results[i].OutOfTime = true
				return
			}
			errs[i] = d.drainDestination(ctx, sendCtx, now, pending, send, &results[i])
		}()
	}
	wg.Wait()
	res.Destinations = results
	for _, r := range results {
		res.Sent += r.Sent
		res.Dead += r.Dead
	}
	return res, errors.Join(errs...)
}

// drainDestination sends the rows of one destination in order until one
// fails or sendCtx ends. Database writes ignore the end of ctx and of the
// budget: a send that happened is always recorded.
func (d *OutboxDrainer) drainDestination(ctx, sendCtx context.Context, now time.Time, pending []outboxRow, send OutboxSend, r *OutboxDestinationResult) error {
	ts := now.UTC().Format(time.RFC3339Nano)
	dbCtx := context.WithoutCancel(ctx)
	for _, p := range pending {
		if sendCtx.Err() != nil {
			r.OutOfTime = true
			return nil
		}
		started := time.Now()
		sendErr := send(sendCtx, p.destination, p.event, []byte(p.payload))
		if sendErr == nil {
			if _, err := d.Store.db.ExecContext(dbCtx, `UPDATE outbox SET status = ?, updated_at = ? WHERE id = ?`, OutboxSent, ts, p.id); err != nil {
				return err
			}
			r.Sent++
			r.Pending--
			continue
		}
		// The sender reduces its error to a short reason, so whether the
		// drain's own time ran out is read from sendCtx, not the error.
		if sendCtx.Err() != nil && !d.slowDestination(ctx, sendCtx, started) {
			r.OutOfTime = true
			return nil
		}
		attempts := p.attempts + 1
		status := OutboxPending
		if attempts >= d.maxAttempts() {
			status = OutboxDead
		}
		if _, err := d.Store.db.ExecContext(dbCtx, `UPDATE outbox SET status = ?, attempts = ?, last_error = ?, updated_at = ? WHERE id = ?`, status, attempts, sendErr.Error(), ts, p.id); err != nil {
			return err
		}
		if status == OutboxDead {
			r.Dead++
			r.Pending--
		}
		r.Err = sendErr
		r.RetryAt = d.record(p.destination, true, now)
		return nil
	}
	d.record(r.Destination, false, now)
	return nil
}

// slowDestination reports whether a send that sendCtx cut off is the
// destination's failure: the budget, not the caller, ended it, and the
// send started with at least half the budget left.
func (d *OutboxDrainer) slowDestination(ctx, sendCtx context.Context, started time.Time) bool {
	if ctx.Err() != nil || d.Budget <= 0 {
		return false
	}
	deadline, ok := sendCtx.Deadline()
	return ok && deadline.Sub(started) >= d.Budget/2
}
