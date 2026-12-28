package incidentstore

import (
	"context"
	"database/sql"
	"errors"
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
	// DefaultOutboxSendTimeout bounds one send of a drain without a Budget.
	DefaultOutboxSendTimeout = 5 * time.Minute
	// outboxClaimMargin is how long a claim outlives the longest send it
	// covers, for the database write that follows the send.
	outboxClaimMargin = time.Minute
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
//
// Before sending a row the drain claims it in the database: one UPDATE
// that succeeds only while the row is Pending and no other drain's claim
// is current. Two drains, in one process or in two processes sharing the
// --db file, therefore never send the same row. A drain that finds the
// next row of a destination claimed leaves the destination to the drain
// holding it (Claimed), so a later row never overtakes it. A claim lasts
// the longest send (Budget, or DefaultOutboxSendTimeout without one) plus
// a minute; a drain that dies mid-send leaves its row to be claimed again
// when the claim expires, so a delivery is at least once, never lost.
// Drain is safe for concurrent use.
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
	// Claimed means another drain, in this process or another one, was
	// sending the destination's next row; this drain left the rest to it.
	Claimed bool
}

// OutboxDrainResult sums one drain. Destinations lists every destination
// with Pending rows at the start, by name.
type OutboxDrainResult struct {
	Sent, Dead   int
	Destinations []OutboxDestinationResult
}

type outboxRow struct {
	rowid           int64
	id, destination string
}

func (d *OutboxDrainer) maxAttempts() int {
	if d.MaxAttempts < 1 {
		return DefaultOutboxMaxAttempts
	}
	return d.MaxAttempts
}

// sendTimeout is the longest one send may run: the budget, or
// DefaultOutboxSendTimeout without one.
func (d *OutboxDrainer) sendTimeout() time.Duration {
	if d.Budget > 0 {
		return d.Budget
	}
	return DefaultOutboxSendTimeout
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
	// Rows go in the order they were queued: rowid, which the write lock
	// assigns in insert order even across processes. created_at would not
	// do: RFC 3339 drops trailing zeros of the fraction, so its text does
	// not sort as time within a second.
	// The pass covers the rows queued up to now (rowid <= last), so rows
	// queued during it wait for the next one, and memory does not grow with
	// the queue: only a count per destination is read here, and each
	// destination reads its rows outboxPageSize at a time as it sends them.
	var last sql.NullInt64
	if err := d.Store.db.QueryRowContext(ctx, `SELECT MAX(rowid) FROM outbox`).Scan(&last); err != nil {
		return res, err
	}
	rows, err := d.Store.db.QueryContext(ctx, `SELECT destination, COUNT(*) FROM outbox WHERE status = ? AND rowid <= ? GROUP BY destination ORDER BY destination`, OutboxPending, last.Int64)
	if err != nil {
		return res, err
	}
	var names []string
	counts := map[string]int{}
	if err := eachRow(rows, func() error {
		var name string
		var n int
		if err := rows.Scan(&name, &n); err != nil {
			return err
		}
		names = append(names, name)
		counts[name] = n
		return nil
	}); err != nil {
		return res, err
	}

	sendCtx := ctx
	if d.Budget > 0 {
		var cancel context.CancelFunc
		sendCtx, cancel = context.WithTimeout(ctx, d.Budget)
		defer cancel()
	}
	owner, err := randomOutboxID()
	if err != nil {
		return res, err
	}
	results := make([]OutboxDestinationResult, len(names))
	errs := make([]error, len(names))
	slots := make(chan struct{}, d.concurrency())
	var wg sync.WaitGroup
	for i, name := range names {
		results[i] = OutboxDestinationResult{Destination: name, Pending: counts[name]}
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
			errs[i] = d.drainDestination(ctx, sendCtx, now, owner, name, last.Int64, send, &results[i])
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

// drainDestination sends the rows of one destination queued up to rowid
// last, in order, until one fails, one is claimed by another drain, or
// sendCtx ends. Database writes ignore the end of ctx and of the budget: a
// send that happened is always recorded.
func (d *OutboxDrainer) drainDestination(ctx, sendCtx context.Context, now time.Time, owner, destination string, last int64, send OutboxSend, r *OutboxDestinationResult) error {
	ts := now.UTC().Format(time.RFC3339Nano)
	dbCtx := context.WithoutCancel(ctx)
	for after := int64(0); ; {
		page, err := d.pendingPage(dbCtx, destination, after, last)
		if err != nil {
			return err
		}
		if len(page) == 0 {
			break
		}
		after = page[len(page)-1].rowid
		done, err := d.sendPage(ctx, sendCtx, dbCtx, now, ts, owner, page, send, r)
		if err != nil || done {
			return err
		}
	}
	d.record(r.Destination, false, now)
	return nil
}

// outboxPageSize is how many rows of one destination a drain reads at once.
const outboxPageSize = 256

// pendingPage lists, in queue order, up to outboxPageSize Pending rows of
// destination with after < rowid <= last.
func (d *OutboxDrainer) pendingPage(ctx context.Context, destination string, after, last int64) ([]outboxRow, error) {
	rows, err := d.Store.db.QueryContext(ctx, `SELECT rowid, id FROM outbox WHERE status = ? AND destination = ? AND rowid > ? AND rowid <= ? ORDER BY rowid ASC LIMIT ?`, OutboxPending, destination, after, last, outboxPageSize)
	if err != nil {
		return nil, err
	}
	var page []outboxRow
	err = eachRow(rows, func() error {
		r := outboxRow{destination: destination}
		if err := rows.Scan(&r.rowid, &r.id); err != nil {
			return err
		}
		page = append(page, r)
		return nil
	})
	return page, err
}

// sendPage sends one page; done means the destination stops for this
// drain (a failure, a claim by another drain, or the end of sendCtx).
func (d *OutboxDrainer) sendPage(ctx, sendCtx, dbCtx context.Context, now time.Time, ts, owner string, pending []outboxRow, send OutboxSend, r *OutboxDestinationResult) (bool, error) {
	for _, p := range pending {
		if sendCtx.Err() != nil {
			r.OutOfTime = true
			return true, nil
		}
		attempts, event, payload, claimed, err := d.claim(dbCtx, owner, p.id)
		if err != nil {
			return true, err
		}
		if !claimed {
			r.Claimed = true
			return true, nil
		}
		started := time.Now()
		rowCtx, cancel := context.WithTimeout(sendCtx, d.sendTimeout())
		sendErr := send(rowCtx, p.destination, event, payload)
		cancel()
		if sendErr == nil {
			if _, err := d.Store.db.ExecContext(dbCtx, `UPDATE outbox SET status = ?, updated_at = ?, claim_owner = NULL, claim_until = NULL WHERE id = ?`, OutboxSent, ts, p.id); err != nil {
				return true, err
			}
			r.Sent++
			r.Pending--
			continue
		}
		// The sender reduces its error to a short reason, so whether the
		// drain's own time ran out is read from sendCtx, not the error.
		if sendCtx.Err() != nil && !d.slowDestination(ctx, sendCtx, started) {
			r.OutOfTime = true
			return true, d.release(dbCtx, owner, p.id)
		}
		attempts++
		status := OutboxPending
		if attempts >= d.maxAttempts() {
			status = OutboxDead
		}
		if _, err := d.Store.db.ExecContext(dbCtx, `UPDATE outbox SET status = ?, attempts = ?, last_error = ?, updated_at = ?, claim_owner = NULL, claim_until = NULL WHERE id = ? AND claim_owner = ?`, status, attempts, sendErr.Error(), ts, p.id, owner); err != nil {
			return true, err
		}
		if status == OutboxDead {
			r.Dead++
			r.Pending--
		}
		r.Err = sendErr
		r.RetryAt = d.record(p.destination, true, now)
		return true, nil
	}
	return false, nil
}

// claim takes row id for owner when it is still Pending and no other
// drain's claim is current, and returns its attempt count as stored now
// (another drain may have tried it since this drain listed it), its event
// and its payload. Claims
// are stamped with the wall clock, not the drain's now, so they compare
// across processes.
func (d *OutboxDrainer) claim(ctx context.Context, owner, id string) (attempts int, event string, payload []byte, ok bool, err error) {
	at := time.Now()
	until := at.Add(d.sendTimeout() + outboxClaimMargin).UnixNano()
	err = d.Store.db.QueryRowContext(ctx, `UPDATE outbox SET claim_owner = ?, claim_until = ? WHERE id = ? AND status = ? AND (claim_until IS NULL OR claim_until <= ?) RETURNING attempts, event, payload`, owner, until, id, OutboxPending, at.UnixNano()).Scan(&attempts, &event, &payload)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, "", nil, false, nil
	}
	if err != nil {
		return 0, "", nil, false, err
	}
	return attempts, event, payload, true, nil
}

// release gives up owner's claim on row id without recording an attempt.
func (d *OutboxDrainer) release(ctx context.Context, owner, id string) error {
	_, err := d.Store.db.ExecContext(ctx, `UPDATE outbox SET claim_owner = NULL, claim_until = NULL WHERE id = ? AND claim_owner = ?`, id, owner)
	return err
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
