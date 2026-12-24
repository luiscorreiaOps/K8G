package cli

import (
	"context"
	"errors"
	"net"
	"net/url"
	"sync"
	"syscall"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/evidence"
	"github.com/luiscorreiaOps/K8G/internal/incidentstore"
	"github.com/luiscorreiaOps/K8G/internal/logx"
)

// Outbox drain bounds for watch: destinations drained at once, the
// longest backoff of a destination that keeps failing, and how long a
// delivery pass may go on once watch is asked to stop (SIGINT, SIGTERM):
// enough for a send in flight to finish, never a whole interval.
const (
	outboxConcurrency = 4
	outboxBackoffMax  = 5 * time.Minute
	outboxStopGrace   = 10 * time.Second
)

// deliveryReason is a short, URL-free description of a delivery error, for
// logs and the outbox's last_error: a destination URL can be the
// credential itself.
func deliveryReason(err error) string {
	var ne net.Error
	switch {
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &ne) && ne.Timeout():
		return "timed out"
	case errors.Is(err, context.Canceled):
		return "cancelled"
	case errors.Is(err, syscall.ECONNREFUSED):
		return "connection refused"
	case errors.Is(err, syscall.ECONNRESET):
		return "connection reset"
	}
	var ue *url.Error
	if errors.As(err, &ue) {
		err = ue.Err
	}
	return evidence.SafeText(err.Error(), 200)
}

// watchOutbox drains the outbox of 'watch --db' in the background, one
// drain at a time, so a slow or hanging destination never delays a sample.
// Each drain gets the sampling interval as its budget and as its backoff
// base, so a drain ends before the next sample would start one.
type watchOutbox struct {
	drainer *incidentstore.OutboxDrainer
	send    incidentstore.OutboxSend
	log     *logx.Logger
	dbPath  string
	// grace is how long a pass goes on after ctx ends (outboxStopGrace).
	grace time.Duration

	mu      sync.Mutex
	running bool
	// skipped is set when a sample found the previous pass still running:
	// the rows that sample queued have not been read by any pass yet.
	skipped bool
	wg      sync.WaitGroup
}

func newWatchOutbox(store *incidentstore.Store, interval time.Duration, send incidentstore.OutboxSend, log *logx.Logger, dbPath string) *watchOutbox {
	return &watchOutbox{
		drainer: &incidentstore.OutboxDrainer{Store: store, MaxAttempts: outboxMaxAttempts, Concurrency: outboxConcurrency, Budget: interval, BackoffBase: interval, BackoffMax: outboxBackoffMax},
		send:    send,
		log:     log,
		dbPath:  dbPath,
		grace:   outboxStopGrace,
	}
}

// start begins a drain unless one is still running; then the rows wait
// for the next sample's drain, or for finish. It reports whether a drain
// started.
func (w *watchOutbox) start(ctx context.Context, now time.Time) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.running {
		w.skipped = true
		w.log.Debugf("outbox: the previous delivery pass is still running; queued notifications wait for the next sample")
		return false
	}
	w.running, w.skipped = true, false
	w.wg.Add(1)
	go func() {
		defer w.wg.Done()
		defer func() {
			w.mu.Lock()
			w.running = false
			w.mu.Unlock()
		}()
		w.drain(ctx, now)
	}()
	return true
}

// drain runs one delivery pass, bounded by the budget. When ctx ends
// (watch is stopping) the pass gets w.grace more, then its sends are cut
// off; their rows stay queued without an attempt.
func (w *watchOutbox) drain(ctx context.Context, now time.Time) {
	drainCtx, cancel := graceContext(ctx, w.grace)
	defer cancel()
	res, err := w.drainer.Drain(drainCtx, now, w.send)
	logOutboxDrain(w.log, res, err, w.dbPath, ctx.Err() != nil)
}

// graceContext is a context that ends grace after parent does, or when
// its cancel function is called.
func graceContext(parent context.Context, grace time.Duration) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(context.WithoutCancel(parent))
	stop := context.AfterFunc(parent, func() {
		t := time.NewTimer(grace)
		defer t.Stop()
		select {
		case <-t.C:
			cancel()
		case <-ctx.Done():
		}
	})
	return ctx, func() { stop(); cancel() }
}

// wait returns when the running drain, if any, has ended (at most one
// budget later, or the grace period once ctx has ended).
func (w *watchOutbox) wait() { w.wg.Wait() }

// finish ends the deliveries of a watch run: it waits for the running
// pass, runs one last pass (bounded by the budget) when a sample's rows
// were never read because its pass was skipped, and warns about rows
// still queued. A run stopped on request skips the last pass.
func (w *watchOutbox) finish(ctx context.Context) {
	w.wait()
	w.mu.Lock()
	skipped := w.skipped
	w.skipped = false
	w.mu.Unlock()
	if skipped && ctx.Err() == nil {
		w.drain(ctx, time.Now().UTC())
	}
	pending, err := w.drainer.Store.CountOutbox(context.WithoutCancel(ctx), incidentstore.OutboxPending)
	if err != nil {
		w.log.Warnf("outbox: cannot count queued notifications: %s", storageError(err))
		return
	}
	if pending > 0 {
		w.log.Warnf("%d notification(s) still queued in --db; the next 'k8g watch --db %s' delivers them (see 'k8g outbox list --db %s --status pending')", pending, w.dbPath, w.dbPath)
	}
}

// logOutboxDrain writes one line per destination that had work, and one
// for dead-lettered rows. Lines name the destination, never its URL.
// stopped means watch was asked to stop during the pass.
func logOutboxDrain(log *logx.Logger, res incidentstore.OutboxDrainResult, err error, dbPath string, stopped bool) {
	for _, d := range res.Destinations {
		switch {
		case d.Deferred:
			log.Debugf("outbox: %s: %d notification(s) queued; next try after %s (backoff after a failed delivery)", d.Destination, d.Pending, d.RetryAt.UTC().Format(time.RFC3339))
		case d.Err != nil:
			log.Warnf("outbox: %s: delivered %d, %d still queued: %s; next try after %s", d.Destination, d.Sent, d.Pending, d.Err, d.RetryAt.UTC().Format(time.RFC3339))
		case d.Claimed:
			log.Debugf("outbox: %s: delivered %d; the next notification is being sent by another delivery pass (another k8g process on this --db), left to it", d.Destination, d.Sent)
		case d.OutOfTime && stopped:
			log.Infof("outbox: %s: delivered %d, %d still queued (watch stopped during delivery)", d.Destination, d.Sent, d.Pending)
		case d.OutOfTime:
			log.Infof("outbox: %s: delivered %d, %d still queued for the next sample (time budget of this pass used up)", d.Destination, d.Sent, d.Pending)
		case d.Sent > 0:
			log.Infof("outbox: %s: delivered %d notification(s)", d.Destination, d.Sent)
		}
	}
	if err != nil {
		log.Warnf("outbox drain failed: %s", storageError(err))
	}
	if res.Dead > 0 {
		log.Warnf("%d notification(s) dead-lettered after %d attempts; see 'k8g outbox list --db %s --status dead'", res.Dead, outboxMaxAttempts, dbPath)
	}
}
