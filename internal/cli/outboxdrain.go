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

// Outbox drain bounds for watch: destinations drained at once, and the
// longest backoff of a destination that keeps failing.
const (
	outboxConcurrency = 4
	outboxBackoffMax  = 5 * time.Minute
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

	mu      sync.Mutex
	running bool
	wg      sync.WaitGroup
}

func newWatchOutbox(store *incidentstore.Store, interval time.Duration, send incidentstore.OutboxSend, log *logx.Logger, dbPath string) *watchOutbox {
	return &watchOutbox{
		drainer: &incidentstore.OutboxDrainer{Store: store, MaxAttempts: outboxMaxAttempts, Concurrency: outboxConcurrency, Budget: interval, BackoffBase: interval, BackoffMax: outboxBackoffMax},
		send:    send,
		log:     log,
		dbPath:  dbPath,
	}
}

// start begins a drain unless one is still running; then the rows wait
// for the next sample's drain. It reports whether a drain started.
func (w *watchOutbox) start(ctx context.Context, now time.Time) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.running {
		w.log.Debugf("outbox: the previous delivery pass is still running; queued notifications wait for the next sample")
		return false
	}
	w.running = true
	w.wg.Add(1)
	go func() {
		defer w.wg.Done()
		defer func() {
			w.mu.Lock()
			w.running = false
			w.mu.Unlock()
		}()
		res, err := w.drainer.Drain(context.WithoutCancel(ctx), now, w.send)
		logOutboxDrain(w.log, res, err, w.dbPath)
	}()
	return true
}

// wait returns when the running drain, if any, has ended (at most one
// budget later).
func (w *watchOutbox) wait() { w.wg.Wait() }

// logOutboxDrain writes one line per destination that had work, and one
// for dead-lettered rows. Lines name the destination, never its URL.
func logOutboxDrain(log *logx.Logger, res incidentstore.OutboxDrainResult, err error, dbPath string) {
	for _, d := range res.Destinations {
		switch {
		case d.Deferred:
			log.Debugf("outbox: %s: %d notification(s) queued; next try after %s (backoff after a failed delivery)", d.Destination, d.Pending, d.RetryAt.UTC().Format(time.RFC3339))
		case d.Err != nil:
			log.Warnf("outbox: %s: delivered %d, %d still queued: %s; next try after %s", d.Destination, d.Sent, d.Pending, d.Err, d.RetryAt.UTC().Format(time.RFC3339))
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
