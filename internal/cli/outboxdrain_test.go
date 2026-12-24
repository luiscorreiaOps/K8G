package cli

import (
	"bytes"
	"context"
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/incidentstore"
	"github.com/luiscorreiaOps/K8G/internal/logx"
)

func watchOutboxForTest(t *testing.T, budget time.Duration, send incidentstore.OutboxSend) (*watchOutbox, *incidentstore.Store, *bytes.Buffer) {
	t.Helper()
	store, err := incidentstore.Open(filepath.Join(t.TempDir(), "o.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	var logs bytes.Buffer
	w := newWatchOutbox(store, budget, send, logx.New(&syncWriter{w: &logs}, logx.Options{Level: logx.Debug}), "o.db")
	return w, store, &logs
}

// syncWriter serializes writes of the background drain and the test.
type syncWriter struct {
	mu sync.Mutex
	w  *bytes.Buffer
}

func (s *syncWriter) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.w.Write(p)
}

func enqueueOutbox(t *testing.T, store *incidentstore.Store, destination, fingerprint string) {
	t.Helper()
	if err := store.EnqueueNotification(context.Background(), destination, fingerprint, "incident", []byte(`{"id":"`+fingerprint+`"}`), time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
}

func countOutbox(t *testing.T, store *incidentstore.Store, status string) int {
	t.Helper()
	n, err := store.CountOutbox(context.Background(), status)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// The last sample's start is skipped while a pass still runs; finish must
// deliver what that sample queued instead of leaving it for another run.
func TestWatchOutboxFinishDeliversRowsOfASkippedPass(t *testing.T) {
	release := make(chan struct{})
	var mu sync.Mutex
	var sent []string
	send := func(ctx context.Context, _, _ string, payload []byte) error {
		mu.Lock()
		first := len(sent) == 0
		sent = append(sent, string(payload))
		mu.Unlock()
		if first {
			<-release
		}
		return nil
	}
	w, store, logs := watchOutboxForTest(t, time.Minute, send)
	enqueueOutbox(t, store, "webhook", "inc-1")
	if !w.start(context.Background(), time.Now().UTC()) {
		t.Fatal("the first pass must start")
	}
	for {
		mu.Lock()
		n := len(sent)
		mu.Unlock()
		if n == 1 {
			break
		}
		time.Sleep(time.Millisecond)
	}
	enqueueOutbox(t, store, "webhook", "inc-2")
	if w.start(context.Background(), time.Now().UTC()) {
		t.Fatal("a pass must not start while another runs")
	}
	close(release)
	w.finish(context.Background())
	if got := countOutbox(t, store, incidentstore.OutboxSent); got != 2 {
		t.Fatalf("finish must deliver the skipped sample's row, sent %d (%v)", got, sent)
	}
	if strings.Contains(logs.String(), "still queued in --db") {
		t.Fatalf("nothing is left queued, yet finish warned: %s", logs)
	}
}

func TestWatchOutboxFinishWarnsAboutRowsLeftQueued(t *testing.T) {
	w, store, logs := watchOutboxForTest(t, time.Minute, func(context.Context, string, string, []byte) error {
		return errors.New("connection refused")
	})
	enqueueOutbox(t, store, "webhook", "inc-1")
	enqueueOutbox(t, store, "slack", "inc-1")
	w.start(context.Background(), time.Now().UTC())
	w.finish(context.Background())
	out := logs.String()
	if !strings.Contains(out, "WARN") || !strings.Contains(out, "2 notification(s) still queued in --db") || !strings.Contains(out, "k8g watch --db o.db") {
		t.Fatalf("finish must warn how many rows stay queued and how they are sent: %s", out)
	}
}

// Ctrl-C during a pass: the pass gets a short grace, not a whole interval,
// and the row in flight stays pending without an attempt.
func TestWatchOutboxStopsShortlyAfterCancellation(t *testing.T) {
	w, store, logs := watchOutboxForTest(t, time.Hour, func(ctx context.Context, _, _ string, _ []byte) error {
		<-ctx.Done() // a destination that never answers
		return errors.New("cancelled")
	})
	w.grace = 50 * time.Millisecond
	enqueueOutbox(t, store, "webhook", "inc-1")
	ctx, cancel := context.WithCancel(context.Background())
	w.start(ctx, time.Now().UTC())
	time.Sleep(20 * time.Millisecond)
	stopAt := time.Now()
	cancel()
	w.finish(ctx)
	if waited := time.Since(stopAt); waited > 5*time.Second {
		t.Fatalf("stopping waited %s; the grace is 50ms and the budget an hour", waited)
	}
	rows, err := store.ListOutbox(context.Background(), incidentstore.OutboxFilter{})
	if err != nil || len(rows) != 1 {
		t.Fatalf("rows: %+v %v", rows, err)
	}
	if rows[0].Status != incidentstore.OutboxPending || rows[0].Attempts != 0 || rows[0].LastError != "" {
		t.Fatalf("a send cut off by the stop must leave its row pending and untried, got %+v", rows[0])
	}
	if out := logs.String(); !strings.Contains(out, "watch stopped during delivery") || !strings.Contains(out, "1 notification(s) still queued") {
		t.Fatalf("the stop must be logged with the rows left queued: %s", out)
	}
}

// A pass running when the stop arrives may finish within the grace: the
// send in flight is not cut off at once.
func TestWatchOutboxGraceLetsASendInFlightFinish(t *testing.T) {
	w, store, _ := watchOutboxForTest(t, time.Hour, func(ctx context.Context, _, _ string, _ []byte) error {
		select {
		case <-time.After(100 * time.Millisecond):
			return nil
		case <-ctx.Done():
			return errors.New("cancelled")
		}
	})
	w.grace = 5 * time.Second
	enqueueOutbox(t, store, "webhook", "inc-1")
	ctx, cancel := context.WithCancel(context.Background())
	w.start(ctx, time.Now().UTC())
	cancel()
	w.finish(ctx)
	if got := countOutbox(t, store, incidentstore.OutboxSent); got != 1 {
		t.Fatalf("the send in flight must complete within the grace, sent %d", got)
	}
}
