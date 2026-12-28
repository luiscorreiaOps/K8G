package console

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/tui"
)

// TestLeavingWaitsForWorkToStop pins the quit path of Run: once the
// console's context is cancelled, it waits for the background work loop
// started (a k8g command it must see killed), and never longer than the
// limit.
func TestLeavingWaitsForWorkToStop(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	m := newModel(ctx, newState(&fakeSource{}, tui.Caps{}))
	var stopped atomic.Bool
	m.inflight.Add(1)
	go func() {
		defer m.inflight.Done()
		<-ctx.Done()
		time.Sleep(50 * time.Millisecond)
		stopped.Store(true)
	}()
	cancel()
	m.stopInflight(2 * time.Second)
	if !stopped.Load() {
		t.Fatal("leaving did not wait for the running work to stop")
	}

	stuck := newModel(context.Background(), newState(&fakeSource{}, tui.Caps{}))
	stuck.inflight.Add(1)
	defer stuck.inflight.Done()
	start := time.Now()
	stuck.stopInflight(100 * time.Millisecond)
	if took := time.Since(start); took > time.Second {
		t.Fatalf("work that never stops held the exit for %s", took)
	}
}
