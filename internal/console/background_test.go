package console

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/tui"
)

// panicSource panics inside background work, as a bug in a collector or
// an analyzer would.
type panicSource struct {
	*fakeSource
	scanPanics, invPanics bool
}

func (p *panicSource) Snapshot(ctx context.Context) (*Snapshot, error) {
	if p.scanPanics {
		panic("index out of range [3] with length 3")
	}
	return p.fakeSource.Snapshot(ctx)
}

func (p *panicSource) Investigate(ctx context.Context, snap *Snapshot, t string) (domain.Report, error) {
	if p.invPanics {
		panic("nil map \x1b[31mwrite")
	}
	return p.fakeSource.Investigate(ctx, snap, t)
}

// blockingSource collects until its context ends, like a slow cluster.
type blockingSource struct {
	*fakeSource
	started chan struct{}
	once    sync.Once
	ended   chan error
}

func (b *blockingSource) Snapshot(ctx context.Context) (*Snapshot, error) {
	b.once.Do(func() { close(b.started) })
	<-ctx.Done()
	b.ended <- ctx.Err()
	return nil, ctx.Err()
}

func TestBackgroundPanicBecomesAnError(t *testing.T) {
	src := &panicSource{fakeSource: fixture(t), scanPanics: true}
	m := start(t, src, caps[0], 100, 30)
	if len(st(m).running) != 0 {
		t.Fatalf("a crashed collection must not leave the console busy: %v", st(m).running)
	}
	if v := view(m); !strings.Contains(v, "Collection failed") || !strings.Contains(v, "internal error") {
		t.Fatalf("a panic while collecting must be shown as a failed collection:\n%s", v)
	}
	src.scanPanics = false
	m = drive(t, m, key("r"))
	if st(m).snap == nil {
		t.Fatal("r must retry after a crashed collection")
	}
	src.invPanics = true
	m = drive(t, m, key("i"))
	m = drive(t, m, key("1"))
	if len(st(m).running) != 0 {
		t.Fatalf("a crashed investigation must not leave the console busy: %v", st(m).running)
	}
	if v := view(m); !strings.Contains(v, "failed after") || !strings.Contains(v, "internal error") {
		t.Fatalf("a panic while investigating must be shown:\n%s", v)
	}
	checkFrame(t, m, 100, 30)
}

// TestLoopSurvivesPanickingWork runs the real event loop: a panic in a
// background goroutine would otherwise end the process with the terminal
// still in raw mode.
func TestLoopSurvivesPanickingWork(t *testing.T) {
	src := &panicSource{fakeSource: fixture(t), scanPanics: true}
	input := make(chan []byte, 4)
	var out strings.Builder
	m := newModel(context.Background(), newState(src, tui.Caps{}))
	done := make(chan error, 1)
	go func() { done <- loop(context.Background(), m, input, nil, func() (int, int) { return 100, 30 }, &out) }()
	time.Sleep(150 * time.Millisecond)
	input <- []byte("q")
	time.Sleep(50 * time.Millisecond)
	input <- []byte("y")
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the loop did not quit")
	}
	if !strings.Contains(out.String(), "internal error") {
		t.Fatal("the crash must be drawn as an error")
	}
}

// TestPerformRecoversAnyWork covers work added later without its own guard.
func TestPerformRecoversAnyWork(t *testing.T) {
	msg := perform(func() any { panic("boom \x1b]0;title\a") })
	m := start(t, fixture(t), caps[0], 100, 30)
	st(m).begin("investigate", "x", "investigating x", time.Now())
	m.update(msg)
	if len(st(m).running) != 0 || !strings.Contains(st(m).flash, "internal error") || strings.ContainsRune(st(m).flash, 0x1b) {
		t.Fatalf("running %v flash %q", st(m).running, st(m).flash)
	}
	if got := perform(func() any { return tickMsg{} }); got != (tickMsg{}) {
		t.Fatalf("perform changed a normal result: %#v", got)
	}
}

// TestQuitWhileCollecting: q and Ctrl+C work during a collection, and Run's
// context (the model's) ends the collection when the console quits.
func TestQuitWhileCollecting(t *testing.T) {
	for _, quit := range []string{"q y", "\x03"} {
		src := &blockingSource{fakeSource: fixture(t), started: make(chan struct{}), ended: make(chan error, 1)}
		ctx, cancel := context.WithCancel(context.Background())
		input := make(chan []byte, 4)
		var out strings.Builder
		m := newModel(ctx, newState(src, tui.Caps{}))
		done := make(chan error, 1)
		go func() { done <- loop(ctx, m, input, nil, func() (int, int) { return 100, 30 }, &out) }()
		<-src.started
		for _, k := range strings.Fields(quit) {
			input <- []byte(k)
			time.Sleep(30 * time.Millisecond)
		}
		select {
		case err := <-done:
			if err != nil {
				t.Fatal(err)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("%q did not quit during a collection", quit)
		}
		cancel() // what Run does on return
		select {
		case <-src.ended:
		case <-time.After(3 * time.Second):
			t.Fatal("quitting must cancel the running collection")
		}
	}
}

// TestScopeChangeWaitsForCollection: :ns during a collection is refused,
// so the header never shows a scope the data on screen was not taken with.
func TestScopeChangeWaitsForCollection(t *testing.T) {
	src := fixture(t)
	m := start(t, src, caps[0], 100, 30)
	st(m).begin("scan", "", "collecting", time.Now())
	m = typeText(t, m, ":ns kube-system")
	m = drive(t, m, key("enter"))
	if len(src.scopeSeen) != 0 {
		t.Fatalf("scope changed during a collection: %q", src.scopeSeen)
	}
	if !strings.Contains(st(m).flash, "collecting") || !strings.Contains(st(m).flash, "still running") {
		t.Fatalf("flash %q", st(m).flash)
	}
	st(m).running = nil
	m = typeText(t, m, ":ns kube-system")
	drive(t, m, key("enter"))
	if len(src.scopeSeen) != 1 || src.scope != "kube-system" {
		t.Fatalf("scope not changed after the collection: %q", src.scopeSeen)
	}
}

// TestInvestigationOverANewerSnapshotDoesNotOpen checks that an
// investigation that finishes after the screen moved to a newer snapshot
// says so instead of opening the old result as current.
func TestInvestigationOverANewerSnapshotDoesNotOpen(t *testing.T) {
	m := start(t, fixture(t), caps[0], 120, 30)
	old := st(m).snap
	next := *old
	st(m).setSnapshot(&next)
	m.update(investigationMsg{id: 1, target: "demo/Pod/x", snap: old})
	if len(st(m).stack) != 0 {
		t.Fatal("a stale investigation opened a page")
	}
	if v := stripStyle(m.view()); !strings.Contains(v, "older snapshot") {
		t.Fatalf("no notice for the stale investigation:\n%s", v)
	}
}
