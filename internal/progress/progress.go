// Package progress carries real progress from long work (the cluster
// collection) to whoever shows it (the console's loading bar), through the
// context, so no signature between them changes.
package progress

import (
	"context"
	"sync"
)

// Step is how far the work is: Done of Total steps, and what it does now.
// Done never exceeds Total, and Done only grows within one piece of work.
type Step struct {
	Done, Total int
	What        string
}

// Fraction is Done/Total in [0, 1]; 0 when Total is not known yet.
func (s Step) Fraction() float64 {
	if s.Total <= 0 {
		return 0
	}
	f := float64(s.Done) / float64(s.Total)
	return min(max(f, 0), 1)
}

type key struct{}

// Func receives each step. It is called from the worker's goroutine and
// must not block.
type Func func(Step)

// With returns ctx carrying fn; work under it reports to fn.
func With(ctx context.Context, fn Func) context.Context {
	if fn == nil {
		return ctx
	}
	return context.WithValue(ctx, key{}, fn)
}

// Without returns ctx with no Func: work under it reports to nobody, so
// its own counts cannot mix into the caller's.
func Without(ctx context.Context) context.Context {
	return context.WithValue(ctx, key{}, Func(nil))
}

// Report sends st to the Func of ctx, if any: for work that counts its
// steps itself.
func Report(ctx context.Context, st Step) {
	if fn, _ := ctx.Value(key{}).(Func); fn != nil {
		fn(st)
	}
}

// Tracker counts steps for one piece of work and reports them in order.
// The zero of a context without a Func is a Tracker that reports nothing.
type Tracker struct {
	mu    sync.Mutex
	fn    Func
	done  int
	total int
}

// Start returns a tracker for work of total steps under ctx.
func Start(ctx context.Context, total int) *Tracker {
	fn, _ := ctx.Value(key{}).(Func)
	t := &Tracker{fn: fn, total: max(total, 1)}
	t.report("")
	return t
}

// Begin says what the next step does, before it runs.
func (t *Tracker) Begin(what string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.reportLocked(what)
}

// Next marks one step done.
func (t *Tracker) Next() {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.done < t.total {
		t.done++
	}
	t.reportLocked("")
}

// Finish marks every step done.
func (t *Tracker) Finish() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.done = t.total
	t.reportLocked("")
}

func (t *Tracker) report(what string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.reportLocked(what)
}

func (t *Tracker) reportLocked(what string) {
	if t.fn != nil {
		t.fn(Step{Done: t.done, Total: t.total, What: what})
	}
}
