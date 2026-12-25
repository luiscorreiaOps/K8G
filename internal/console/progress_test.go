// Adversarial test fixtures used to validate LLM response safety.
// Payloads are synthetic and must never be executed.

package console

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/charmbracelet/x/ansi"
	"github.com/luiscorreiaOps/K8G/internal/progress"
	"github.com/luiscorreiaOps/K8G/internal/tui"
)

// steppingSource collects like the real collector: it reports one step
// per list through the context, and waits for the test between steps.
type steppingSource struct {
	*fakeSource
	whats []string
	next  chan struct{} // one receive per step
	at    chan int      // the step just reported
	back  bool          // also report an older step after each one
}

func (s *steppingSource) Snapshot(ctx context.Context) (*Snapshot, error) {
	tr := progress.Start(ctx, len(s.whats))
	for i, w := range s.whats {
		<-s.next
		tr.Begin(w)
		tr.Next()
		if s.back && i > 0 {
			// A late, older step must not move the bar back.
			fn := reporterOf(ctx)
			fn(progress.Step{Done: i - 1, Total: len(s.whats), What: "late"})
		}
		s.at <- i + 1
	}
	<-s.next
	return s.fakeSource.Snapshot(ctx)
}

// reporterOf reaches the context's progress func through a tracker of
// one step, the only public way in.
func reporterOf(ctx context.Context) func(progress.Step) {
	return func(st progress.Step) {
		tr := progress.Start(ctx, st.Total)
		for range st.Done {
			tr.Next()
		}
	}
}

func barOf(t *testing.T, m *model, c tui.Caps) (fill, track int, line string) {
	t.Helper()
	g := c.G()
	for _, l := range strings.Split(stripStyle(m.view()), "\n") {
		trim := strings.Trim(strings.TrimSpace(l), "[]")
		if trim != "" && strings.Trim(trim, g.Bar+g.BarEmpty) == "" {
			return strings.Count(trim, g.Bar), strings.Count(trim, g.BarEmpty), l
		}
	}
	t.Fatalf("no bar:\n%s", stripStyle(m.view()))
	return
}

// The intro's bar sweeps back and forth while the line under it says,
// from the real steps, what is read and N of M, the count never going
// back; after the last list it says analyzing. ASCII draws it with # and .
func TestIntroBarFollowsRealProgress(t *testing.T) {
	for _, c := range []tui.Caps{caps[0], {Color: false, Unicode: false}} {
		src := &steppingSource{fakeSource: fixture(t), whats: []string{"reading pods in shop", "reading services in shop", "reading nodes", "reading events in shop"}, next: make(chan struct{}), at: make(chan int), back: true}
		m := newModel(context.Background(), newState(src, c))
		m.update(sizeMsg{100, 30})
		cmds := m.start()
		done := make(chan any)
		go func() { done <- cmds[0]() }()
		if f, tr, _ := barOf(t, m, c); f+tr != introBar || f == 0 && tr == 0 {
			t.Fatalf("bar width %d+%d", f, tr)
		}
		if v := stripStyle(m.view()); strings.Contains(v, " of 4") {
			t.Fatalf("numbers before any step:\n%s", v)
		}
		last := 0
		for i := range 4 {
			src.next <- struct{}{}
			<-src.at
			m.update(tickMsg{})
			if fill, track, _ := barOf(t, m, c); fill != introRun || fill+track != introBar {
				t.Fatalf("%v step %d: the bar is %d+%d cells, want a %d-cell sweep", c, i+1, fill, track, introRun)
			}
			v := stripStyle(m.view())
			if i < 3 {
				n := 0
				fmt.Sscanf(v[strings.Index(v, src.whats[i])+len(src.whats[i]):], "%d", &n)
				if n < last || n != i+1 {
					t.Fatalf("step %d says %d of 4 after %d:\n%s", i+1, n, last, v)
				}
				last = n
			}
			if i < 3 && !strings.Contains(v, src.whats[i]) {
				t.Fatalf("step %d does not say what it reads:\n%s", i+1, v)
			}
			if i < 3 && !strings.Contains(v, " of 4") {
				t.Fatalf("no N of M:\n%s", v)
			}
		}
		if v := stripStyle(m.view()); !strings.Contains(v, doneText) {
			t.Fatalf("after the last list it analyzes:\n%s", v)
		}
		if !c.Unicode {
			if _, _, l := barOf(t, m, c); !strings.Contains(l, "[") || !strings.Contains(l, "#") {
				t.Fatalf("ascii bar: %q", l)
			}
		}
		src.next <- struct{}{}
		runCmds(m, []cmd{func() any { return <-done }}, 0)
		if m.intro || m.prog != nil {
			t.Fatal("the intro or its progress stayed after the collection")
		}
	}
}

// The bar sweeps: its block moves with time. Without progress (a saved
// file) there is no number; a step's text is sanitized and cut.
func TestIntroBarIndeterminateAndSanitized(t *testing.T) {
	m := newModel(context.Background(), newState(fixture(t), caps[0]))
	m.update(sizeMsg{100, 30})
	clock := time.Unix(1_700_000_000, 0)
	m.now = func() time.Time { return clock }
	m.start()
	f1, _, l1 := barOf(t, m, caps[0])
	clock = clock.Add(introLap / 3)
	m.update(tickMsg{})
	if _, _, l2 := barOf(t, m, caps[0]); l1 == l2 {
		t.Fatalf("the block did not move:\n%s", l2)
	}
	v := stripStyle(m.view())
	if f2, _, _ := barOf(t, m, caps[0]); f1 != introRun || f2 != introRun || strings.Contains(v, " of ") || strings.Contains(v, doneText) {
		t.Fatalf("indeterminate: %d %d\n%s", f1, f2, v)
	}
	reporter(m.prog.ch)(progress.Step{Done: 1, Total: 3, What: "reading pods in \x1b[31mevil\x1b]0;title\x07 ns\nwith a very long tail that goes on and on past the bar's width"})
	m.update(tickMsg{})
	raw := m.view()
	if strings.Contains(raw, "\x1b]0;") || strings.Contains(raw, "\x07") || strings.Contains(stripStyle(raw), "\x1b") {
		t.Fatalf("raw escapes reached the screen: %q", raw)
	}
	v = stripStyle(raw)
	if !strings.Contains(v, "reading pods in") || !strings.Contains(v, caps[0].G().Ellipsis) || strings.Contains(v, "past the bar's width") {
		t.Fatalf("sanitized and cut:\n%s", v)
	}
	if f, _, _ := barOf(t, m, caps[0]); f != introRun {
		t.Fatalf("bar %d", f)
	}
	// Never blocks: many steps with nobody reading keep only the latest.
	fn := reporter(m.prog.ch)
	for i := range 1000 {
		fn(progress.Step{Done: i % 3, Total: 3})
	}
	fn(progress.Step{Done: 2, Total: 3, What: "reading nodes"})
	m.update(tickMsg{})
	if !strings.Contains(stripStyle(m.view()), "reading nodes  2 of 3") {
		t.Fatalf("latest step:\n%s", stripStyle(m.view()))
	}
}

// A later refresh says N of M in the header.
func TestRefreshShowsProgressInTheHeader(t *testing.T) {
	src := &steppingSource{fakeSource: fixture(t), whats: []string{"reading pods in shop", "reading nodes"}, next: make(chan struct{}), at: make(chan int)}
	m := newModel(context.Background(), newState(src.fakeSource, caps[0]))
	m.update(sizeMsg{140, 30})
	runCmds(m, m.start(), 0)
	m.s.src = src
	cmds := m.update(key("r"))
	done := make(chan any)
	go func() { done <- cmds[0]() }()
	src.next <- struct{}{}
	<-src.at
	m.update(tickMsg{})
	head := strings.Split(stripStyle(m.view()), "\n")[0]
	if !strings.Contains(head, "1 of 2") {
		t.Fatalf("header: %q", head)
	}
	src.next <- struct{}{}
	<-src.at
	src.next <- struct{}{}
	runCmds(m, []cmd{func() any { return <-done }}, 0)
}

// A long name gives way; the count never does.
func TestIntroCountIsNeverCut(t *testing.T) {
	p := &scanProgress{seen: true, step: progress.Step{Done: 17, Total: 240, What: "reading replicasets in observability-and-a-long-namespace"}}
	for _, g := range []string{"…", "..."} {
		got := p.fitted(introBar+12, g)
		if !strings.HasSuffix(got, "  17 of 240") || ansi.StringWidth(got) > introBar+12 || !strings.Contains(got, g) {
			t.Fatalf("%q", got)
		}
	}
	if got := p.fitted(0, "…"); !strings.Contains(got, "observability-and-a-long-namespace  17 of 240") {
		t.Fatalf("unbounded %q", got)
	}
	p.step.Done = 240
	if got := p.fitted(introBar+12, "…"); got != doneText || ansi.StringWidth(got) > introBar+12 {
		t.Fatalf("done %q", got)
	}
}
