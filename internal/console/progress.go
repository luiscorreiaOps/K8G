package console

import (
	"fmt"
	"strings"

	"github.com/luiscorreiaOps/K8G/internal/progress"
)

// scanProgress is the real progress of the running collection, as the
// collector reports it (one step per list): the furthest step seen, so
// the bar never moves backward, and whether any step came at all. A
// source without progress (a saved file) reports none, and the bar stays
// indeterminate rather than showing numbers nobody measured.
type scanProgress struct {
	id   int
	ch   chan progress.Step
	step progress.Step
	seen bool
}

// reporter is the progress.Func of one collection: it never blocks the
// collector, keeping only the latest step for the screen to read.
func reporter(ch chan progress.Step) progress.Func {
	return func(st progress.Step) {
		for {
			select {
			case ch <- st:
				return
			default:
			}
			// Replace the unread step; a step that does not say what it
			// reads keeps what the replaced one said.
			select {
			case old := <-ch:
				// The unread step is never replaced by an older one.
				if old.Total == st.Total && old.Fraction() > st.Fraction() {
					if st.What != "" {
						old.What = st.What
					}
					st = old
				} else if st.What == "" {
					st.What = old.What
				}
			default:
			}
		}
	}
}

// drain reads the latest step, if any, without waiting.
func (p *scanProgress) drain() {
	if p == nil || p.ch == nil {
		return
	}
	for {
		select {
		case st := <-p.ch:
			p.apply(st)
		default:
			return
		}
	}
}

// apply keeps the furthest step: a step behind the one shown only
// updates what is being read.
func (p *scanProgress) apply(st progress.Step) {
	if st.Total <= 0 {
		return
	}
	what := st.What
	if !p.seen || st.Fraction() >= p.step.Fraction() {
		if what == "" && st.Done < st.Total {
			what = p.step.What
		}
		p.step, p.seen = progress.Step{Done: st.Done, Total: st.Total, What: what}, true
		return
	}
	if what != "" {
		p.step.What = what
	}
}

// text is the line under the bar: what is read now and N of M, then
// "analyzing" once every list is read; "" while nothing is known.
func (p *scanProgress) text() string {
	if p == nil || !p.seen {
		return ""
	}
	if p.step.Done >= p.step.Total {
		return fmt.Sprintf("%d of %d read; analyzing", p.step.Total, p.step.Total)
	}
	what := strings.Join(strings.Fields(safe(p.step.What)), " ")
	if what == "" {
		what = "collecting"
	}
	return fmt.Sprintf("%s  %d of %d", what, p.step.Done, p.step.Total)
}
