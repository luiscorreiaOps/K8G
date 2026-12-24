package console

import (
	"context"
	"fmt"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/tui"
)

// Background work the console runs: at most one collection at a time
// (a new scope or rescan would race the snapshot on screen) and a few
// investigations, which read the snapshot they started with and can run
// beside it and each other.
const maxInvestigations = 3

// noticeFor is how long a finished job's notice stays in the header.
const noticeFor = 4 * time.Second

// minBusy is the least time a job shows as running, so a fast one is
// still seen to have run. Tests set it to zero.
var minBusy = 700 * time.Millisecond

// activity is one job running in the background.
type activity struct {
	id      int
	kind    string // "scan" or "investigate"
	target  string
	label   string
	started time.Time
	// cancel ends the job early (AI questions).
	cancel context.CancelFunc
}

// notice is a short-lived line in the header about a finished job.
type notice struct {
	text  string
	role  tui.Role
	until time.Time
}

// scanning reports whether a collection is running.
func (s *state) scanning() (activity, bool) {
	for _, a := range s.running {
		if a.kind == "scan" {
			return a, true
		}
	}
	return activity{}, false
}

// investigating counts running investigations and reports whether target
// is one of them.
func (s *state) investigating(target string) (int, bool) {
	n, same := 0, false
	for _, a := range s.running {
		if a.kind == "investigate" {
			n++
			same = same || a.target == target
		}
	}
	return n, same
}

// begin records a job as running and returns its id.
func (s *state) begin(kind, target, label string, now time.Time) int {
	s.nextID++
	s.running = append(s.running, activity{id: s.nextID, kind: kind, target: target, label: label, started: now})
	return s.nextID
}

// finish removes a job and returns it; ok is false for an unknown id.
func (s *state) finish(id int) (activity, bool) {
	for i, a := range s.running {
		if a.id == id {
			s.running = append(s.running[:i], s.running[i+1:]...)
			return a, true
		}
	}
	return activity{}, false
}

// announce adds a notice that disappears after noticeFor.
func (s *state) announce(text string, role tui.Role, now time.Time) {
	s.notices = append(s.notices, notice{text: text, role: role, until: now.Add(noticeFor)})
	if len(s.notices) > 3 {
		s.notices = s.notices[len(s.notices)-3:]
	}
}

// expire drops notices whose time is up and reports whether any changed.
func (s *state) expire(now time.Time) bool {
	kept := s.notices[:0]
	for _, n := range s.notices {
		if now.Before(n.until) {
			kept = append(kept, n)
		}
	}
	changed := len(kept) != len(s.notices)
	s.notices = kept
	return changed
}

// runningLabel names what runs, for a refusal: "collecting (all
// namespaces) for 3s".
func runningLabel(a activity, now time.Time) string {
	return fmt.Sprintf("%s for %s", a.label, elapsed(now.Sub(a.started)))
}

// elapsed is a short duration: "0.4s", "12s", "2m05s".
func elapsed(d time.Duration) string {
	switch {
	case d < 10*time.Second:
		return fmt.Sprintf("%.1fs", d.Seconds())
	case d < time.Minute:
		return fmt.Sprintf("%ds", int(d.Seconds()))
	}
	return fmt.Sprintf("%dm%02ds", int(d.Minutes()), int(d.Seconds())%60)
}

// fail shows an error in the footer: a refused command, a failed job.
func (s *state) fail(msg string) { s.flash, s.flashRole = msg, tui.Critical }

// warn shows something that needs attention but is not an error, such as
// a job refused because another one runs.
func (s *state) warn(msg string) { s.flash, s.flashRole = msg, tui.Warning }

// say shows plain information.
func (s *state) say(msg string) { s.flash, s.flashRole = msg, tui.Info }

// flashText prefixes an error with the cross glyph, so it reads as one
// even without color.
func flashText(c tui.Caps, role tui.Role, msg string) string {
	if role == tui.Critical {
		return c.G().Cross + " " + msg
	}
	return msg
}
