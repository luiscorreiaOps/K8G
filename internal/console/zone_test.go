package console

import (
	"strings"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/tui"
)

// TestTimesFollowTheChosenZone pins display.timezone: the Overview and
// the action log show times in the same zone, Brasília when chosen.
func TestTimesFollowTheChosenZone(t *testing.T) {
	h := historyFixture(t)
	if _, err := h.settings.Set("display.timezone", "America/Sao_Paulo"); err != nil {
		t.Fatal(err)
	}
	m := start(t, h, caps[1], 130, 40)
	if m.s.zone().String() != "America/Sao_Paulo" {
		t.Fatalf("zone %s", m.s.zone())
	}
	want := clockStamp(m.s.snap.Bundle.CollectedAt, time.Now(), m.s.zone())
	if !strings.HasSuffix(want, "-03") || !strings.Contains(stripStyle(view(m)), want) {
		t.Fatalf("the Overview does not show %q:\n%s", want, stripStyle(view(m)))
	}
	m.s.push(m.s.actionLog())
	if v := stripStyle(view(m)); !strings.Contains(v, " -03  INFO") {
		t.Fatalf("the log is not in the same zone:\n%s", v)
	}
	// Back to UTC from Preferences: the cached Overview follows.
	m.s.stack = nil
	if _, err := m.s.settingsMust(t).SetSetting("display.timezone", "UTC"); err != nil {
		t.Fatal(err)
	}
	m.s.applyDisplay()
	if v := stripStyle(view(m)); !strings.Contains(v, clockStamp(m.s.snap.Bundle.CollectedAt, time.Now(), time.UTC)) {
		t.Fatalf("the Overview kept the old zone:\n%s", v)
	}
	if _, err := h.settings.Set("display.timezone", "Mars/Base"); err == nil {
		t.Fatal("an unknown zone was accepted")
	}
}

func (s *state) settingsMust(t *testing.T) SettingsBackend {
	t.Helper()
	b, ok := s.settings()
	if !ok {
		t.Fatal("no settings backend")
	}
	return b
}

// TestResetAsksFirstThenResets pins the reset action: the first Enter
// only warns, a second within the window resets.
func TestResetAsksFirstThenResets(t *testing.T) {
	f := aiFixture(t)
	if _, err := f.settings.Set("display.timezone", "UTC"); err != nil {
		t.Fatal(err)
	}
	m := start(t, f, caps[1], 130, 80)
	now := time.Now()
	m.s.resetSettings(now)
	if f.resets != 0 || !strings.Contains(m.s.flash, "press Enter again") {
		t.Fatalf("the first press reset: %d, %q", f.resets, m.s.flash)
	}
	m.s.resetSettings(now.Add(time.Second))
	if f.resets != 1 || f.settings.Display.Timezone != "" {
		t.Fatalf("the second press did not reset: %d", f.resets)
	}
	// A press long after the first only asks again.
	m.s.resetSettings(now.Add(time.Minute))
	m.s.resetSettings(now.Add(time.Minute + 10*time.Second))
	if f.resets != 1 {
		t.Fatal("a stale first press counted")
	}
	drive(t, m, key(","))
	if v := stripStyle(view(m)); !strings.Contains(v, "Reset every setting to its default") || !strings.Contains(v, "Time zone") {
		t.Fatalf("Preferences lacks the reset or the time zone:\n%s", v)
	}
}

// TestSubPagesHaveTheirOwnTone pins the badge tone: a screen's badge is
// pink, a page opened over it lilac.
func TestSubPagesHaveTheirOwnTone(t *testing.T) {
	m := start(t, historyFixture(t), caps[0], 130, 40)
	drive(t, m, key(","))
	if r := m.s.current().head[0][1].r; r != badgeRole+tui.Kind {
		t.Fatalf("Preferences badge role %v", r)
	}
	m.s.push(m.s.actionLog())
	if r := m.s.current().head[0][1].r; r != badgeRole+tui.Sub {
		t.Fatalf("Action log badge role %v, want the sub tone", r)
	}
}
