package console

import (
	"strings"
	"testing"
	"time"

	"github.com/charmbracelet/x/ansi"

	"github.com/luiscorreiaOps/K8G/internal/tui"
)

// settingRow is the Preferences row of the setting labeled label.
func settingRow(t *testing.T, v, label string) string {
	t.Helper()
	for _, l := range strings.Split(v, "\n") {
		if strings.Contains(l, label) && !strings.Contains(l, "╭") && !strings.Contains(l, "+-") {
			return l
		}
	}
	t.Fatalf("no %q row:\n%s", label, v)
	return ""
}

// TestASavedSettingShowsOnItsRow pins the save feedback: the changed row
// first carries a solid SAVED badge, then says where it was saved, then
// returns to normal, and the screen keeps ticking until it does.
func TestASavedSettingShowsOnItsRow(t *testing.T) {
	f := aiFixture(t)
	m := start(t, f, caps[1], 150, 80)
	m.s.setTab(tabSettings)
	m.s.applySetting("display.timezone", "UTC")
	if m.s.flash == "" || m.s.saved != "display.timezone" {
		t.Fatalf("not marked as saved: %q %q", m.s.flash, m.s.saved)
	}
	row := settingRow(t, stripStyle(view(m)), "Time zone")
	if !strings.Contains(row, "SAVED") || !strings.Contains(row, "UTC") {
		t.Fatalf("the row does not show the save: %q", row)
	}
	if other := settingRow(t, stripStyle(view(m)), "Color"); strings.Contains(other, "SAVED") {
		t.Fatalf("another row shows the save: %q", other)
	}
	if !m.ticking() {
		t.Fatal("the screen must tick while the mark is on")
	}
	m.s.savedAt = time.Now().Add(-2 * time.Second)
	row = settingRow(t, stripStyle(view(m)), "Time zone")
	if strings.Contains(row, "SAVED") || !strings.Contains(row, "saved to console.json") {
		t.Fatalf("after the flash the row should say where it was saved: %q", row)
	}
	m.s.savedAt = time.Now().Add(-savedFor - time.Second)
	m.s.flash = ""
	row = settingRow(t, stripStyle(view(m)), "Time zone")
	if strings.Contains(row, "saved") || !strings.Contains(row, "set here") {
		t.Fatalf("the mark should be gone: %q", row)
	}
	if m.ticking() {
		t.Fatal("nothing left to animate")
	}
	// A reset marks every row.
	now := time.Now()
	m.s.resetSettings(now)
	m.s.resetSettings(now.Add(time.Second))
	v := stripStyle(view(m))
	if !strings.Contains(settingRow(t, v, "Time zone"), "SAVED") || !strings.Contains(settingRow(t, v, "Color"), "SAVED") {
		t.Fatalf("a reset should mark every row:\n%s", v)
	}
}

// TestASelectedRowKeepsItsBadge pins the selection bar: a badge on the
// selected row keeps its colour instead of vanishing into the bar.
func TestASelectedRowKeepsItsBadge(t *testing.T) {
	f := aiFixture(t)
	m := start(t, f, caps[0], 150, 80)
	if !m.s.caps.Color {
		t.Skip("needs a colour profile")
	}
	got := selectedRow(m.s.caps, "> 1 ", line{seg{tui.Plain, "Time zone  UTC  "}, badge(tui.OK, "SAVED")}, 40)
	if !strings.Contains(got, m.s.caps.Badge(tui.OK, "SAVED")) || !strings.HasPrefix(got, m.s.caps.Reverse("> 1 Time zone  UTC  ")) {
		t.Fatalf("the badge lost its colour on the selection bar: %q", got)
	}
	if w := ansi.StringWidth(got); w != 40 {
		t.Fatalf("the bar should fill the width: %d", w)
	}
}
