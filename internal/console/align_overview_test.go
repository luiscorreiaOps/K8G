package console

import (
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/luiscorreiaOps/K8G/internal/tui"
)

// TestARunOfNotesShowsOneBadge pins the footer: notes under one another
// show the NOTE badge once, and their texts start in one column.
func TestARunOfNotesShowsOneBadge(t *testing.T) {
	c := tui.Caps{}
	foot := []line{footnote("first caveat"), footnote("second caveat"), footnote("third caveat")}
	got := joinNotes(foot)
	var rows []string
	for _, l := range got {
		rows = append(rows, stripStyle(l.render(c)))
	}
	if n := strings.Count(strings.Join(rows, "\n"), "NOTE"); n != 1 {
		t.Fatalf("NOTE shown %d times:\n%s", n, strings.Join(rows, "\n"))
	}
	at := strings.Index(rows[0], "first")
	for _, r := range rows[1:] {
		if i := strings.Index(r, "caveat") - len("second "); !strings.HasPrefix(r[at:], "second") && !strings.HasPrefix(r[at:], "third") || i < 0 {
			t.Fatalf("a note's text left the column:\n%s", strings.Join(rows, "\n"))
		}
	}
	if stripStyle(foot[1].render(c)) == rows[1] {
		t.Fatal("joinNotes changed nothing")
	}
	if !strings.Contains(stripStyle(foot[1].render(c)), "NOTE") {
		t.Fatal("joinNotes changed the page's own lines")
	}
}

// TestResourceNamesStartInOneColumn pins the incident and finding rows:
// the kind is padded, so every namespace/name starts in one column.
func TestResourceNamesStartInOneColumn(t *testing.T) {
	m := start(t, fixture(t), caps[0], 130, 40)
	for _, screen := range []string{"", "i", "f"} {
		if screen != "" {
			m = drive(t, m, key(screen))
		}
		col := -1
		for _, row := range strings.Split(stripStyle(m.view()), "\n") {
			b := strings.Index(row, "demo/")
			if b < 0 || !strings.Contains(row, "● ") {
				continue
			}
			i := utf8.RuneCountInString(row[:b])
			if col == -1 {
				col = i
			} else if i != col {
				t.Fatalf("screen %q: a name starts at %d, not %d:\n%s", screen, i, col, stripStyle(m.view()))
			}
		}
		if col == -1 {
			t.Fatalf("screen %q shows no resource rows", screen)
		}
	}
}

// TestTextModeDimsTheMark pins the cue for text mode: the Overview's fox
// is drawn in the muted role while the terminal has the mouse, and in its
// own color again after.
func TestTextModeDimsTheMark(t *testing.T) {
	m := start(t, fixture(t), caps[0], 130, 40)
	foxRole := func() tui.Role {
		// Through the screen as drawn, its cache included.
		for _, l := range m.s.current().head {
			for _, sg := range l {
				if strings.ContainsAny(sg.s, "█▀▄") {
					return sg.r
				}
			}
		}
		t.Fatal("no mark on the Overview")
		return 0
	}
	if foxRole() != tui.Fox {
		t.Fatalf("the mark starts in role %v, not the fox's", foxRole())
	}
	m = drive(t, m, key("t"))
	if !m.textMode || foxRole() != tui.Meta {
		t.Fatalf("text mode %v: the mark is in role %v, not dimmed", m.textMode, foxRole())
	}
	m = drive(t, m, key("t"))
	if foxRole() != tui.Fox {
		t.Fatal("leaving text mode kept the mark dim")
	}
}

// TestSLOAndSLATablesShareTheirStateColumn pins the SRE screen: the SLA
// table's NAME is as wide as the SLO table's, so STATE starts in one
// column in both.
func TestSLOAndSLATablesShareTheirStateColumn(t *testing.T) {
	// A long SLO name, as real ones are, widens the SLO table's NAME.
	decl := strings.Replace(consoleSREThree, "- name: jobs", "- name: site-institucional-disponibilidade", 1)
	m := keys(t, start(t, sreFixture(t, decl), caps[0], 150, 60), "s")
	var at []int
	for _, row := range strings.Split(stripStyle(view(m)), "\n") {
		if strings.Contains(row, "NAME") && strings.Contains(row, "STATE") {
			at = append(at, utf8.RuneCountInString(row[:strings.Index(row, "STATE")]))
		}
	}
	if len(at) != 2 || at[0] != at[1] {
		t.Fatalf("STATE columns at %v:\n%s", at, stripStyle(view(m)))
	}
}
