package console

import (
	"regexp"
	"strings"
	"testing"
)

// sectionRow is a section title as plain text draws it: " | TITLE".
var sectionRow = regexp.MustCompile(`^\s*\| [A-Z][A-Z0-9 /'-]+(\s|$)`)

// checkSpacing fails when a section title on screen lacks exactly one
// blank row after it, or one before it unless the page opens with it.
func checkSpacing(t *testing.T, name, view string) int {
	t.Helper()
	lines := strings.Split(stripStyle(view), "\n")
	seen := 0
	for i, l := range lines {
		if !sectionRow.MatchString(l) || strings.Contains(l, "[NOTE]") || i+2 >= len(lines) {
			continue
		}
		seen++
		blank := func(j int) bool { return strings.TrimSpace(lines[j]) == "" }
		if !blank(i+1) || blank(i+2) {
			t.Errorf("%s: %q needs exactly one blank row after it:\n%s", name, strings.TrimSpace(l), strings.Join(lines[max(0, i-2):min(len(lines), i+4)], "\n"))
		}
		if !blank(i-1) && !strings.HasPrefix(strings.TrimSpace(lines[i-1]), "path") && !strings.Contains(lines[i-1], "----") {
			t.Errorf("%s: %q needs a blank row before it:\n%s", name, strings.TrimSpace(l), strings.Join(lines[max(0, i-2):min(len(lines), i+3)], "\n"))
		}
		if i >= 2 && blank(i-1) && blank(i-2) {
			t.Errorf("%s: %q has two blank rows before it", name, strings.TrimSpace(l))
		}
	}
	return seen
}

// TestEverySectionIsSpacedTheSame pins one spacing for every screen: a
// section title has one blank row before it and one after it, never
// more, so no screen keeps its own distance.
func TestEverySectionIsSpacedTheSame(t *testing.T) {
	total := 0
	for _, k := range []string{"o", "f", "i", "m", "c", "h"} {
		m := drive(t, start(t, fixture(t), caps[1], 120, 120), key(k))
		total += checkSpacing(t, "screen "+k, m.view())
	}
	m := drive(t, start(t, fixture(t), caps[1], 120, 120), key("2"))
	total += checkSpacing(t, "investigation", m.view())
	m = start(t, aiFixture(t), caps[1], 120, 120)
	drive(t, m, key(","))
	total += checkSpacing(t, "preferences", m.view())
	m = start(t, sreFixture(t, consoleSRE), caps[1], 120, 120)
	drive(t, m, key("s"))
	total += checkSpacing(t, "sre", m.view())
	if total < 15 {
		t.Fatalf("only %d section titles checked", total)
	}
}

// TestSpacingCollapsesAndAddsBlankRows pins the rule itself on a page
// built with too many and too few blank rows.
func TestSpacingCollapsesAndAddsBlankRows(t *testing.T) {
	s := newState(nil, caps[1])
	title := func(x string) item { return item{l: s.section(x, "")} }
	row := func(x string) item { return item{l: txt(x), act: func(*state) *job { return nil }} }
	p := spaced(page{items: []item{title("A"), {}, {}, row("a1"), title("B"), row("b1"), {}, {}, {}, title("C")}})
	var got []string
	for _, it := range p.items {
		got = append(got, strings.TrimSpace(stripStyle(it.l.render(s.caps))))
	}
	want := []string{"| A", "", "a1", "", "| B", "", "b1", "", "| C", ""}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("got %q, want %q", got, want)
	}
	// A body keeps its click-to-copy lines on the text they belonged to.
	p = spaced(page{body: []line{s.section("X", ""), nil, nil, txt("kubectl get pods")}, bodyCopy: map[int]string{3: "kubectl get pods"}})
	if p.bodyCopy[2] != "kubectl get pods" || strings.TrimSpace(stripStyle(p.body[2].render(s.caps))) != "kubectl get pods" {
		t.Fatalf("the copy line moved away from its text: %v", p.bodyCopy)
	}
}
