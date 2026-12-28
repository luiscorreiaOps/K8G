package console

import (
	"strings"
	"testing"
)

// TestColumnHeadingsAreDimmedNotLikeTheirRows pins that a column heading
// never looks like the names under it: headings are dimmed, rows are not.
func TestColumnHeadingsAreDimmedNotLikeTheirRows(t *testing.T) {
	m := start(t, fixture(t), caps[0], 130, 40)
	drive(t, m, key("f"))
	v := view(m)
	if !strings.Contains(v, "\x1b[2m  SEVERITY") && !strings.Contains(v, "\x1b[2mSEVERITY") {
		t.Fatalf("the Findings headings are not dimmed:\n%q", v)
	}
	if strings.Contains(v, "\x1b[1mRESOURCE") {
		t.Fatal("a heading is bold like a name")
	}
	for _, h := range []string{"KIND", "NAME", "STATUS", "RESOURCE"} {
		for _, l := range m.s.headingCells(tabSRE, []string{h}, false) {
			if l[0].r != colHead {
				t.Fatalf("%s heading has role %v", h, l[0].r)
			}
		}
	}
}
