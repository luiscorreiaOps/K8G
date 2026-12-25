package console

import (
	"strings"
	"testing"

	"github.com/luiscorreiaOps/K8G/internal/tui"
)

func suggestionTexts(list []suggestion) []string {
	var out []string
	for _, s := range list {
		out = append(out, s.text)
	}
	return out
}

func TestSuggestionsNarrowAndNeverListEverything(t *testing.T) {
	m := start(t, fullFixture(t), caps[0], 120, 40)
	s := st(m)
	if got := s.suggestions(""); got != nil {
		t.Fatalf("nothing typed must suggest nothing: %v", suggestionTexts(got))
	}
	for _, in := range []string{"a", "e", "i", "s", "c", "o", "n", "r", "t"} {
		if got := s.suggestions(in); len(got) > maxSuggestions {
			t.Fatalf("%q suggests %d lines", in, len(got))
		}
	}
	cases := map[string]string{
		"doc":      "doctor",
		"DOC":      "doctor",
		"inv":      "investigate",
		"cases ":   "cases list",
		"cases sh": "cases show --id",
		"vers":     "version",
		"ctor":     "doctor", // substring after prefix
		"sel":      "select",
		"models":   "models list",
		"console":  "console settings show",
	}
	for in, want := range cases {
		got := suggestionTexts(s.suggestions(in))
		if len(got) == 0 || got[0] != want {
			t.Errorf("%q suggests %v, want %q first", in, got, want)
		}
	}
	// Prefix matches rank before substring ones.
	got := suggestionTexts(s.suggestions("s"))
	for i, g := range got {
		if !strings.HasPrefix(g, "s") {
			for _, later := range got[i:] {
				if strings.HasPrefix(later, "s") {
					t.Fatalf("a prefix match after a substring one: %v", got)
				}
			}
			break
		}
	}
	// Nothing that is not on the allowlist is ever suggested.
	for _, in := range []string{"scan --", "remediate", "serve", "watch", "k8g", "delete", "apply"} {
		for _, g := range s.suggestions(in) {
			if strings.HasPrefix(g.text, "remediate") || strings.HasPrefix(g.text, "serve") || strings.HasPrefix(g.text, "watch") {
				t.Fatalf("%q suggested %q", in, g.text)
			}
		}
	}
}

func TestArgumentHints(t *testing.T) {
	m := start(t, fullFixture(t), caps[0], 120, 40)
	s := st(m)
	check := func(in, want string) {
		t.Helper()
		got := suggestionTexts(s.suggestions(in))
		for _, g := range got {
			if g == want {
				return
			}
		}
		t.Errorf("%q hints %v, want %q", in, got, want)
	}
	check("explain pod.cr", "explain pod.crash-loop")
	check("explain ", "explain pod.crash-loop")
	check("investigate cra", "investigate demo/Pod/crash")
	check("map check", "map demo/Deployment/checkout")
	check("ns ", "ns all")
	check("ns de", "ns demo")
	check("select ", "select kind:")
	check("cases list ", "cases list --status")
	check("cases list --st", "cases list --status")
	check("cases list --status ", "cases list --status open")
	check("cases list --status o", "cases list --status open")
	check("incidents list --lifecycle ", "incidents list --lifecycle resolved")
	check("find cra", "find crash")
	if got := s.suggestions("cases list --status op"); len(got) != 1 {
		t.Errorf("values narrow by prefix: %v", suggestionTexts(got))
	}
	// A flag already given is not suggested again.
	for _, g := range s.suggestions("cases list --status open ") {
		if strings.HasSuffix(g.text, "--status") {
			t.Fatalf("--status suggested twice: %v", suggestionTexts(s.suggestions("cases list --status open ")))
		}
	}
}

func TestSuggestionKeys(t *testing.T) {
	src := fullFixture(t)
	m := start(t, src, caps[0], 100, 30)
	m = typeText(t, m, ":doc")
	if !strings.Contains(stripStyle(view(m)), ":doctor") {
		t.Fatalf("suggestions not drawn:\n%s", view(m))
	}
	drive(t, m, key("down"))
	if m.sugSel != 0 {
		t.Fatalf("down picks the first: %d", m.sugSel)
	}
	drive(t, m, key("enter"))
	if screenName(m) != "Command" || src.fakeRunner.lastRun()[0] != "doctor" {
		t.Fatalf("Enter runs the pick: %s", screenName(m))
	}
	// Tab completes; Esc closes without running.
	m = start(t, src, caps[0], 100, 30)
	m = typeText(t, m, ":expl")
	drive(t, m, key("tab"))
	if string(m.input) != "explain " {
		t.Fatalf("tab completion gave %q", string(m.input))
	}
	drive(t, m, key("esc"))
	if m.mode != "" || screenName(m) != "Overview" {
		t.Fatal("Esc closes the line")
	}
	// Up wraps to the last; a pick that needs an argument fills the line.
	m = typeText(t, m, ":cases s")
	drive(t, m, key("up"))
	drive(t, m, key("enter"))
	if m.mode != "command" || string(m.input) != "cases show --id " {
		t.Fatalf("a pick that needs a value fills the line: %q %q", m.mode, string(m.input))
	}
	// A click on a suggestion runs it.
	m = start(t, src, caps[0], 100, 30)
	m = typeText(t, m, ":versi")
	view(m)
	for _, z := range m.lay.zones {
		if z.sugg == 1 {
			drive(t, m, mouseMsg{x: 3, y: z.y, button: mouseLeft, press: true})
		}
	}
	if screenName(m) != "Command" {
		t.Fatalf("a click runs the suggestion: %s", screenName(m))
	}
}

func TestSuggestionsRenderAtEverySize(t *testing.T) {
	src := fullFixture(t)
	for _, c := range caps {
		for _, sz := range [][2]int{{50, 12}, {80, 24}, {120, 40}, {200, 60}} {
			for _, in := range []string{":c", ":explain ", ":cases list ", ":investigate ", ":s"} {
				m := start(t, src, c, sz[0], sz[1])
				m = typeText(t, m, in)
				drive(t, m, key("down"))
				checkFrame(t, m, sz[0], sz[1])
				v := stripStyle(view(m))
				lines := strings.Split(v, "\n")
				shown := 0
				for _, l := range lines {
					if strings.HasPrefix(l, "   :") || strings.HasPrefix(l, " "+c.G().Pointer+" :") {
						shown++
					}
				}
				if shown == 0 || shown > maxSuggestions {
					t.Fatalf("%v %v %q: %d suggestion lines\n%s", c, sz, in, shown, v)
				}
				if !strings.Contains(lines[0], "K8G") {
					t.Fatalf("suggestions hid the header:\n%s", v)
				}
				if !c.Unicode && strings.ContainsAny(v, "─›…") {
					t.Fatalf("ASCII frame with Unicode:\n%s", v)
				}
			}
		}
	}
}

func TestPaletteHasNoColorEscapesWithoutColor(t *testing.T) {
	m := start(t, fullFixture(t), tui.Caps{}, 80, 24)
	m = typeText(t, m, ":cas")
	if strings.Contains(view(m), "\x1b") {
		t.Fatal("no-color palette has escapes")
	}
}
