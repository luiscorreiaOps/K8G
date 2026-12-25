package console

import (
	"strings"
	"testing"
	"unicode"

	"github.com/luiscorreiaOps/K8G/internal/tui"
)

// labeled is the full fixture under another source label.
type labeled struct {
	*fullSource
	label string
}

func (l labeled) Label() string { return l.label }

const longReplay = "replay /some/very/long/path/that/goes/on/and/on/to/the/snapshots/of/last/week/replay.json"

func TestHeaderKeepsItsBadgesWithALongSource(t *testing.T) {
	for _, c := range caps {
		for _, w := range []int{50, 80, 120} {
			m := start(t, labeled{fullFixture(t), longReplay}, c, w, 24)
			drive(t, m, key("t"))
			head := strings.Split(stripStyle(view(m)), "\n")[0]
			if !strings.Contains(head, "TEXT MODE") || !strings.Contains(head, "READ-ONLY") {
				t.Fatalf("%v %d: the badges were cut:\n%q", c, w, head)
			}
			if w >= 80 && (!strings.Contains(head, "replay.json") || !strings.Contains(head, c.G().Ellipsis)) {
				t.Fatalf("%v %d: the source must keep its file name, cut in the middle:\n%q", c, w, head)
			}
			if !strings.Contains(head, "K8G") {
				t.Fatalf("brand lost: %q", head)
			}
			checkFrame(t, m, w, 24)
		}
	}
	if got := shortMiddle("Replay /a/b/c/d/e/replay.json", 22, "..."); got != "Replay /a...replay.json" && len(got) > 22 {
		t.Fatalf("shortMiddle: %q", got)
	}
	if got := shortMiddle("short", 22, "..."); got != "short" {
		t.Fatalf("shortMiddle: %q", got)
	}
	if got := shortMiddle("x/"+strings.Repeat("n", 40), 12, "..."); len(got) != 12 || !strings.HasPrefix(got, "...") {
		t.Fatalf("shortMiddle of a long file name: %q", got)
	}
}

// nonASCII returns the first rune of v outside ASCII, if any.
func nonASCII(v string) (rune, bool) {
	for _, r := range v {
		if r > unicode.MaxASCII {
			return r, true
		}
	}
	return 0, false
}

// TestASCIIFramesAreASCII walks every screen and page a user reaches, with
// the command line, filters, marks, messages and text mode, and checks
// that a terminal without Unicode gets ASCII only: header, footer, path
// line, notes, keys, the palette and every page.
func TestASCIIFramesAreASCII(t *testing.T) {
	ascii := []tui.Caps{{}, {Color: true}}
	steps := []struct {
		name string
		do   func(t *testing.T, m *model)
	}{
		{"overview", func(t *testing.T, m *model) {}},
		{"findings", func(t *testing.T, m *model) { drive(t, m, key("f")) }},
		{"finding sorted", func(t *testing.T, m *model) { drive(t, m, key("f")); drive(t, m, key(">")) }},
		{"finding", func(t *testing.T, m *model) { drive(t, m, key("f")); drive(t, m, key("enter")) }},
		{"incidents", func(t *testing.T, m *model) { drive(t, m, key("i")) }},
		{"investigation", func(t *testing.T, m *model) { drive(t, m, key("i")); drive(t, m, key("enter")) }},
		{"map", func(t *testing.T, m *model) { drive(t, m, key("m")); drive(t, m, key("enter")) }},
		{"coverage", func(t *testing.T, m *model) { drive(t, m, key("c")) }},
		{"settings", func(t *testing.T, m *model) { drive(t, m, key(",")) }},
		{"help", func(t *testing.T, m *model) { drive(t, m, key("h")) }},
		{"explain", func(t *testing.T, m *model) { command("explain pod.crash-loop")(t, m) }},
		{"palette", func(t *testing.T, m *model) { typeText(t, m, ":c"); drive(t, m, key("down")) }},
		{"palette args", func(t *testing.T, m *model) { typeText(t, m, ":cases list --status ") }},
		{"ask palette", func(t *testing.T, m *model) { typeText(t, m, ":meu app caiu") }},
		{"filter", func(t *testing.T, m *model) { drive(t, m, key("f")); typeText(t, m, "/crash") }},
		{"find", func(t *testing.T, m *model) { typeText(t, m, "/demo") }},
		{"resource", func(t *testing.T, m *model) { command("find crash")(t, m); drive(t, m, key("enter")) }},
		{"marks", func(t *testing.T, m *model) {
			drive(t, m, key("f"))
			drive(t, m, key("space"))
			drive(t, m, key("space"))
		}},
		{"selection", func(t *testing.T, m *model) { command("select kind:pod")(t, m); command("selection")(t, m) }},
		{"summary", func(t *testing.T, m *model) {
			command("select kind:pod")(t, m)
			command("selection")(t, m)
			drive(t, m, key("e"))
		}},
		{"correlate pick", func(t *testing.T, m *model) {
			command("select kind:pod")(t, m)
			command("selection")(t, m)
			drive(t, m, key("w"))
		}},
		{"command", func(t *testing.T, m *model) { command("doctor")(t, m) }},
		{"command scrolled", func(t *testing.T, m *model) { command("doctor")(t, m); drive(t, m, key("shift+right")) }},
		{"ask confirm", func(t *testing.T, m *model) { command("ask crash caiu")(t, m) }},
		{"ask pick", func(t *testing.T, m *model) { command("ask app down")(t, m) }},
		{"answer", func(t *testing.T, m *model) { command("ask crash caiu")(t, m); drive(t, m, key("enter")) }},
		{"ai chooser", func(t *testing.T, m *model) { drive(t, m, key("i")); drive(t, m, key("a")) }},
		{"text mode", func(t *testing.T, m *model) { drive(t, m, key("t")) }},
		{"error message", func(t *testing.T, m *model) { command("nope")(t, m) }},
		{"warning message", func(t *testing.T, m *model) { command("select kind:")(t, m) }},
		{"quit box", func(t *testing.T, m *model) { drive(t, m, key("q")) }},
	}
	for _, c := range ascii {
		for _, sz := range [][2]int{{80, 24}, {200, 60}} {
			for _, st := range steps {
				src := labeled{fullFixture(t), longReplay}
				src.fakeRunner.out["doctor"] = RunOutput{Output: []byte("✓ kubeconfig · context lab → ok … ─── │ ●\n")}
				m := start(t, src, c, sz[0], sz[1])
				st.do(t, m)
				v := stripStyle(view(m))
				if r, bad := nonASCII(v); bad {
					t.Errorf("%s at %dx%d (color %v): %q in\n%s", st.name, sz[0], sz[1], c.Color, r, v)
				}
				checkFrame(t, m, sz[0], sz[1])
			}
		}
	}
	// The failure screen and the loading screen too.
	src := fixture(t)
	src.scanErr = errSentinel("dial tcp 10.0.0.1:443: connection refused")
	m := start(t, src, tui.Caps{}, 80, 24)
	if r, bad := nonASCII(stripStyle(view(m))); bad {
		t.Errorf("failure screen: %q\n%s", r, view(m))
	}
}

type errSentinel string

func (e errSentinel) Error() string { return string(e) }

func TestPlainHeaderKeepsTheFileName(t *testing.T) {
	var out strings.Builder
	if err := RunPlain(t.Context(), labeled{fullFixture(t), longReplay}, tui.Caps{}, strings.NewReader("q\n"), &out, 80); err != nil {
		t.Fatal(err)
	}
	for _, l := range strings.Split(out.String(), "\n") {
		if strings.HasPrefix(l, "== Overview ==") {
			if !strings.Contains(l, "replay.json") || !strings.Contains(l, "read-only") || len(l) > 80 {
				t.Fatalf("plain header: %q", l)
			}
			return
		}
	}
	t.Fatalf("no header:\n%s", out.String())
}
