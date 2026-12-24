package tui

import (
	"io"
	"os"
	"regexp"
	"strings"
	"testing"
)

var ansi = regexp.MustCompile(`\x1b\[[0-9;]*m`)

func strip(s string) string { return ansi.ReplaceAllString(s, "") }

const table = `K8G | scope=demo | coverage=partial | model=off | remediation=not_executed
SEVERITY  RESOURCE                  ANALYZER          OBSERVATION
critical  Pod/demo/api-1            pod.crash-loop    Container restarts.
warning   Deployment/demo/api       workload.unavail  Fewer replicas than desired.
info      Service/demo/x            service.no-ready  critical words in free text stay plain

RESOURCE     OBJECTS  PAGES  COVERAGE     REASON
pods         3        1      complete
events       0        0      partial      object-budget-exhausted
certs        0        0      unavailable  not-discovered
Ownership correlation is not causal proof.
`

func TestTintKeepsTextAndAlignment(t *testing.T) {
	c := Caps{Color: true}
	got := Tint(table, c)
	if strip(got) != table {
		t.Fatalf("tint must only add escapes:\n%s", strip(got))
	}
	for _, want := range []string{
		"\x1b[1m\x1b[31mcritical\x1b[0m  Pod/demo/api-1",
		"\x1b[33mwarning\x1b[0m   Deployment",
		"\x1b[32mcomplete\x1b[0m",
		"\x1b[33mpartial\x1b[0m      object-budget-exhausted",
		"\x1b[2mOwnership correlation",
		"\x1b[1mSEVERITY",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in\n%q", want, got)
		}
	}
	if strings.Contains(got, "\x1b[1m\x1b[31mcritical\x1b[0m words") {
		t.Fatal("free text must not be colored")
	}
	if Tint(table, Caps{}) != table {
		t.Fatal("color off must return the text unchanged")
	}
}

func TestTintMultibyteAndSpillover(t *testing.T) {
	c := Caps{Color: true}
	in := "CHECK  STATUS  DETAIL\nçãõ…   ok      x\nlong-name-spills-over fail detail\nabc    warn    y\n"
	got := Tint(in, c)
	if strip(got) != in {
		t.Fatalf("text changed: %q", strip(got))
	}
	if !strings.Contains(got, "\x1b[32mok\x1b[0m") || !strings.Contains(got, "\x1b[33mwarn\x1b[0m") {
		t.Fatalf("aligned cell must be colored: %q", got)
	}
}

func TestDetect(t *testing.T) {
	yes := func(*os.File) bool { return true }
	no := func(*os.File) bool { return false }
	t.Setenv("NO_COLOR", "")
	t.Setenv("TERM", "xterm-256color")
	t.Setenv("LC_ALL", "")
	t.Setenv("LC_CTYPE", "")
	t.Setenv("LANG", "pt_BR.UTF-8")
	if c := Detect(os.Stdout, Auto, yes); !c.Color || !c.Unicode {
		t.Fatalf("terminal with UTF-8: %+v", c)
	}
	if c := Detect(os.Stdout, Auto, no); c.Color {
		t.Fatal("a pipe must not get colors")
	}
	if c := Detect(os.Stdout, Always, no); !c.Color {
		t.Fatal("--color=always must force colors")
	}
	t.Setenv("NO_COLOR", "1")
	if c := Detect(os.Stdout, Auto, yes); c.Color {
		t.Fatal("NO_COLOR must disable colors")
	}
	t.Setenv("NO_COLOR", "")
	t.Setenv("TERM", "dumb")
	if c := Detect(os.Stdout, Auto, yes); c.Color || c.Unicode {
		t.Fatalf("TERM=dumb: %+v", c)
	}
	t.Setenv("TERM", "xterm")
	t.Setenv("LANG", "C")
	if c := Detect(os.Stdout, Auto, yes); c.Unicode {
		t.Fatal("a C locale must use ASCII glyphs")
	}
}

func TestFoxIsSymmetricAndSmall(t *testing.T) {
	for _, c := range []Caps{{Color: true, Unicode: true}, {Unicode: true}, {}} {
		art := c.FoxArt()
		if len(art) != 4 {
			t.Fatalf("%+v: fox has %d lines", c, len(art))
		}
		for _, runs := range art {
			text := ""
			for _, r := range runs {
				text += r.Text
			}
			if n := len([]rune(text)); n > 11 {
				t.Fatalf("%+v: fox line %q is %d columns", c, text, n)
			}
			if c.Unicode {
				if r := []rune(text); string(r) != reverseRunes(r) {
					t.Fatalf("fox line %q is not symmetric", text)
				}
			}
		}
	}
	if lines := (Caps{}).Fox(); strings.Contains(strings.Join(lines, ""), "\x1b") {
		t.Fatal("a fox without color must not carry escapes")
	}
}

func reverseRunes(r []rune) string {
	out := make([]rune, len(r))
	for i, c := range r {
		out[len(r)-1-i] = c
	}
	return string(out)
}

func TestBadge(t *testing.T) {
	if got := (Caps{}).Badge(OK, "k8g"); got != "[k8g]" {
		t.Fatalf("plain badge %q", got)
	}
	if got := (Caps{Color: true}).Badge(Warning, "k8g"); !strings.Contains(got, " k8g ") || !strings.Contains(got, reverse) {
		t.Fatalf("color badge %q", got)
	}
}

func TestWriterStreamsLinesAndPassesPrompts(t *testing.T) {
	var out strings.Builder
	w := NewWriter(&out)
	w.Set(Caps{Color: true})
	for _, chunk := range []string{"SEVERITY  RES", "OURCE\ncritical  Pod/a\n", "Delete? [y/N] ", "", "y\n", "warning   Pod/b\n", "tail"} {
		if chunk == "" {
			if !strings.HasSuffix(out.String(), "Pod/a\x1b[0m\n") && !strings.HasSuffix(out.String(), "Pod/a\n") {
				t.Fatalf("partial line must be held: %q", out.String())
			}
			if err := w.Flush(); err != nil {
				t.Fatal(err)
			}
			continue
		}
		if _, err := w.Write([]byte(chunk)); err != nil {
			t.Fatal(err)
		}
	}
	_ = w.Flush()
	if !strings.HasSuffix(out.String(), "tail") {
		t.Fatalf("Flush must write the held tail: %q", out.String())
	}
	got := out.String()
	if !strings.Contains(got, "Delete? [y/N] y\n") {
		t.Fatalf("prompt must pass through: %q", got)
	}
	if !strings.Contains(got, "\x1b[33mwarning\x1b[0m") {
		t.Fatalf("table state must persist across writes: %q", got)
	}
	var plain strings.Builder
	pw := NewWriter(&plain)
	_, _ = pw.Write([]byte(table))
	if plain.String() != table {
		t.Fatal("color off must pass through")
	}
}

func TestTintLearnColumns(t *testing.T) {
	out := Tint("GENERATION  KEPT  STATE\n2           yes   current\n1           no    unreadable\n", Caps{Color: true})
	for _, want := range []string{Caps{Color: true}.Paint(OK, "yes"), Caps{Color: true}.Paint(OK, "current"), Caps{Color: true}.Paint(Meta, "no"), Caps{Color: true}.Paint(Critical, "unreadable")} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q in %q", want, out)
		}
	}
}

func TestTintSignatureColumn(t *testing.T) {
	c := Caps{Color: true}
	out := Tint("GENERATION  SIGNATURE  KEY   STATE\n3           untrusted  ab12  -\n2           verified   cd34  current\n", c)
	for _, want := range []string{c.Paint(Critical, "untrusted"), c.Paint(OK, "verified")} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q in %q", want, out)
		}
	}
}

func TestTintLimitStates(t *testing.T) {
	c := Caps{Color: true}
	out := Tint("LIMIT   USED  MAX  STATE\nseries  32    32   full\nnotes   240   256  near\nrules   1     200  ok\n\nReorganized: dropped routine:x\n", c)
	for _, want := range []string{c.Paint(Critical, "full"), c.Paint(Warning, "near"), c.Paint(OK, "ok"), c.Paint(Meta, "Reorganized: dropped routine:x")} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q in %q", want, out)
		}
	}
}

func TestTintNotesUnderFindings(t *testing.T) {
	c := Caps{Color: true}
	out := Tint("SEVERITY  ANALYZER  OBSERVATION\nwarning   a.b       x\n                    Learned (pack, generation 3): routine hour\n", c)
	if !strings.Contains(out, c.Paint(Meta, "                    Learned (pack, generation 3): routine hour")) {
		t.Fatalf("%q", out)
	}
	if strings.Contains(Tint("Learned (x)\n", c), "\x1b") {
		t.Fatal("an unindented line is not a note")
	}
}

// On a 256-color terminal the brand is a fixed strong red; otherwise the
// theme's red. Other roles never change.
func TestBrandRed(t *testing.T) {
	if got := (Caps{Color: true, Rich: true}).Paint(Fox, "x"); got != brandRed+"x"+reset {
		t.Fatalf("rich brand %q", got)
	}
	if got := (Caps{Color: true}).Paint(Fox, "x"); got != red+"x"+reset {
		t.Fatalf("basic brand %q", got)
	}
	if got := (Caps{Color: true, Rich: true}).Paint(Critical, "x"); got != bold+red+"x"+reset {
		t.Fatalf("critical changed %q", got)
	}
	t.Setenv("TERM", "xterm-256color")
	t.Setenv("COLORTERM", "")
	t.Setenv("NO_COLOR", "")
	if c := Detect(nil, Always, func(*os.File) bool { return true }); !c.Rich {
		t.Fatal("xterm-256color must be rich")
	}
	t.Setenv("TERM", "xterm")
	if c := Detect(nil, Always, func(*os.File) bool { return true }); c.Rich {
		t.Fatal("plain xterm must not be rich")
	}
	if c := Detect(nil, Never, func(*os.File) bool { return true }); c.Rich {
		t.Fatal("no color means no rich color")
	}
}

// A table row wider than the terminal wraps its last column under that
// column; narrow rows, pipes and a last column with too little room are
// kept whole.
func TestWriterFitsTablesToTheTerminal(t *testing.T) {
	var b strings.Builder
	w := NewWriter(&b)
	w.SetWidth(40)
	in := "RULE        MEANING\npod.x       one two three four five six seven eight nine\nshort       ok\n"
	if _, err := io.WriteString(w, in); err != nil {
		t.Fatal(err)
	}
	want := "RULE        MEANING\npod.x       one two three four five six\n            seven eight nine\nshort       ok\n"
	if b.String() != want {
		t.Fatalf("got\n%s\nwant\n%s", b.String(), want)
	}
	b.Reset()
	w.SetWidth(0)
	_, _ = io.WriteString(w, in)
	if b.String() != in {
		t.Fatalf("a pipe must keep rows whole:\n%s", b.String())
	}
	b.Reset()
	w.SetWidth(30)
	wide := "RESOURCE                  NOTES\nPod/demo/a-very-long-name  text that cannot wrap here\n"
	_, _ = io.WriteString(w, wide)
	if b.String() != wide {
		t.Fatalf("too little room must keep the row whole:\n%s", b.String())
	}
}
