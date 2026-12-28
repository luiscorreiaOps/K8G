package console

import (
	"context"
	"errors"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/charmbracelet/x/ansi"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
	"github.com/luiscorreiaOps/K8G/internal/tui"
)

// fakeSource serves the replay fixture, or injected failures.
type fakeSource struct {
	mu        sync.Mutex
	snap      *Snapshot
	scope     string
	scanErr   error
	invErr    error
	scans     int
	scopeSeen []string
}

// Jobs normally show as running for at least minBusy; tests drive them
// synchronously and need no delay.
func init() { minBusy, introMin = 0, 0 }

func (f *fakeSource) Label() string { return "replay fixture" }
func (f *fakeSource) Scope() string { return f.scope }
func (f *fakeSource) SetScope(s string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if strings.ContainsAny(s, " ;|&$`") || s == "" {
		return errors.New("invalid namespace scope")
	}
	f.scopeSeen = append(f.scopeSeen, s)
	f.scope = s
	return nil
}
func (f *fakeSource) Snapshot(context.Context) (*Snapshot, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.scans++
	if f.scanErr != nil {
		return nil, f.scanErr
	}
	return f.snap, nil
}
func (f *fakeSource) Investigate(ctx context.Context, snap *Snapshot, t string) (domain.Report, error) {
	if f.invErr != nil {
		return domain.Report{}, f.invErr
	}
	return Investigate(ctx, snap, t)
}

func fixture(t *testing.T) *fakeSource {
	t.Helper()
	b, err := evidence.Load("../../testdata/replay.json")
	if err != nil {
		t.Fatal(err)
	}
	return &fakeSource{snap: Analyze(b, 1200*time.Millisecond, []string{"events partial: object budget"}), scope: b.Namespace}
}

var caps = []tui.Caps{{Color: true, Unicode: true}, {Color: false, Unicode: false}, {Color: true, Unicode: false}}

// drive applies msg and runs the returned work synchronously.
func drive(t *testing.T, m *model, msg any) *model {
	t.Helper()
	runCmds(m, m.update(msg), 0)
	return m
}

func runCmds(m *model, cmds []cmd, depth int) {
	if depth > 8 {
		return
	}
	for _, c := range cmds {
		runCmds(m, m.update(c()), depth+1)
	}
}

func start(t *testing.T, src Source, c tui.Caps, w, h int) *model {
	t.Helper()
	m := newModel(context.Background(), newState(src, c))
	m.update(sizeMsg{w, h})
	runCmds(m, m.start(), 0)
	return m
}

var named = map[string]bool{"enter": true, "esc": true, "tab": true, "shift+tab": true, "up": true, "down": true, "left": true, "right": true, "backspace": true, "pgdown": true, "pgup": true, "ctrl+c": true, "home": true, "end": true, "shift+up": true, "shift+down": true, "shift+left": true, "shift+right": true}

func key(s string) keyMsg {
	if named[s] {
		return keyMsg{key: s}
	}
	if s == "space" {
		s = " "
	}
	return keyMsg{key: s, runes: []rune(s)}
}

func typeText(t *testing.T, m *model, s string) *model {
	for _, r := range s {
		if r == ' ' {
			m = drive(t, m, key("space"))
			continue
		}
		m = drive(t, m, key(string(r)))
	}
	return m
}

func view(m *model) string { return m.view() }

func st(m *model) *state { return m.s }

// sgrOnly matches the only escapes the console may emit itself: SGR.
var anyEscape = regexp.MustCompile(`\x1b[^\[]|\x1b\[[0-9;]*[^0-9;m]`)

// checkFrame asserts the frame fits the terminal and has no escape other
// than SGR colors.
func checkFrame(t *testing.T, m *model, w, h int) {
	t.Helper()
	v := view(m)
	lines := strings.Split(v, "\n")
	if len(lines) > h {
		t.Fatalf("frame has %d lines for height %d", len(lines), h)
	}
	for i, l := range lines {
		if lw := ansi.StringWidth(l); lw > w {
			t.Fatalf("line %d is %d cells wide (max %d): %q", i, lw, w, l)
		}
	}
	if anyEscape.MatchString(v) {
		t.Fatalf("frame contains a non-SGR escape: %q", anyEscape.FindString(v))
	}
}

func TestEveryScreenRendersAtEverySize(t *testing.T) {
	sizes := [][2]int{{50, 12}, {80, 24}, {120, 40}, {240, 70}}
	for _, c := range caps {
		for _, sz := range sizes {
			m := start(t, fixture(t), c, sz[0], sz[1])
			for tab := range tabCount {
				st(m).setTab(tab)
				checkFrame(t, m, sz[0], sz[1])
				if !strings.Contains(view(m), tabs[tab]) {
					t.Fatalf("%v %v: tab %s not shown", c, sz, tabs[tab])
				}
			}
			// Detail pages: finding, investigation, explain, map of a root.
			st(m).setTab(tabFindings)
			m = drive(t, m, key("enter"))
			checkFrame(t, m, sz[0], sz[1])
			if !strings.Contains(view(m), "OBSERVATION") {
				t.Fatalf("%v %v: finding detail missing:\n%s", c, sz, view(m))
			}
			m = drive(t, m, key("1"))
			checkFrame(t, m, sz[0], sz[1])
			if !strings.Contains(view(m), "INVESTIGATION") {
				t.Fatalf("%v %v: investigation missing:\n%s", c, sz, view(m))
			}
			m = drive(t, m, key("1"))
			checkFrame(t, m, sz[0], sz[1])
			if st(m).tab != tabMap || !strings.Contains(view(m), "MAP") {
				t.Fatalf("%v %v: map missing:\n%s", c, sz, view(m))
			}
			m = typeText(t, m, ":explain pod.crash-loop")
			m = drive(t, m, key("enter"))
			checkFrame(t, m, sz[0], sz[1])
			if !strings.Contains(view(m), "MEANING") {
				t.Fatalf("%v %v: explain missing:\n%s", c, sz, view(m))
			}
		}
	}
}

func TestTooSmallTerminal(t *testing.T) {
	m := start(t, fixture(t), caps[0], 30, 8)
	if !strings.Contains(view(m), "needs at least") {
		t.Fatal("a too small terminal must say so")
	}
	m = drive(t, m, sizeMsg{80, 24})
	checkFrame(t, m, 80, 24)
}

func TestSelectionByNumberArrowsMouseAndCommand(t *testing.T) {
	m := start(t, fixture(t), caps[0], 120, 40)
	fs := st(m).sortedFindings()
	if len(fs) < 10 {
		t.Fatalf("fixture has %d findings; the test needs 10+", len(fs))
	}
	// Number: 1 of 10+ waits for a second digit, Enter opens.
	m = drive(t, m, key("f"))
	m = drive(t, m, key("1"))
	if len(st(m).stack) != 0 || !strings.Contains(view(m), "row 1") {
		t.Fatal("1 must wait for more digits when 10+ rows exist")
	}
	m = drive(t, m, key("0"))
	if len(st(m).stack) != 1 || !strings.Contains(view(m), safe(fs[9].Analyzer)) {
		t.Fatalf("10 must open row 10:\n%s", view(m))
	}
	m = drive(t, m, key("esc"))
	m = drive(t, m, key("2"))
	m = drive(t, m, key("enter"))
	if len(st(m).stack) != 1 || !strings.Contains(view(m), safe(fs[1].Analyzer)) {
		t.Fatal("2 then Enter must open row 2")
	}
	m = drive(t, m, key("esc"))
	// Arrows.
	m = drive(t, m, key("down"))
	m = drive(t, m, key("down"))
	if st(m).cursor[tabFindings] != 3 {
		t.Fatalf("cursor at %d, want 3", st(m).cursor[tabFindings])
	}
	m = drive(t, m, key("enter"))
	if !strings.Contains(view(m), safe(fs[3].Analyzer)) {
		t.Fatal("Enter must open the selected row")
	}
	m = drive(t, m, key("esc"))
	// Mouse: click a tab, click a row (select), click again (open).
	view(m)
	lay := m.lay
	var incTab zone
	for _, z := range lay.zones {
		if z.tab == tabIncidents {
			incTab = z
		}
	}
	m = drive(t, m, mouseMsg{x: incTab.x0 + 1, y: incTab.y, button: mouseLeft, press: true})
	if st(m).tab != tabIncidents {
		t.Fatal("clicking the Incidents tab must switch to it")
	}
	m = drive(t, m, key("f"))
	view(m)
	y := m.lay.itemsTop + 4
	m = drive(t, m, mouseMsg{x: 10, y: y, button: mouseLeft, press: true})
	if st(m).cursor[tabFindings] != 4 || len(st(m).stack) != 0 {
		t.Fatalf("first click selects row 5, cursor %d", st(m).cursor[tabFindings])
	}
	m = drive(t, m, mouseMsg{x: 10, y: y, button: mouseLeft, press: true})
	if len(st(m).stack) != 1 {
		t.Fatal("second click on the selected row opens it")
	}
	// Mouse on a button: [1] Investigate.
	view(m)
	for _, z := range m.lay.zones {
		if z.button == 0 {
			m = drive(t, m, mouseMsg{x: z.x0, y: z.y, button: mouseLeft, press: true})
			break
		}
	}
	if !strings.Contains(view(m), "INVESTIGATION") {
		t.Fatalf("clicking [1] must investigate:\n%s", view(m))
	}
	// Back button by click.
	view(m)
	for _, z := range m.lay.zones {
		if z.button >= 0 && z.button == len(st(m).current().buttons) {
			m = drive(t, m, mouseMsg{x: z.x0, y: z.y, button: mouseLeft, press: true})
			break
		}
	}
	if strings.Contains(view(m), "INVESTIGATION") {
		t.Fatal("clicking [esc] Back must go back")
	}
	// Wheel scrolls.
	st(m).stack = nil
	st(m).setTab(tabFindings)
	st(m).cursor[tabFindings] = 0
	m = drive(t, m, mouseMsg{button: mouseWheelDown, press: true})
	if st(m).cursor[tabFindings] != 3 {
		t.Fatalf("wheel down moves 3, cursor %d", st(m).cursor[tabFindings])
	}
	// Command.
	m = typeText(t, m, ":incidents")
	m = drive(t, m, key("enter"))
	if st(m).tab != tabIncidents {
		t.Fatal(":incidents must switch screens")
	}
	m = drive(t, m, key("1"))
	if !strings.Contains(view(m), "INVESTIGATION") {
		t.Fatalf("an incident opens its investigation:\n%s", view(m))
	}
}

func TestCommandsAndHostileInput(t *testing.T) {
	src := fixture(t)
	m := start(t, src, caps[0], 100, 30)
	cases := []struct {
		in, want string
	}{
		{":bogus", "unknown command"},
		{":inv not a target", "invalid target"},
		{":map deployment/nao-existe", "not in this snapshot"},
		{":explain nada.disso", "unknown rule"},
		{":open 9999", "no row 9999"},
		{":open x", "usage: :open"},
		{":ns a;rm -rf /", "invalid namespace"},
	}
	for _, c := range cases {
		m = typeText(t, m, c.in)
		m = drive(t, m, key("enter"))
		if !strings.Contains(view(m), c.want) {
			t.Fatalf("%q: want %q in footer:\n%s", c.in, c.want, view(m))
		}
		checkFrame(t, m, 100, 30)
	}
	// Escapes, control characters and a 10k paste never reach the screen.
	m = drive(t, m, key(":"))
	m = drive(t, m, keyMsg{runes: []rune("\x1b]52;c;ZXZpbA==\x07\x1b[2J" + strings.Repeat("A", 10000)), paste: true})
	checkFrame(t, m, 100, 30)
	if n := len([]rune(string(m.input))); n > maxCommand {
		t.Fatalf("command input grew to %d runes", n)
	}
	m = drive(t, m, key("esc"))
	// Namespace change triggers a rescan with the new scope.
	before := src.scans
	m = typeText(t, m, ":ns teste-a,teste-b")
	m = drive(t, m, key("enter"))
	if src.scans != before+1 || src.scope != "teste-a,teste-b" {
		t.Fatalf("ns must rescan with the new scope: scans %d scope %q", src.scans, src.scope)
	}
	// Filter narrows findings and Esc clears it.
	m = drive(t, m, key("f"))
	m = typeText(t, m, "/oom")
	if got := len(st(m).sortedFindings()); got != 1 {
		t.Fatalf("filter oom kept %d findings", got)
	}
	m = drive(t, m, key("esc"))
	if st(m).filter != "" {
		t.Fatal("Esc must clear the filter")
	}
	// Tab completion of commands.
	m = typeText(t, m, ":expl")
	m = drive(t, m, key("tab"))
	if string(m.input) != "explain " {
		t.Fatalf("tab completion gave %q", string(m.input))
	}
}

func TestClusterTextCannotInjectEscapes(t *testing.T) {
	src := fixture(t)
	evil := "\x1b]0;owned\x07\x1b[2J\x1b[31mred\u202eevil\x00"
	src.snap.Report.Findings[0].Explanation = evil
	src.snap.Report.Findings[0].Resource.Name = evil
	src.snap.Report.Incidents[0].Resource.Name = evil
	src.snap.Notes = append(src.snap.Notes, evil)
	for _, c := range caps {
		m := start(t, src, c, 120, 40)
		for tab := range tabCount {
			st(m).setTab(tab)
			checkFrame(t, m, 120, 40)
			if strings.Contains(view(m), "\u202e") || strings.Contains(view(m), "\x00") {
				t.Fatal("format/control characters from the cluster reached the screen")
			}
		}
		st(m).setTab(tabFindings)
		for i := range len(st(m).sortedFindings()) {
			st(m).cursor[tabFindings] = i
			m = drive(t, m, key("enter"))
			checkFrame(t, m, 120, 40)
			m = drive(t, m, key("esc"))
		}
	}
}

func TestFailuresAreShownAndRecoverable(t *testing.T) {
	src := fixture(t)
	good := src.snap
	src.scanErr = errors.New("dial tcp 10.0.0.1:443: i/o timeout")
	m := start(t, src, caps[0], 100, 30)
	if !strings.Contains(view(m), "Collection failed") || !strings.Contains(view(m), "i/o timeout") {
		t.Fatalf("collection error must be shown:\n%s", view(m))
	}
	for tab := range tabCount {
		st(m).setTab(tab)
		checkFrame(t, m, 100, 30)
		m = drive(t, m, key("enter"))
		m = drive(t, m, key("1"))
	}
	src.scanErr = nil
	m = drive(t, m, key("o"))
	m = drive(t, m, key("r"))
	if st(m).snap != good {
		t.Fatal("r must retry and recover")
	}
	src.invErr = errors.New("planner rejected")
	m = drive(t, m, key("i"))
	m = drive(t, m, key("1"))
	if !strings.Contains(view(m), "failed after") || !strings.Contains(view(m), "planner rejected") {
		t.Fatalf("investigation error must be shown:\n%s", view(m))
	}
	// A second job while one runs is refused, not queued.
	st(m).begin("scan", "", "collecting", time.Now())
	m = drive(t, m, key("r"))
	if !strings.Contains(view(m), "already running") {
		t.Fatal("a job while busy must be refused with a message")
	}
}

func TestEmptyAndHugeSnapshots(t *testing.T) {
	src := fixture(t)
	empty := *src.snap
	empty.Report.Findings, empty.Report.Incidents = nil, nil
	src.snap = &empty
	m := start(t, src, caps[0], 80, 24)
	for tab := range tabCount {
		st(m).setTab(tab)
		checkFrame(t, m, 80, 24)
		m = drive(t, m, key("enter"))
		m = drive(t, m, key("5"))
		checkFrame(t, m, 80, 24)
	}
	big := fixture(t)
	base := big.snap.Report.Findings
	for i := range 5000 {
		f := base[i%len(base)]
		f.ID = fmt.Sprint(i)
		f.Resource.Name = fmt.Sprintf("pod-%05d", i)
		big.snap.Report.Findings = append(big.snap.Report.Findings, f)
	}
	m = start(t, big, caps[0], 120, 40)
	started := time.Now()
	m = drive(t, m, key("f"))
	m = drive(t, m, key("end"))
	checkFrame(t, m, 120, 40)
	if !strings.Contains(view(m), fmt.Sprintf("of %d", len(big.snap.Report.Findings))) {
		t.Fatalf("the position indicator must show the total:\n%s", view(m))
	}
	if d := time.Since(started); d > 2*time.Second {
		t.Fatalf("5000 findings took %s to page", d)
	}
}

// TestRandomEventsNeverBreakTheScreen sends random keys, clicks, wheel,
// resizes and results, checking every frame.
func TestRandomEventsNeverBreakTheScreen(t *testing.T) {
	keys := []string{"up", "down", "left", "right", "enter", "esc", "tab", "shift+tab", "pgup", "pgdown", "backspace", "space", "1", "2", "3", "9", "0", "o", "f", "i", "m", "c", "h", "?", "/", ":", "g", "G", "j", "k", "x", "q", "r"}
	for seed := int64(1); seed <= 6; seed++ {
		rng := rand.New(rand.NewSource(seed))
		src := fixture(t)
		w, h := 80, 24
		m := start(t, src, caps[int(seed)%len(caps)], w, h)
		for step := range 1500 {
			switch r := rng.Intn(100); {
			case r < 70:
				k := keys[rng.Intn(len(keys))]
				if k == "q" && len(st(m).stack) == 0 {
					continue
				}
				m = drive(t, m, key(k))
			case r < 85:
				m = drive(t, m, mouseMsg{x: rng.Intn(w + 5), y: rng.Intn(h + 5), button: mouseLeft, press: true})
			case r < 90:
				b := mouseWheelUp
				if rng.Intn(2) == 0 {
					b = mouseWheelDown
				}
				m = drive(t, m, mouseMsg{button: b, press: true})
			case r < 95:
				w, h = 40+rng.Intn(200), 8+rng.Intn(70)
				m = drive(t, m, sizeMsg{w, h})
			case r < 97:
				src.scanErr = nil
				if rng.Intn(3) == 0 {
					src.scanErr = errors.New("simulated API failure")
				}
				st(m).running = nil
				m = drive(t, m, key("r"))
			default:
				m = drive(t, m, investigationMsg{target: "demo/pod/crash", err: errors.New("simulated")})
			}
			if w >= minWidth && h >= minHeight {
				func() {
					defer func() {
						if p := recover(); p != nil {
							t.Fatalf("seed %d step %d: panic %v", seed, step, p)
						}
					}()
					checkFrame(t, m, w, h)
				}()
			}
		}
	}
}

func TestPlainModeByNumberAndCommand(t *testing.T) {
	src := fixture(t)
	in := strings.NewReader("f\n2\n1\nb\nb\n:map demo/deployment/checkout\n1\ni\n1\nn\np\nbogus\n:ns bad;x\nc\nh\nq\n")
	var out strings.Builder
	if err := RunPlain(context.Background(), src, tui.Caps{}, in, &out, 100); err != nil {
		t.Fatal(err)
	}
	got := out.String()
	for _, want := range []string{"== Findings ==", "OBSERVATION", "INVESTIGATION", "MAP", "unknown command bogus", "invalid namespace scope", "== Coverage ==", "== Help ==", "type a row number"} {
		if !strings.Contains(got, want) {
			t.Fatalf("plain mode output misses %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "\x1b") {
		t.Fatal("plain mode without color must not print escapes")
	}
	// End of input quits cleanly.
	if err := RunPlain(context.Background(), src, tui.Caps{}, strings.NewReader(""), &out, 100); err != nil {
		t.Fatal(err)
	}
}

// TestResizeSweepKeepsEveryScreenValid resizes continuously (narrow to
// wide, short to tall and back) on every screen and detail page, with the
// selection near the end, and while a job runs.
func TestResizeSweepKeepsEveryScreenValid(t *testing.T) {
	src := fixture(t)
	m := start(t, src, caps[0], 80, 24)
	pages := []func(m *model) *model{}
	for tab := range tabCount {
		pages = append(pages, func(m *model) *model { st(m).setTab(tab); return m })
	}
	pages = append(pages,
		func(m *model) *model { st(m).setTab(tabFindings); return drive(t, m, key("enter")) },
		func(m *model) *model {
			st(m).setTab(tabIncidents)
			return drive(t, m, key("enter"))
		},
	)
	sizes := [][2]int{}
	for w := 30; w <= 250; w += 17 {
		sizes = append(sizes, [2]int{w, 6 + (w*7)%75})
	}
	for i := len(sizes) - 1; i >= 0; i-- {
		sizes = append(sizes, [2]int{sizes[i][0], 80 - sizes[i][1]%70})
	}
	for pi, open := range pages {
		m = open(m)
		m = drive(t, m, key("end"))
		for _, busy := range []bool{false, true} {
			st(m).running = nil
			if busy {
				st(m).begin("scan", "", "collecting all namespaces", time.Now())
			}
			for _, sz := range sizes {
				m = drive(t, m, sizeMsg{sz[0], sz[1]})
				v := view(m)
				if sz[0] < minWidth || sz[1] < minHeight {
					if !strings.Contains(v, "needs at least") {
						t.Fatalf("page %d at %v: too-small message missing", pi, sz)
					}
					continue
				}
				checkFrame(t, m, sz[0], sz[1])
				p := st(m).current()
				if len(p.items) > 0 && st(m).cursorPos() < len(p.items) && p.items[st(m).cursorPos()].act != nil {
					sel := p.items[st(m).cursorPos()].l.plain()
					probe := strings.TrimSpace(sel)
					if len([]rune(probe)) > 12 {
						probe = string([]rune(probe)[:12])
					}
					if !strings.Contains(stripStyle(v), probe) {
						t.Fatalf("page %d at %v: the selected row %q scrolled out of view:\n%s", pi, sz, probe, stripStyle(v))
					}
				}
			}
		}
		st(m).running = nil
		st(m).stack = nil
	}
}

// TestHostileContentEverywhere puts terminal-control payloads, bidi and
// zero-width characters, wide CJK text and huge strings into every field
// the console shows, and hostile values into every input path.
func TestHostileContentEverywhere(t *testing.T) {
	payloads := []string{
		"\x1b]52;c;ZXZpbA==\x07",      // OSC 52 clipboard write
		"\x1bP+q544e\x1b\\",           // DCS request
		"\x1b[6n",                     // cursor position report request
		"\x1b[?1049l\x1b[2J\x1b[H",    // leave alt screen, clear, home
		"\x9b31m",                     // 8-bit CSI
		"admin\u202egpj.exe",          // right-to-left override
		"zero\u200bwidth\u2060joiner", // zero-width
		"\x00\x07\x08\x7f",            // NUL, BEL, BS, DEL
		strings.Repeat("宽字符", 200),    // wide characters
		strings.Repeat("A", 100000),   // huge
	}
	evil := strings.Join(payloads[:8], "")
	src := fixture(t)
	r := &src.snap.Report
	for i := range r.Findings {
		r.Findings[i].Explanation = evil + payloads[8]
		r.Findings[i].NextSteps = []string{payloads[9]}
		r.Findings[i].EvidenceRefs = append(r.Findings[i].EvidenceRefs, evil)
	}
	for i := range r.Incidents {
		r.Incidents[i].Rules = append(r.Incidents[i].Rules, evil)
	}
	for i := range r.Coverage {
		r.Coverage[i].Reason = evil
		r.Coverage[i].IncompleteNamespaces = []string{evil}
	}
	src.snap.Notes = payloads
	for _, c := range caps {
		for _, sz := range [][2]int{{50, 12}, {132, 43}} {
			m := start(t, src, c, sz[0], sz[1])
			for tab := range tabCount {
				st(m).setTab(tab)
				checkFrame(t, m, sz[0], sz[1])
				m = drive(t, m, key("enter"))
				checkFrame(t, m, sz[0], sz[1])
				m = drive(t, m, key("1"))
				checkFrame(t, m, sz[0], sz[1])
				for _, bad := range []string{"\u202e", "\u200b", "\u2060", "\x00", "\x07", "\x9b"} {
					if strings.Contains(view(m), bad) {
						t.Fatalf("%q from the cluster reached the screen", bad)
					}
				}
				st(m).stack = nil
			}
		}
	}
	// Input paths: commands, targets, numbers, pasted newlines, clicks.
	m := start(t, fixture(t), caps[0], 100, 30)
	for _, in := range []string{
		":inv ../../etc/passwd",
		":map ../../../x",
		":open 99999999999999999999999",
		":99999999999999999999999",
		":ns $(id)",
		":ns `reboot`",
		":explain ../../knowledge",
		":find " + strings.Repeat("x", 5000),
	} {
		m = typeText(t, m, in)
		m = drive(t, m, key("enter"))
		checkFrame(t, m, 100, 30)
		for _, a := range st(m).running {
			if strings.Contains(a.target, "..") || strings.Contains(a.label, "..") {
				t.Fatalf("%q started a job: %v", in, a)
			}
		}
	}
	// A pasted newline must not submit (and run) a command.
	m = drive(t, m, key(":"))
	m = drive(t, m, keyMsg{runes: []rune("quit\nscan\r"), paste: true})
	if m.mode != "command" || strings.ContainsAny(string(m.input), "\n\r") {
		t.Fatal("a pasted newline must stay in the input as nothing, not submit it")
	}
	m = drive(t, m, key("esc"))
	for _, e := range []mouseMsg{{x: -5, y: -5, button: mouseLeft, press: true}, {x: 1 << 30, y: 1 << 30, button: mouseLeft, press: true}, {x: 3, y: 1, button: mouseRight, press: true}} {
		m = drive(t, m, e)
		checkFrame(t, m, 100, 30)
	}
}

// TestConsoleHasNoWritePath checks the package cannot run programs, open
// network connections or write files: its imports are limited.
func TestConsoleHasNoWritePath(t *testing.T) {
	forbidden := []string{`"os/exec"`, `"net"`, `"net/http"`, `"unsafe"`, `"syscall"`, `"os/signal"`, `"plugin"`}
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, imp := range forbidden {
			if strings.Contains(string(raw), imp) {
				t.Fatalf("%s imports %s", f, imp)
			}
		}
		for _, call := range []string{"os.Create(", "os.WriteFile(", "os.OpenFile(", "os.Remove(", "os.Setenv("} {
			if strings.Contains(string(raw), call) {
				t.Fatalf("%s calls %s", f, call)
			}
		}
	}
}

// TestTypedBurstRunsCommandButPasteDoesNot: fast typing arrives as one
// message and must work; a bracketed paste with a newline must not submit.
func TestTypedBurstRunsCommandButPasteDoesNot(t *testing.T) {
	m := start(t, fixture(t), caps[0], 100, 30)
	m = drive(t, m, keyMsg{runes: []rune(":explain pod.crash-loop\r")})
	if !strings.Contains(view(m), "MEANING") {
		t.Fatalf("a typed burst must run the command:\n%s", view(m))
	}
	m = drive(t, m, key("esc"))
	m = drive(t, m, keyMsg{runes: []rune("fj")})
	if st(m).tab != tabFindings || st(m).cursor[tabFindings] != 1 {
		t.Fatalf("burst keys must act one by one: tab %d cursor %d", st(m).tab, st(m).cursor[tabFindings])
	}
	m = drive(t, m, key(":"))
	m = drive(t, m, keyMsg{runes: []rune("quit\r"), paste: true})
	if m.mode != "command" {
		t.Fatal("a paste must not submit the command")
	}
}

// The overview names the cluster and its version before the ID when the
// source knows them, and shows the ID alone when it does not.
func TestOverviewNamesTheCluster(t *testing.T) {
	plainCaps := tui.Caps{Unicode: true}
	f := fixture(t)
	m := start(t, f, plainCaps, 120, 30)
	if v := m.view(); !strings.Contains(v, "id fixture") || strings.Contains(v, "Kubernetes v") {
		t.Fatalf("without names:\n%s", v)
	}
	f = fixture(t)
	f.snap.Cluster = ClusterInfo{Name: "lab", Version: "v1.37.0"}
	m = start(t, f, plainCaps, 120, 30)
	if v := m.view(); !strings.Contains(v, "Cluster    replay fixture  cluster lab · Kubernetes v1.37.0") || !strings.Contains(v, "KubeGuardrail") || !strings.Contains(v, "Collected") || !strings.Contains(v, "took ") {
		t.Fatalf("with names:\n%s", v)
	}
}

func TestTextModeHandsTheMouseToTheTerminal(t *testing.T) {
	m := start(t, fixture(t), caps[0], 100, 30)
	m.update(key("t"))
	if !m.textMode || m.termModes != mouseOff {
		t.Fatalf("text mode on: textMode=%v termModes=%q", m.textMode, m.termModes)
	}
	if !strings.Contains(m.view(), "TEXT MODE") {
		t.Fatal("the header does not show text mode")
	}
	// Keys keep working while the terminal has the mouse.
	m.termModes = ""
	m.update(key("f"))
	if m.s.tab != tabFindings {
		t.Fatalf("tab = %d, want Findings", m.s.tab)
	}
	if f := stripStyle(m.footer()); !strings.Contains(f, "TEXT MODE") || !strings.Contains(f, "[t] or [Esc] back to the console") {
		t.Fatalf("text mode must keep saying how to leave it: %q", f)
	}
	m.update(key("t"))
	if m.textMode || m.termModes != mouseOn+eraseScreen || strings.Contains(m.view(), "TEXT MODE") {
		t.Fatalf("t did not leave text mode: textMode=%v termModes=%q", m.textMode, m.termModes)
	}
	// Esc leaves it too, before it goes back or counts toward Overview.
	m.update(key("t"))
	m.termModes = ""
	m.update(key("esc"))
	if m.textMode || m.termModes != mouseOn+eraseScreen || m.escs != 0 || m.s.tab != tabFindings {
		t.Fatalf("Esc in text mode: textMode=%v termModes=%q escs=%d tab=%d", m.textMode, m.termModes, m.escs, m.s.tab)
	}
}

func TestEscThreeTimesGoesToOverviewFromAScreen(t *testing.T) {
	m := start(t, fixture(t), caps[0], 100, 30)
	m = drive(t, m, key("f"))
	m = drive(t, m, key("esc"))
	m = drive(t, m, key("esc"))
	if st(m).tab != tabFindings || !strings.Contains(view(m), "1 more time") {
		t.Fatalf("two Esc must stay on Findings and say how many remain:\n%s", stripStyle(view(m)))
	}
	m = drive(t, m, key("esc"))
	if st(m).tab != tabOverview {
		t.Fatalf("the third Esc must go to Overview, tab = %d", st(m).tab)
	}
	// Another key between presses starts the count again.
	m = drive(t, m, key("c"))
	m = drive(t, m, key("esc"))
	m = drive(t, m, key("j"))
	m = drive(t, m, key("esc"))
	m = drive(t, m, key("esc"))
	if st(m).tab != tabCoverage {
		t.Fatal("Esc presses split by another key must not count together")
	}
	// In a sub-page Esc goes back one step and is not counted.
	m = drive(t, m, key("f"))
	m = drive(t, m, key("enter"))
	if len(st(m).stack) != 1 {
		t.Fatal("Enter must open the finding")
	}
	m = drive(t, m, key("esc"))
	if len(st(m).stack) != 0 || st(m).tab != tabFindings || m.escs != 0 {
		t.Fatalf("Esc in a sub-page must go back one step: stack %d tab %d escs %d", len(st(m).stack), st(m).tab, m.escs)
	}
}

func TestErrorsShowAsErrors(t *testing.T) {
	m := start(t, fixture(t), caps[0], 100, 30)
	m = typeText(t, m, ":open x")
	m = drive(t, m, key("enter"))
	footer := m.footer()
	if st(m).flashRole != tui.Critical || !strings.Contains(footer, caps[0].G().Cross) || !strings.Contains(footer, caps[0].Paint(tui.Critical, caps[0].G().Cross)[:4]) {
		t.Fatalf("a refused command must show as an error: %q", footer)
	}
	m = drive(t, m, key("t"))
	if st(m).flashRole == tui.Critical {
		t.Fatal("information must not show as an error")
	}
}

func TestJobsRunInBackgroundAndAnnounceWhenDone(t *testing.T) {
	m := start(t, fixture(t), caps[0], 120, 30)
	clock := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	m.now = func() time.Time { return clock }
	st(m).notices = nil
	// A collection runs; an investigation can start beside it.
	scan := m.do(&job{kind: "scan"})
	if len(scan) != 1 {
		t.Fatal("the collection must start")
	}
	inv := m.do(&job{kind: "investigate", target: "demo/Deployment/checkout"})
	if len(inv) != 1 || len(st(m).running) != 2 {
		t.Fatalf("an investigation must run beside a collection: %v", st(m).running)
	}
	head := stripStyle(strings.SplitN(view(m), "\n", 2)[0])
	if !strings.Contains(head, "collecting") || !strings.Contains(head, "investigating") {
		t.Fatalf("the header must name every running job: %q", head)
	}
	// A second collection is refused and names the one running.
	if again := m.do(&job{kind: "scan"}); len(again) != 0 || !strings.Contains(st(m).flash, "collecting") || !strings.Contains(st(m).flash, "already running") {
		t.Fatalf("a second collection must be refused by name: %q", st(m).flash)
	}
	clock = clock.Add(1200 * time.Millisecond)
	m.update(inv[0]())
	m.update(scan[0]())
	if len(st(m).running) != 0 || len(st(m).notices) != 2 {
		t.Fatalf("finished jobs must leave notices: running %v notices %v", st(m).running, st(m).notices)
	}
	if head := stripStyle(strings.SplitN(view(m), "\n", 2)[0]); !strings.Contains(head, "collected in 1.2s") {
		t.Fatalf("the header must say the job finished: %q", head)
	}
	clock = clock.Add(noticeFor + time.Second)
	m.update(tickMsg{})
	if len(st(m).notices) != 0 || st(m).flash == "" {
		t.Fatalf("notices must disappear; the footer message keeps its own time: %v %q", st(m).notices, st(m).flash)
	}
	// The footer message leaves on its own too, then the ticks stop.
	clock = clock.Add(flashError + time.Second)
	m.update(tickMsg{})
	if st(m).flash != "" || m.ticking() {
		t.Fatalf("the footer message must disappear and the ticks stop: %q", st(m).flash)
	}
}

func TestQAsksBeforeLeaving(t *testing.T) {
	m := start(t, fixture(t), caps[0], 120, 30)
	m = drive(t, m, key("f"))
	m = drive(t, m, key("enter"))
	m = drive(t, m, key("q"))
	if m.quit || !m.confirmQuit || !strings.Contains(stripStyle(m.view()), "Leave the K8G console?") {
		t.Fatal("q must ask before leaving")
	}
	m = drive(t, m, key("n"))
	if m.quit || m.confirmQuit || len(st(m).stack) != 1 {
		t.Fatal("n must stay where the console was")
	}
	m = drive(t, m, key("q"))
	m = drive(t, m, key("y"))
	if !m.quit {
		t.Fatal("y must leave")
	}
}

func TestCommandCursorBlinks(t *testing.T) {
	m := start(t, fixture(t), caps[0], 100, 30)
	m = drive(t, m, key(":"))
	if !m.ticking() {
		t.Fatal("an open command line must tick so its cursor blinks")
	}
	shown := m.footer()
	for range 3 {
		m.update(tickMsg{})
	}
	if m.footer() == shown {
		t.Fatal("the cursor must blink")
	}
	m = drive(t, m, key("x"))
	if !strings.Contains(m.footer(), caps[0].Reverse(" ")) {
		t.Fatal("the cursor must show right after a key")
	}
}

func TestCoverageColumnsLineUp(t *testing.T) {
	m := start(t, fixture(t), tui.Caps{Unicode: true}, 140, 60)
	m = drive(t, m, key("c"))
	lines := strings.Split(stripStyle(view(m)), "\n")
	col := -1
	for _, l := range lines {
		if i := strings.Index(l, "STATUS"); i >= 0 && strings.Contains(l, "RESOURCE") {
			col = i
			continue
		}
		if col < 0 || !strings.HasPrefix(l, "      ") || strings.Contains(l, " note ") {
			continue
		}
		for _, status := range []string{"complete", "partial", "failed", "forbidden"} {
			if i := strings.Index(l, " "+status); i >= 0 {
				if i+1 != col {
					t.Fatalf("status column at %d, heading at %d: %q", i+1, col, l)
				}
				break
			}
		}
	}
	if col < 0 {
		t.Fatal("no coverage heading")
	}
}

func TestIntroOnlyWhileTheFirstCollectionRuns(t *testing.T) {
	m := newModel(context.Background(), newState(fixture(t), caps[0]))
	m.update(sizeMsg{100, 30})
	clock := time.Unix(1_700_000_000, 0)
	m.now = func() time.Time { return clock }
	cmds := m.start()
	if !m.intro || !m.ticking() || m.tickPace() != introTick {
		t.Fatal("the first collection does not open on the intro")
	}
	clock = clock.Add(introType / 2)
	half := stripStyle(m.view())
	if strings.Contains(half, introText) || !strings.Contains(half, introText[:5]) {
		t.Fatalf("the line is not typing in:\n%s", half)
	}
	clock = clock.Add(introType)
	full := stripStyle(m.view())
	if !strings.Contains(full, introText) || !strings.Contains(full, caps[0].G().Bar) {
		t.Fatalf("typed line or bar missing:\n%s", full)
	}
	checkFrame(t, m, 100, 30)
	runCmds(m, cmds, 0)
	if m.intro || strings.Contains(stripStyle(m.view()), introText) {
		t.Fatal("the intro stayed after the collection")
	}
	if strings.Contains(stripStyle(m.view()), "collected in") {
		t.Fatal("the first collection left a notice; the intro already showed it")
	}
	// A later scan runs in the header, never on the intro.
	runCmds(m, m.update(key("r")), 0)
	if m.intro {
		t.Fatal("a rescan brought the intro back")
	}
}

func TestHoldingEscOnOverviewAsksToQuit(t *testing.T) {
	m := start(t, fixture(t), caps[0], 100, 30)
	clock := time.Unix(1_700_000_000, 0)
	m.now = func() time.Time { return clock }
	// Single presses a second apart are not a hold.
	for range 8 {
		m.update(key("esc"))
		clock = clock.Add(time.Second)
	}
	if m.confirmQuit {
		t.Fatal("separate Esc presses opened the quit question")
	}
	// A held key: a first delay, then a repeat every 33ms.
	m.update(key("esc"))
	clock = clock.Add(600 * time.Millisecond)
	for i := range 140 {
		m.update(key("esc"))
		clock = clock.Add(33 * time.Millisecond)
		if hint := strings.Contains(st(m).flash, "keep holding Esc"); i < 60 && hint {
			t.Fatalf("the hold hint showed after %s; it waits 3s", 600*time.Millisecond+time.Duration(i)*33*time.Millisecond)
		} else if i == 130 && !hint {
			t.Fatal("no hold hint after 3s")
		}
	}
	if !m.confirmQuit {
		t.Fatal("holding Esc for 5s did not ask to quit")
	}
	v := stripStyle(m.view())
	if !strings.Contains(v, "Leave the K8G console?") || !strings.Contains(v, "[y] Yes") || !strings.Contains(v, "[n] No") {
		t.Fatalf("quit question missing:\n%s", v)
	}
	checkFrame(t, m, 100, 30)
	// The hold goes on: still asking.
	m.update(key("esc"))
	if !m.confirmQuit || m.quit {
		t.Fatal("the held Esc answered the question")
	}
	m.update(key("n"))
	if m.confirmQuit || m.quit {
		t.Fatal("n did not keep the console open")
	}
	// Ask again and say yes.
	m.confirmQuit = true
	m.update(key("y"))
	if !m.quit {
		t.Fatal("y did not quit")
	}
}

func TestTrailShowsWhereTheConsoleIs(t *testing.T) {
	m := start(t, fixture(t), caps[0], 120, 30)
	m = drive(t, m, key("i"))
	if lines := strings.Split(stripStyle(m.view()), "\n"); strings.Contains(lines[3], "›") {
		t.Fatalf("a screen without pages shows a trail: %q", lines[3])
	}
	m = drive(t, m, key("enter"))
	lines := strings.Split(stripStyle(m.view()), "\n")
	if !strings.Contains(lines[3], "path  Incidents › Investigation: ") {
		t.Fatalf("trail under the tabs: %q", lines[3])
	}
	if !strings.Contains(m.view(), caps[0].Reverse(" Incidents ")) {
		t.Fatal("the screen the page was opened from is not highlighted")
	}
	if n := strings.Count(stripStyle(m.view()), "›"); n != 1 {
		t.Fatalf("the trail shows %d times, want once under the tabs", n)
	}
	m = drive(t, m, key("esc"))
	if lines := strings.Split(stripStyle(m.view()), "\n"); strings.Contains(lines[3], "›") {
		t.Fatalf("trail stayed after going back: %q", lines[3])
	}
}

func TestNotesShareOneShape(t *testing.T) {
	// A list screen's caveat is a footnote: under the list, just above
	// the key bar, never between the title and the keys line, and with
	// the same bar and NOTE badge as every other note.
	for k, want := range map[string]string{"c": "a partial list means absence proves nothing", "i": "ownership correlation is not causal proof"} {
		m := start(t, fixture(t), caps[1], 120, 60)
		m = drive(t, m, key(k))
		lines := strings.Split(stripStyle(m.view()), "\n")
		at, keysAt := -1, -1
		for i, l := range lines {
			if strings.Contains(l, want) {
				at = i
			}
			if keysAt < 0 && strings.HasPrefix(strings.TrimSpace(l), "keys") {
				keysAt = i
			}
		}
		if at < 0 || !strings.HasPrefix(lines[at], " | [NOTE]  ") {
			t.Fatalf("screen %s: the footnote opens with the bar and the NOTE badge: line %d", k, at)
		}
		if keysAt < 0 || at < keysAt {
			t.Fatalf("screen %s: the footnote (line %d) must come after the keys line (%d)", k, at, keysAt)
		}
		// Below it only the key bar: a rule and the footer lines.
		if rest := len(lines) - at; rest > 4 {
			t.Fatalf("screen %s: the footnote must sit just above the key bar, %d lines from the end", k, rest)
		}
	}
	// The help screen's notes are part of its content and have the same shape.
	m := drive(t, start(t, fixture(t), caps[1], 120, 120), key("h"))
	found := false
	for _, l := range strings.Split(stripStyle(m.view()), "\n") {
		if strings.Contains(l, "[NOTE]") {
			found = strings.HasPrefix(l, " | [NOTE]  ")
		}
	}
	if !found {
		t.Fatal("help: every note opens with the bar and the NOTE badge")
	}
}

func TestKeysAndCommandsIgnoreCase(t *testing.T) {
	// A shortcut in upper case does what the lower-case one does.
	for _, k := range []string{"F", "I", "C", "H", "M", "O"} {
		lo := drive(t, start(t, fixture(t), caps[1], 120, 30), key(strings.ToLower(k)))
		up := drive(t, start(t, fixture(t), caps[1], 120, 30), key(k))
		if lo.s.tab != up.s.tab {
			t.Fatalf("%s went to tab %d, %s to %d", k, up.s.tab, strings.ToLower(k), lo.s.tab)
		}
	}
	m := drive(t, start(t, fixture(t), caps[1], 120, 30), key("Q"))
	if !m.confirmQuit {
		t.Fatal("Q must ask to quit like q")
	}
	m = drive(t, m, key("Y"))
	if !m.quit {
		t.Fatal("Y must answer the question like y")
	}

	// A command and its fixed words in any case.
	m = start(t, fixture(t), caps[1], 120, 30)
	m = drive(t, m, key("f"))
	st(m).run(":SORT RULE DESC")
	if lbl := st(m).sortLabel(); !strings.Contains(lbl, "rule") || !strings.Contains(lbl, "descending") {
		t.Fatalf(":SORT RULE DESC must sort like :sort rule desc: %q", lbl)
	}
	st(m).run(":EXPLAIN POD.CRASH-LOOP")
	if top := st(m).current(); top.title == "" || st(m).flashRole == tui.Critical {
		t.Fatalf(":EXPLAIN must find the rule: %q", st(m).flash)
	}

	// A target typed in another case names the same resource.
	for _, target := range []string{"demo/Deployment/checkout", "DEMO/DEPLOYMENT/CHECKOUT", "Demo/deployment/Checkout"} {
		m = start(t, fixture(t), caps[1], 120, 30)
		j := st(m).run(":investigate " + target)
		if j == nil || j.target != "demo/Deployment/checkout" {
			t.Fatalf("%s must investigate demo/Deployment/checkout, got %+v (%q)", target, j, st(m).flash)
		}
		if key, err := st(m).resolve(target); err != "" || key == "" {
			t.Fatalf("%s must resolve for :map: %q", target, err)
		}
	}
}

// p opens Preferences like the other screens' letters (, and :settings
// too), and t is text mode everywhere, a resource page included.
func TestSettingsKeyAndTextModeKey(t *testing.T) {
	m := start(t, fixture(t), caps[0], 100, 30)
	drive(t, m, key("p"))
	if m.s.tab != tabSettings || m.textMode {
		t.Fatalf("p: tab=%d textMode=%v", m.s.tab, m.textMode)
	}
	drive(t, m, key("o"))
	drive(t, m, key(","))
	if m.s.tab != tabSettings {
		t.Fatalf(", must still open Preferences: %d", m.s.tab)
	}
	drive(t, m, key("o"))
	command("settings")(t, m)
	if m.s.tab != tabSettings {
		t.Fatalf(":settings must still open Preferences: %d", m.s.tab)
	}
	drive(t, m, key("s"))
	if m.s.tab != tabSRE {
		t.Fatalf("s opens SRE: %d", m.s.tab)
	}
	command("find checkout")(t, m)
	drive(t, m, key("enter"))
	drive(t, m, key("t"))
	if !m.textMode {
		t.Fatalf("t on a %s page must be text mode", screenName(m))
	}
	head := strings.Split(stripStyle(view(m)), "\n")[1]
	if !strings.Contains(head, "Preferences") || strings.ContainsAny(head, "≡=") {
		t.Fatalf("tabs: %q", head)
	}
	// No page binds a letter button to a global key.
	if k := globalKeyClash(m.s.current().buttons); k != "" {
		t.Errorf("a page button uses the global key %q", k)
	}
}

// globalKeyClash is the first button key that opens a screen or acts the
// same everywhere (q quits, r rescans, b is back in --plain); a, u and t
// buttons do what their global key does. "" when none.
func globalKeyClash(buttons []button) string {
	global := map[string]bool{"q": true, "k": true, "j": true, "g": true, "r": true, "x": true, "b": true}
	for _, k := range tabKeys {
		global[k] = true
	}
	for _, b := range buttons {
		if global[strings.ToLower(b.key)] {
			return b.key
		}
	}
	return ""
}
