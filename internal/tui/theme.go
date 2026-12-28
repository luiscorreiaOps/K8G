// Package tui holds the K8G terminal identity: the semantic palette, the
// glyph sets and the detection of what a terminal can show. Table output
// (Tint) and the interactive console share it, so a severity, a coverage
// state or a hypothesis state looks the same everywhere.
//
// Design rules:
//   - Color is never the only signal: every colored token is also a word
//     (critical, partial, confirmed) or a glyph with an ASCII fallback.
//   - Only the 16 standard ANSI colors plus bold, faint, italic and
//     reverse are used, so old terminals, light and dark themes all render
//     it. The exceptions are the brand red, a fixed 256-color red where
//     the terminal has 256 colors, since many themes render the standard
//     red as orange, and the light gray of the loading line there.
//   - Color is off unless the output is a terminal, and NO_COLOR,
//     TERM=dumb or --color=never turn it off.
//   - Text from the cluster is sanitized (evidence.Safe) before it is
//     styled, so object names or event messages cannot inject escapes.
package tui

import (
	"os"
	"strings"
)

// ANSI SGR sequences of the palette.
const (
	reset   = "\x1b[0m"
	bold    = "\x1b[1m"
	faint   = "\x1b[2m"
	italic  = "\x1b[3m"
	reverse = "\x1b[7m"
	red     = "\x1b[31m"
	green   = "\x1b[32m"
	yellow  = "\x1b[33m"
	cyan    = "\x1b[36m"
	magenta = "\x1b[35m"
)

// Role is a semantic color role of the palette.
type Role int

const (
	// Plain is uncolored text.
	Plain Role = iota
	// Critical marks critical severity, failed or contradicted states.
	Critical
	// Warning marks warning severity and partial coverage.
	Warning
	// Info marks info severity.
	Info
	// OK marks complete coverage, confirmed hypotheses and healthy state.
	OK
	// Keyword marks things to type or press: commands, keys, rule IDs.
	Keyword
	// Meta marks secondary text: IDs, counts, hints, timestamps.
	Meta
	// Strong marks headings and the brand.
	Strong
	// Fox is the mark's color, and the brand badge's.
	Fox
	// Kind marks a Kubernetes resource kind (Pod, Deployment) in a
	// resource name, apart from the severity colors.
	Kind
	// Rule marks a finding rule's name (pod.crash-loop).
	Rule
	// Match marks the part of a row a search matched.
	Match
	// Loading marks the line under the loading bar (what is read now):
	// italic, a little lighter than Meta.
	Loading
	// Command marks a shell command shown to be typed or copied: blue,
	// the one color no state, key or kind uses, so a command never reads
	// as a key to press or a severity.
	Command
	// Sub marks the badge of a page opened over a screen (Action log,
	// Investigation): lilac, another tone of the screens' pink, so a sub
	// page never reads as a screen of its own.
	Sub
)

var sgr = map[Role]string{Critical: bold + red, Warning: yellow, Info: cyan, OK: green, Keyword: yellow, Meta: faint, Strong: bold, Fox: red, Kind: magenta, Rule: cyan, Match: bold + yellow, Loading: italic, Command: brightBlue, Sub: brightMagenta}

// Caps is what the output terminal can show.
type Caps struct {
	Color   bool
	Unicode bool
	// Rich is a terminal with 256 colors or more: the brand red is then a
	// fixed strong red instead of the theme's red, which many themes
	// render as orange.
	Rich bool
}

// brandRed is the fixed strong red of the brand (256-color index 160).
const brandRed = "\x1b[38;5;160m"

// loadingGray is the loading line's light gray (256-color index 248).
const loadingGray = "\x1b[38;5;248m"

// brightBlue is a command's color on 16 colors; commandBlue its light
// sky blue on 256 (index 117), readable on dark and light themes alike.
const (
	brightBlue  = "\x1b[94m"
	commandBlue = "\x1b[38;5;117m"
)

// brightMagenta is a sub page's badge on 16 colors; subLilac its lilac on
// 256 (index 140), a softer tone than the screens' magenta.
const (
	brightMagenta = "\x1b[95m"
	subLilac      = "\x1b[38;5;140m"
)

// style is the escape sequence of a role on these capabilities.
func (c Caps) style(r Role) string {
	if r == Fox && c.Rich {
		return brandRed
	}
	if r == Loading && c.Rich {
		return italic + loadingGray
	}
	if r == Command && c.Rich {
		return commandBlue
	}
	if r == Sub && c.Rich {
		return subLilac
	}
	return sgr[r]
}

// Paint wraps s in the role's style when color is on.
func (c Caps) Paint(r Role, s string) string {
	if !c.Color || r == Plain || s == "" {
		return s
	}
	return c.style(r) + s + reset
}

// Badge renders s as a solid label in the role's color (reverse video,
// padded by one space), or "[s]" when color is off.
func (c Caps) Badge(r Role, s string) string {
	if !c.Color {
		return "[" + s + "]"
	}
	return c.style(r) + bold + reverse + " " + s + " " + reset
}

// Reverse renders s in reverse video (the selection bar) when color is on.
func (c Caps) Reverse(s string) string {
	if !c.Color {
		return s
	}
	return reverse + s + reset
}

// Glyphs is the symbol set; ASCII has the same meaning in 7-bit text.
type Glyphs struct {
	Dot, Check, Cross, Half, Empty, Arrow, Pointer, Bar, BarEmpty string
	Rule, Tee, Elbow, Pipe, Ellipsis                              string
}

var unicodeGlyphs = Glyphs{Dot: "●", Check: "✓", Cross: "✗", Half: "◐", Empty: "○", Arrow: "→", Pointer: "›", Bar: "█", BarEmpty: "░", Rule: "─", Tee: "├─ ", Elbow: "└─ ", Pipe: "│  ", Ellipsis: "…"}
var asciiGlyphs = Glyphs{Dot: "*", Check: "+", Cross: "x", Half: "~", Empty: "o", Arrow: "->", Pointer: ">", Bar: "#", BarEmpty: ".", Rule: "-", Tee: "|- ", Elbow: "`- ", Pipe: "|  ", Ellipsis: "..."}

// G returns the glyph set for these capabilities.
func (c Caps) G() Glyphs {
	if c.Unicode {
		return unicodeGlyphs
	}
	return asciiGlyphs
}

// Mode is the --color flag value.
type Mode string

const (
	Auto   Mode = "auto"
	Always Mode = "always"
	Never  Mode = "never"
)

// Detect returns the capabilities of f under mode. Auto colors only a
// terminal, honoring NO_COLOR and TERM=dumb; Unicode needs a UTF-8 locale
// (or a terminal known to default to it) and is off for TERM=dumb/linux.
func Detect(f *os.File, mode Mode, isTerminal func(*os.File) bool) Caps {
	term := os.Getenv("TERM")
	c := Caps{Unicode: unicodeLocale() && term != "dumb" && term != "linux"}
	switch mode {
	case Always:
		c.Color = true
	case Never:
		c.Color = false
	default:
		c.Color = f != nil && isTerminal(f) && os.Getenv("NO_COLOR") == "" && term != "dumb"
	}
	ct := strings.ToLower(os.Getenv("COLORTERM"))
	c.Rich = c.Color && (strings.Contains(term, "256color") || ct == "truecolor" || ct == "24bit")
	return c
}

func unicodeLocale() bool {
	for _, k := range []string{"LC_ALL", "LC_CTYPE", "LANG"} {
		if v := os.Getenv(k); v != "" {
			v = strings.ToLower(v)
			return strings.Contains(v, "utf-8") || strings.Contains(v, "utf8")
		}
	}
	// No locale variables: macOS Terminal and iTerm2 still render UTF-8.
	return os.Getenv("TERM_PROGRAM") != ""
}

// SeverityRole maps a finding or incident severity to its role.
func SeverityRole(severity string) Role {
	switch severity {
	case "critical":
		return Critical
	case "warning":
		return Warning
	case "info":
		return Info
	}
	return Plain
}

// CoverageRole maps a coverage status to its role.
func CoverageRole(status string) Role {
	switch status {
	case "complete":
		return OK
	case "partial":
		return Warning
	case "failed":
		return Critical
	case "unavailable":
		return Meta
	}
	return Plain
}

// HypothesisRole maps a hypothesis state to its role and glyph.
func (c Caps) Hypothesis(state string) (Role, string) {
	g := c.G()
	switch state {
	case "independently-confirmed":
		return OK, g.Check
	case "supporting-event-observed":
		return Warning, g.Half
	case "contradicted":
		return Critical, g.Cross
	}
	return Meta, g.Empty
}

// foxPixels is the K8G mark, a fox head in one color: ears, a face that
// narrows to the snout, and two eyes. Two pixel rows make one text line
// of half blocks, so the head is 11 columns by 4 lines.
var foxPixels = [...]string{
	"#.........#",
	"##.......##",
	"###########",
	"##.#####.##",
	".#########.",
	"..#######..",
	"....###....",
	".....#.....",
}

// foxASCII is the mark's 7-bit twin, the same size.
var foxASCII = [...]string{
	"/\\       /\\",
	"\\ \\_____/ /",
	" \\ o   o /",
	"  `--v--'",
}

// FoxRun is a run of the mark drawn in one role.
type FoxRun struct {
	Role Role
	Text string
}

// FoxArt is the K8G mark as lines of runs: half blocks with Unicode, an
// ASCII drawing otherwise. Every line is 11 columns or less.
func (c Caps) FoxArt() [][]FoxRun {
	if !c.Unicode {
		out := make([][]FoxRun, len(foxASCII))
		for i, l := range foxASCII {
			out[i] = []FoxRun{{Fox, l}}
		}
		return out
	}
	var out [][]FoxRun
	for y := 0; y < len(foxPixels); y += 2 {
		var b strings.Builder
		top, bottom := foxPixels[y], foxPixels[y+1]
		for x := range len(top) {
			switch {
			case top[x] == '#' && bottom[x] == '#':
				b.WriteString("█")
			case top[x] == '#':
				b.WriteString("▀")
			case bottom[x] == '#':
				b.WriteString("▄")
			default:
				b.WriteString(" ")
			}
		}
		out = append(out, []FoxRun{{Fox, b.String()}})
	}
	return out
}

// Fox is the mark as painted lines.
func (c Caps) Fox() []string {
	var lines []string
	for _, runs := range c.FoxArt() {
		var b strings.Builder
		for _, r := range runs {
			b.WriteString(c.Paint(r.Role, r.Text))
		}
		lines = append(lines, b.String())
	}
	return lines
}
