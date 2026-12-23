// Package tui holds the K8G terminal identity: the semantic palette, the
// glyph sets and the detection of what a terminal can show. Table output
// (Tint) and the interactive console share it, so a severity, a coverage
// state or a hypothesis state looks the same everywhere.
//
// Design rules:
//   - Color is never the only signal: every colored token is also a word
//     (critical, partial, confirmed) or a glyph with an ASCII fallback.
//   - Only the 16 standard ANSI colors plus bold, faint and reverse are
//     used, so old terminals, light and dark themes all render it.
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
	reverse = "\x1b[7m"
	red     = "\x1b[31m"
	green   = "\x1b[32m"
	yellow  = "\x1b[33m"
	cyan    = "\x1b[36m"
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
	// Fox is the mark's color.
	Fox
)

var sgr = map[Role]string{Critical: bold + red, Warning: yellow, Info: cyan, OK: green, Keyword: yellow, Meta: faint, Strong: bold, Fox: red}

// Caps is what the output terminal can show.
type Caps struct {
	Color   bool
	Unicode bool
}

// Paint wraps s in the role's style when color is on.
func (c Caps) Paint(r Role, s string) string {
	if !c.Color || r == Plain || s == "" {
		return s
	}
	return sgr[r] + s + reset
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
	Mark, Dot, Check, Cross, Half, Empty, Arrow, Pointer, Bar, BarEmpty string
	Rule, Tee, Elbow, Pipe, Ellipsis                                    string
}

var unicodeGlyphs = Glyphs{Mark: "◤◥", Dot: "●", Check: "✓", Cross: "✗", Half: "◐", Empty: "○", Arrow: "→", Pointer: "›", Bar: "█", BarEmpty: "░", Rule: "─", Tee: "├─ ", Elbow: "└─ ", Pipe: "│  ", Ellipsis: "…"}
var asciiGlyphs = Glyphs{Mark: "\\/", Dot: "*", Check: "+", Cross: "x", Half: "~", Empty: "o", Arrow: "->", Pointer: ">", Bar: "#", BarEmpty: ".", Rule: "-", Tee: "|- ", Elbow: "`- ", Pipe: "|  ", Ellipsis: "..."}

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

// Fox is the K8G mark: a small geometric fox head, four lines, eight
// columns, symmetric, with an ASCII twin of the same shape.
func (c Caps) Fox() []string {
	var lines []string
	if c.Unicode {
		lines = []string{"╱╲    ╱╲", "╲ ‿  ‿ ╱", " ╲ ◥◤ ╱", "   ╲╱"}
	} else {
		lines = []string{"/\\    /\\", "\\ ^  ^ /", " \\ \\/ /", "   \\/"}
	}
	for i, l := range lines {
		lines[i] = c.Paint(Fox, l)
	}
	return lines
}
