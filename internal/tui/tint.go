package tui

import (
	"io"
	"regexp"
	"strings"
)

// statusColumns are the table columns whose cells are colored by value.
var statusColumns = map[string]func(string) Role{
	"SEVERITY":  SeverityRole,
	"COVERAGE":  CoverageRole,
	"STATUS":    statusRole,
	"STATE":     stateRole,
	"KEPT":      keptRole,
	"SIGNATURE": signatureRole,
}

// keptRole colors whether learning kept an entry.
func keptRole(v string) Role {
	switch v {
	case "yes":
		return OK
	case "no":
		return Meta
	}
	return Plain
}

func statusRole(v string) Role {
	switch v {
	case "ok", "complete", "sent", "succeeded", "snapshot-evidence-found", "external-evidence-found":
		return OK
	case "fail", "failed", "dead", "error":
		return Critical
	case "warn", "partial", "pending", "retrying":
		return Warning
	case "not_configured", "unavailable", "skipped":
		return Meta
	}
	return CoverageRole(v)
}

// signatureRole colors a learned pack generation's signature state.
func signatureRole(v string) Role {
	switch v {
	case "verified":
		return OK
	case "untrusted":
		return Critical
	case "signed", "unsigned":
		return Meta
	}
	return Plain
}

func stateRole(v string) Role {
	switch v {
	case "independently-confirmed", "resolved", "current", "ok":
		return OK
	case "supporting-event-observed", "changed", "new", "near":
		return Warning
	case "contradicted", "unreadable", "full":
		return Critical
	case "insufficient-evidence", "unchanged", "skipped":
		return Meta
	}
	return Plain
}

// headerLine is a tabwriter header: two or more upper-case columns.
var headerLine = regexp.MustCompile(`^[A-Z][A-Z0-9 ]*[A-Z0-9]$`)

// metaLines are fixed caveat and hint lines printed after tables.
var metaPrefixes = []string{
	"Ownership correlation is not causal proof.",
	"No findings from available evidence",
	"Every investigation field",
	"Hypotheses (ranked by evidence",
	"Candidates without evidence yet",
	"Reorganized: ",
	"Doctor ran ",
}

type column struct {
	start, end int
	role       func(string) Role
}

// Tint colors aligned table text: the banner, header rows, cells of
// status-like columns (by header name and position) and caveat lines.
// It runs after tabwriter has aligned the text, so ANSI sequences never
// count as width. With color off it returns text unchanged.
func Tint(text string, c Caps) string {
	if !c.Color || text == "" {
		return text
	}
	t := tinter{c: c}
	lines := strings.Split(text, "\n")
	for i, line := range lines {
		lines[i] = t.line(line)
	}
	return strings.Join(lines, "\n")
}

// tinter keeps the current table's columns across lines.
type tinter struct {
	c    Caps
	cols []column
}

func (t *tinter) line(line string) string {
	trimmed := strings.TrimRight(line, " ")
	switch {
	case trimmed == "":
		t.cols = nil
	case strings.HasPrefix(line, "K8G | "):
		return tintBanner(line, t.c)
	case headerLine.MatchString(trimmed) && strings.Contains(trimmed, "  "):
		t.cols = parseHeader(trimmed)
		return t.c.Paint(Strong, line)
	case hasMetaPrefix(line):
		return t.c.Paint(Meta, line)
	case t.cols != nil:
		return tintRow(line, t.cols, t.c)
	}
	return line
}

// Writer tints complete lines written to it, keeping table state across
// writes, so streamed output (watch samples) is colored too. tabwriter
// writes a line cell by cell, so a partial line is held until its newline
// or Flush; Flush before reading a prompt's answer and at exit. A flushed
// partial line is not tinted, and neither is the rest of it. With color
// off it is a plain pass-through.
type Writer struct {
	w       io.Writer
	t       tinter
	pending string
	midline bool
}

// NewWriter returns a Writer to w with color off.
func NewWriter(w io.Writer) *Writer { return &Writer{w: w} }

// Set changes the capabilities used for later writes.
func (w *Writer) Set(c Caps) { w.t = tinter{c: c} }

// Caps returns the capabilities in use.
func (w *Writer) Caps() Caps { return w.t.c }

// Underlying returns the wrapped writer.
func (w *Writer) Underlying() io.Writer { return w.w }

func (w *Writer) Write(p []byte) (int, error) {
	if !w.t.c.Color {
		return w.w.Write(p)
	}
	var b strings.Builder
	rest := w.pending + string(p)
	w.pending = ""
	for rest != "" {
		line, tail, complete := strings.Cut(rest, "\n")
		switch {
		case !complete:
			w.pending = line
		case w.midline:
			b.WriteString(line + "\n")
			w.midline = false
		default:
			b.WriteString(w.t.line(line) + "\n")
		}
		rest = tail
	}
	if b.Len() > 0 {
		if _, err := io.WriteString(w.w, b.String()); err != nil {
			return 0, err
		}
	}
	return len(p), nil
}

// Flush writes a held partial line as it is.
func (w *Writer) Flush() error {
	if w.pending == "" {
		return nil
	}
	s := w.pending
	w.pending, w.midline = "", true
	_, err := io.WriteString(w.w, s)
	return err
}

func hasMetaPrefix(line string) bool {
	for _, p := range metaPrefixes {
		if strings.HasPrefix(line, p) {
			return true
		}
	}
	// Notes indented under a finding row.
	indented := strings.TrimLeft(line, " ")
	if len(indented) < len(line) {
		for _, p := range notePrefixes {
			if strings.HasPrefix(indented, p) {
				return true
			}
		}
	}
	return false
}

// notePrefixes start the indented note lines under a finding.
var notePrefixes = []string{"AI note (unverified): ", "Learned ("}

// parseHeader finds the column offsets of a header. Columns are separated
// by at least two spaces (tabwriter padding is 2), since names such as
// "INCIDENT ID" contain one.
func parseHeader(h string) []column {
	var cols []column
	i := 0
	for i < len(h) {
		start := i
		for i < len(h) && !(h[i] == ' ' && i+1 < len(h) && h[i+1] == ' ') {
			i++
		}
		name := h[start:i]
		for i < len(h) && h[i] == ' ' {
			i++
		}
		cols = append(cols, column{start: start, end: i, role: statusColumns[name]})
	}
	if len(cols) > 0 {
		cols[len(cols)-1].end = -1
	}
	return cols
}

// tintRow colors the status cells of a row. A cell is colored only when
// it is a single token exactly at its column's offset, so free text that
// spills across columns is left alone. Offsets are runes, as tabwriter
// counts them.
func tintRow(line string, cols []column, c Caps) string {
	r := []rune(line)
	var b strings.Builder
	last := 0
	for _, col := range cols {
		if col.role == nil || col.start >= len(r) || col.start < last || (col.start > 0 && r[col.start-1] != ' ') {
			continue
		}
		end := col.end
		if end < 0 || end > len(r) {
			end = len(r)
		}
		value := strings.TrimRight(string(r[col.start:end]), " ")
		if value == "" || strings.ContainsAny(value, " \t") {
			continue
		}
		role := col.role(value)
		if role == Plain {
			continue
		}
		b.WriteString(string(r[last:col.start]))
		b.WriteString(c.Paint(role, value))
		last = col.start + len([]rune(value))
	}
	b.WriteString(string(r[last:]))
	return b.String()
}

func tintBanner(line string, c Caps) string {
	parts := strings.Split(line, " | ")
	parts[0] = c.Paint(Strong, parts[0])
	for i, p := range parts {
		if v, ok := strings.CutPrefix(p, "coverage="); ok {
			parts[i] = c.Paint(Meta, "coverage=") + c.Paint(CoverageRole(v), v)
		} else if i > 0 {
			if k, v, ok := strings.Cut(p, "="); ok {
				parts[i] = c.Paint(Meta, k+"=") + v
			}
		}
	}
	return strings.Join(parts, c.Paint(Meta, " | "))
}
