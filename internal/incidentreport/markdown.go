package incidentreport

import (
	"io"
	"strings"
	"time"
)

// markdownEscaper escapes the characters with inline Markdown meaning
// (emphasis, code, links and images, tables, strikethrough) and HTML's
// angle brackets and entities, so stored text renders as the literal text
// it is.
var markdownEscaper = strings.NewReplacer(
	`\`, `\\`, "`", "\\`", `*`, `\*`, `_`, `\_`, `[`, `\[`, `]`, `\]`,
	`|`, `\|`, `~`, `\~`, `<`, `&lt;`, `>`, `&gt;`, `&`, `&amp;`,
)

// EscapeMarkdown returns s, already sanitized, with Markdown and HTML
// syntax escaped. Entries are single lines, so block syntax (a leading
// "-" or "1.") cannot start a line.
func EscapeMarkdown(s string) string { return markdownEscaper.Replace(s) }

// WriteMarkdown renders r. Every value comes from Build, which sanitized it;
// it is escaped here as well.
func WriteMarkdown(w io.Writer, r Report) error {
	var b strings.Builder
	b.WriteString("# Postmortem draft: incident " + EscapeMarkdown(r.IncidentID) + "\n\n")
	b.WriteString("_Drafted by K8G from stored records only (incident, investigations, remediations and ranking labels). No model was used. Review every statement before sharing._\n")
	for _, s := range r.Sections {
		b.WriteString("\n## " + EscapeMarkdown(s.Title) + "\n\n")
		if s.Note != "" {
			b.WriteString("_" + EscapeMarkdown(s.Note) + "_\n\n")
		}
		if s.Empty {
			b.WriteString(EscapeMarkdown(s.Entries[0].Text) + "\n")
			continue
		}
		for _, e := range s.Entries {
			b.WriteString("- ")
			if e.At != nil {
				b.WriteString(EscapeMarkdown(e.At.UTC().Format(time.RFC3339)) + ": ")
			}
			b.WriteString(EscapeMarkdown(e.Text))
			if e.Source != "" {
				b.WriteString(" (source: " + EscapeMarkdown(e.Source) + ")")
			}
			b.WriteString("\n")
		}
	}
	_, err := io.WriteString(w, b.String())
	return err
}
