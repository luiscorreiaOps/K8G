package rag

import (
	"strings"
	"unicode"

	"github.com/luiscorreiaOps/K8G/internal/evidence"
)

// MaxSnippetRunes matches the legacy runbook snippet length.
const MaxSnippetRunes = 400

// Snippet renders retrieved text for a prompt or a terminal: line breaks
// and tabs become spaces, other control and format characters are removed,
// whitespace runs collapse, recognized secret shapes are redacted and the
// result is capped at limit runes.
func Snippet(text string, limit int) string {
	if limit <= 0 {
		limit = MaxSnippetRunes
	}
	cleaned := strings.Map(func(r rune) rune {
		switch {
		case r == '\n' || r == '\t' || r == '\r':
			return ' '
		case unicode.IsControl(r) || unicode.In(r, unicode.Cf):
			return -1
		}
		return r
	}, text)
	cleaned = evidence.RedactLine(strings.Join(strings.Fields(cleaned), " "))
	if runes := []rune(cleaned); len(runes) > limit {
		cleaned = string(runes[:limit])
	}
	return cleaned
}
