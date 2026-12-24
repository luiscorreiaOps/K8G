package local

import (
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"

	"github.com/luiscorreiaOps/K8G/internal/evidence"
)

// terminalEscape matches whole ANSI CSI and OSC sequences, so their
// parameters ("[2J", "]8;;https://...") go with the escape byte instead of
// being left behind as visible text when control characters are stripped.
var terminalEscape = regexp.MustCompile(`\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)?|\x1b[@-_]`)

// SanitizeExplanation makes a raw model response safe to display. It
// removes terminal escape sequences, folds compatibility characters
// (full-width letters, ligatures) to their plain form with NFKC so a
// disguised command reads as one to the grounding check, strips control
// and invisible characters, collapses whitespace to single spaces
// (multi-line text would break table and TSV output and could imitate
// log lines), redacts secret/PII shapes as defense in depth, and caps the
// length. An empty result means no explanation is available.
//
// Invisible characters go before redaction, so a key split by a
// zero-width space ("AKIA\u200bIOSF...") is joined and then redacted
// instead of reaching the screen whole.
func SanitizeExplanation(raw string) string {
	s, _ := SanitizeLine(raw)
	return s
}

// SanitizeLine is SanitizeExplanation that also reports whether the
// length cap cut the text, for callers that tell the reader an answer
// was shortened.
func SanitizeLine(raw string) (string, bool) {
	s := terminalEscape.ReplaceAllString(raw, "")
	s = norm.NFKC.String(s)
	s = strings.Map(func(r rune) rune {
		switch {
		case unicode.IsSpace(r):
			return ' '
		case unicode.IsControl(r) || unicode.In(r, unicode.Cf):
			return -1
		}
		return r
	}, s)
	s = strings.Join(strings.Fields(s), " ")
	s = evidence.RedactLine(s)
	cut := utf8.RuneCountInString(s) > maxExplanationRunes
	return strings.TrimSpace(evidence.Safe(s)), cut
}

// maxExplanationRunes is the length evidence.Safe keeps.
const maxExplanationRunes = 256
