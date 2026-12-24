package local

import (
	"regexp"
	"strings"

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
// disguised command reads as one to the grounding check, collapses
// whitespace to single spaces (multi-line text would break table and TSV
// output and could imitate log lines), redacts secret/PII shapes as
// defense in depth, and strips remaining control and invisible characters
// with a length cap. An empty result means no explanation is available.
func SanitizeExplanation(raw string) string {
	s := terminalEscape.ReplaceAllString(raw, "")
	s = norm.NFKC.String(s)
	s = strings.Join(strings.Fields(s), " ")
	s = evidence.RedactLine(s)
	s = evidence.Safe(s)
	return strings.TrimSpace(s)
}
