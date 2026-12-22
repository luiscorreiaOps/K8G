package local

import (
	"strings"

	"github.com/luiscorreiaOps/K8G/internal/evidence"
)

// SanitizeExplanation makes a raw model response safe to display. It
// collapses whitespace to single spaces (multi-line text would break table
// and TSV output), redacts secret/PII shapes as defense in depth, and strips
// control characters (including ANSI escapes) with a length cap. An empty
// result means no explanation is available.
func SanitizeExplanation(raw string) string {
	s := strings.Join(strings.Fields(raw), " ")
	s = evidence.RedactLine(s)
	s = evidence.Safe(s)
	return strings.TrimSpace(s)
}
