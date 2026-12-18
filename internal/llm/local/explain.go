package local

import (
	"strings"

	"github.com/luiscorreiaOps/K8G/internal/evidence"
)

// SanitizeExplanation applies this project's existing untrusted-free-text
// controls (see internal/evidence) to a model's raw Explain response,
// rather than a new, bespoke sanitizer: newlines/tabs are first collapsed
// to single spaces (a multi-line "explanation" would break this
// project's table and tab-separated rendering), then RedactLine strips
// recognizable secret/PII shapes (the model is never given any -- this
// is defense in depth, not an expected case, same posture as
// ExternalProbeResult's own log-line redaction), and finally Safe strips
// control/format characters (including the ESC byte that starts every
// ANSI escape sequence) and caps length. Returns "" for input that is
// empty, or becomes empty, after sanitization -- callers must treat ""
// as "no explanation available" and never attach or display an AI note
// at all.
func SanitizeExplanation(raw string) string {
	s := strings.Join(strings.Fields(raw), " ")
	s = evidence.RedactLine(s)
	s = evidence.Safe(s)
	return strings.TrimSpace(s)
}
