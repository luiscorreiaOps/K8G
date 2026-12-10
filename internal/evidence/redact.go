package evidence

import "regexp"

// secretPatterns are a real, if necessarily incomplete, set of common
// secret/PII shapes -- applied to external, untrusted free text this
// project did not otherwise collect (log lines from an operator-
// configured Loki backend, see internal/planner.ExternalProbeResult).
// Every other piece of evidence this project collects is already
// allowlisted/hashed at the source (see Redaction's own documented
// "allowlisted-status; labels/selectors hashed; free-text omitted"); raw
// log lines are the one exception, so they get their own pass here
// instead. Each pattern's matched substring is replaced, never the whole
// line -- surrounding context (useful for diagnosis) survives; the
// replacement names WHAT was redacted, never silently drops it.
var secretPatterns = []struct {
	name string
	re   *regexp.Regexp
}{
	{"aws-access-key", regexp.MustCompile(`AKIA[0-9A-Z]{16}`)},
	{"private-key-block", regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----`)},
	{"jwt", regexp.MustCompile(`eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}`)},
	{"bearer-token", regexp.MustCompile(`(?i)\b(?:bearer|authorization)[\s:=]+[A-Za-z0-9\-_.]{16,}`)},
	{"email", regexp.MustCompile(`[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}`)},
}

// RedactLine replaces every recognized secret/PII shape in s with
// "[redacted:<kind>]", leaving the rest of the line intact.
func RedactLine(s string) string {
	for _, p := range secretPatterns {
		s = p.re.ReplaceAllString(s, "[redacted:"+p.name+"]")
	}
	return s
}

// RedactLines applies RedactLine to every entry of lines, returning a new
// slice (the input is never mutated in place).
func RedactLines(lines []string) []string {
	if lines == nil {
		return nil
	}
	out := make([]string, len(lines))
	for i, l := range lines {
		out[i] = RedactLine(l)
	}
	return out
}
