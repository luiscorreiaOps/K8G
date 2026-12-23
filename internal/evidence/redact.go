package evidence

import (
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// secretPatterns is a best-effort set of secret/PII shapes, applied to
// untrusted free text that is not allowlisted or hashed at collection,
// such as Loki log lines. Only the matched substring is replaced, with a
// marker naming the kind, so the rest of the line stays readable.
var secretPatterns = []struct {
	name string
	re   *regexp.Regexp
}{
	{"aws-access-key", regexp.MustCompile(`AKIA[0-9A-Z]{16}`)},
	{"grafana-service-account-token", regexp.MustCompile(`glsa_[A-Za-z0-9_]{20,}`)},
	{"provider-api-key", regexp.MustCompile(`\b(?:sk-(?:ant-|proj-)?[A-Za-z0-9_-]{20,}|AIza[0-9A-Za-z_-]{35}|gh[pousr]_[A-Za-z0-9]{36,}|xox[abprs]-[A-Za-z0-9-]{10,}|glpat-[A-Za-z0-9_-]{20,})`)},
	{"url-credentials", regexp.MustCompile(`[A-Za-z][A-Za-z0-9+.-]*://[^\s/:@]+:[^\s/@]+@`)},
	{"private-key-block", regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----`)},
	{"jwt", regexp.MustCompile(`eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}`)},
	{"bearer-token", regexp.MustCompile(`(?i)\b(?:bearer|authorization)[\s:=]+[A-Za-z0-9\-_.]{16,}`)},
	// After bearer-token, so "Authorization: Bearer x" keeps that kind.
	{"secret-assignment", regexp.MustCompile(`(?i)\b(?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|client[_-]?secret)\b\s*[:=]\s*["']?[^\s"',;\[][^\s"',;]{5,}`)},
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

// RedactLines applies RedactLine to each line and returns a new slice; the
// input is not modified.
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

// RedactLineCounts is RedactLine that also reports how many matches of
// each kind it replaced, for callers that must log what was removed
// without logging the values.
func RedactLineCounts(s string) (string, map[string]int) {
	counts := map[string]int{}
	for _, p := range secretPatterns {
		if n := len(p.re.FindAllStringIndex(s, -1)); n > 0 {
			counts[p.name] += n
			s = p.re.ReplaceAllString(s, "[redacted:"+p.name+"]")
		}
	}
	return s, counts
}

// SafeText makes text written outside K8G (external analyzers, local rules)
// safe to store and display: whitespace collapsed to single spaces, secret
// and PII shapes redacted, control and format characters removed, and the
// result capped at max bytes (UTF-8, cut on a rune boundary).
func SafeText(s string, max int) string {
	s = strings.Join(strings.Fields(s), " ")
	s = RedactLine(s)
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.In(r, unicode.Cf) {
			return -1
		}
		return r
	}, s)
	// The cap is in bytes, cut on a rune boundary: invalid UTF-8 became
	// U+FFFD above, three bytes each, so counting runes could overshoot.
	if len(s) > max {
		cut := max - 3
		for cut > 0 && !utf8.RuneStart(s[cut]) {
			cut--
		}
		s = s[:cut] + "..."
	}
	return strings.TrimSpace(s)
}
