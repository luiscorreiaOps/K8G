package evidence

import (
	"encoding/base64"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// redactPrefix starts every redaction marker. A value that already starts
// with it is never redacted again, which keeps redaction idempotent.
const redactPrefix = "[redacted:"

// secretPattern is one secret/PII shape. The text matched by re is
// replaced with "[redacted:<name>]", except that:
//   - when re has a first capture group, that group (a key name, a scheme
//     or a header name) is kept and only the rest of the match is replaced,
//     or only the second capture group when there is one;
//   - when value is set, re matches only the key and separator, and value
//     finds the secret that follows (start and end offsets into s, from
//     pos), so quoted values with spaces are covered and quotes are kept;
//   - when check is set, a candidate is replaced only if check accepts it;
//   - when find is set, it replaces re: it returns the [start, end) offsets
//     of every key and separator in s, for shapes a hand-written scanner
//     finds much faster than a regular expression.
type secretPattern struct {
	name  string
	re    *regexp.Regexp
	find  func(s string) [][]int
	value func(s string, pos int) (start, end int)
	check func(candidate string) bool
}

// secretKeySuffixes are the endings of key names whose value is a secret:
// MYSQL_ROOT_PASSWORD, client_secret, GITLAB_TOKEN. Keys ending in "key"
// or "pass" are handled by hasSecretKeySuffix.
var secretKeySuffixes = []string{"password", "passwd", "passphrase", "pwd", "secret", "token", "credential", "credentials"}

// secretKeyCompounds are the words that make a "...key" name a secret, with
// or without a delimiter: api_key, apiKey, aws_secret_access_key,
// private-key. Other keys (routing_key, object_key, cache_key, primary_key,
// a bare "key") name data, not secrets.
var secretKeyCompounds = []string{"api", "access", "secret", "private", "signing", "master", "encryption", "auth", "session", "license", "client", "account", "storage", "shared", "service", "admin", "root", "webhook", "consumer", "app", "deploy", "ssh", "subscription", "hmac"}

// hasSecretKeySuffix reports whether the key name k ends in a word from
// secretKeySuffixes, in "pass" after a '_', '.' or '-' delimiter (DB_PASS),
// or in a secretKeyCompounds word followed by "key", optionally delimited.
// Case is ignored.
func hasSecretKeySuffix(k string) bool {
	for _, w := range secretKeySuffixes {
		if hasSuffixFold(k, w) {
			return true
		}
	}
	if hasSuffixFold(k, "pass") {
		rest := k[:len(k)-4]
		return rest != "" && strings.ContainsRune("_.-", rune(rest[len(rest)-1]))
	}
	if hasSuffixFold(k, "key") {
		rest := strings.TrimRight(k[:len(k)-3], "_.-")
		for _, c := range secretKeyCompounds {
			if hasSuffixFold(rest, c) {
				return true
			}
		}
	}
	return false
}

func hasSuffixFold(s, suffix string) bool {
	return len(s) >= len(suffix) && strings.EqualFold(s[len(s)-len(suffix):], suffix)
}

// isKeyByte reports whether c can be part of a key name.
func isKeyByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '.' || c == '-'
}

// findSecretKeys returns the extent of every secret key name followed by
// an assignment: KEY=value, key: value, "key": "value" (JSON, also escaped
// inside a JSON string as \"key\":), key => value. The extent ends where
// the value starts. A ':' must follow the key (or its closing quote)
// directly, so prose such as `volume "x-token" : not found` is not taken.
func findSecretKeys(s string) [][]int {
	var out [][]int
	for i := 0; i < len(s); {
		if !isKeyByte(s[i]) {
			i++
			continue
		}
		j := i
		for j < len(s) && isKeyByte(s[j]) {
			j++
		}
		if hasSecretKeySuffix(s[i:j]) {
			if end, ok := separatorAfter(s, j); ok {
				out = append(out, []int{i, end})
			}
		}
		i = j
	}
	return out
}

// separatorAfter checks for an assignment separator after a key ending at
// k: an optional closing quote (possibly escaped), then ':' directly, or
// '=' or "=>" after optional spaces, then optional spaces. It returns the
// offset where the value starts. "==" is a comparison, not an assignment.
func separatorAfter(s string, k int) (int, bool) {
	if k < len(s) && s[k] == '\\' && k+1 < len(s) && (s[k+1] == '"' || s[k+1] == '\'') {
		k += 2
	} else if k < len(s) && (s[k] == '"' || s[k] == '\'') {
		k++
	}
	switch {
	case k < len(s) && s[k] == ':':
		k++
		if k < len(s) && s[k] == ':' {
			return 0, false
		}
	default:
		k = skipSpaces(s, k)
		if k >= len(s) || s[k] != '=' {
			return 0, false
		}
		k++
		if k < len(s) && s[k] == '>' {
			k++
		} else if k < len(s) && s[k] == '=' {
			return 0, false
		}
	}
	return skipSpaces(s, k), true
}

// findSecretFlags returns the extent of every command-line flag such as
// "--password value" or "-api-key value", through the spaces before the
// value. The flag must start a word.
func findSecretFlags(s string) [][]int {
	var out [][]int
	for i := 0; i < len(s); {
		if s[i] != '-' || (i > 0 && s[i-1] != ' ' && s[i-1] != '\t') {
			i++
			continue
		}
		j := i
		for j < len(s) && isKeyByte(s[j]) {
			j++
		}
		if hasSecretKeySuffix(s[i:j]) && j < len(s) && (s[j] == ' ' || s[j] == '\t') {
			out = append(out, []int{i, skipSpaces(s, j)})
		}
		i = j
	}
	return out
}

// secretPatterns is a best-effort set of secret/PII shapes, applied to
// untrusted free text that is not allowlisted or hashed at collection,
// such as Loki log lines, and to every text sent to a model. Only the
// secret is replaced, with a marker naming the kind, so the rest of the
// line (including the key name in "KEY=value") stays readable. The order
// matters: specific shapes run before the generic key/value rule, so a
// token in "token=ghp_..." keeps its specific kind.
var secretPatterns = []secretPattern{
	// A whole PEM private key block, through its END line or the end of
	// the text when the block is cut off.
	{name: "private-key-block", re: regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----|\z)`)},
	// Three or more base64url segments starting with an encoded "{" header.
	{name: "jwt", re: regexp.MustCompile(`eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*\.[A-Za-z0-9_-]*(?:\.[A-Za-z0-9_-]*){0,2}`)},
	// Cloud access key IDs (long-term and temporary).
	{name: "aws-access-key", re: regexp.MustCompile(`(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}`)},
	{name: "grafana-service-account-token", re: regexp.MustCompile(`glsa_[A-Za-z0-9_]{20,}`)},
	// Model provider, payment provider, source host, chat and CI keys.
	// The long, distinctive prefixes match anywhere, even glued to a
	// letter ("xghp_...", or "...[31mghp_..." once a color escape is
	// stripped).
	{name: "provider-api-key", re: regexp.MustCompile(`sk-(?:ant|proj)-[A-Za-z0-9_-]{20,}|whsec_[A-Za-z0-9]{20,}|AIza[0-9A-Za-z_-]{35}|gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{20,}`)},
	// The short prefixes need a word start, which a preceding color
	// escape ("[31m", "[0;31m") also is: "xox"/"xapp-" and "sk_test_" occur
	// inside ordinary names (inboxapp-worker, fluxapp-controller,
	// task_test_integration) and "sk-" inside "task-" or "disk-". The first
	// group (the boundary) is kept; only the second is replaced.
	{name: "provider-api-key", re: regexp.MustCompile(`(^|[^A-Za-z0-9_]|\[[0-9;]*m)(sk-[A-Za-z0-9_-]{20,}|(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{10,}|xox[abposre]-[A-Za-z0-9-]{10,}|xapp-[A-Za-z0-9-]{10,})`)},
	// URL userinfo with a password ("scheme://user:pw@" and "scheme://:pw@");
	// the scheme and host stay. The password may hold '@', so the match
	// runs to the last '@' before the path.
	{name: "url-credentials", re: regexp.MustCompile(`(?i)\b([a-z][a-z0-9+.-]*://)([^\s/?#@\[\]:]*:[^\s/?#]*)@`)},
	// The scheme word stays: "Bearer [redacted:bearer-token]".
	{name: "bearer-token", re: regexp.MustCompile(`(?i)\b(bearer[\s:=]+)[A-Za-z0-9\-_.~+/]{16,}=*`)},
	// "Basic <base64 of user:password>"; only when the value decodes to a
	// pair, so prose such as "basic troubleshooting" is left alone.
	{name: "basic-auth", re: regexp.MustCompile(`(?i)\b(basic\s+)[A-Za-z0-9+/]{4,}={0,2}`), check: isBasicCredential},
	// Any other Authorization header value, with or without a scheme.
	{name: "authorization-header", re: regexp.MustCompile(`(?i)\b(?:proxy-)?authorization\\?["']?\s*[:=]\s*`), value: authorizationValue},
	// KEY=value, key: value, "key": "value", key => value, and
	// "--password value", for the key names in hasSecretKeySuffix.
	{name: "secret-assignment", find: findSecretKeys, value: secretValue},
	{name: "secret-assignment", find: findSecretFlags, value: flagValue},
	// Whatever is glued to the end of a redacted token: the rest of a
	// second token written right after it, or the value of a "=" or ":"
	// that follows it ("ghp_...password=value" leaves "[redacted]=value"
	// once the token took the key's letters). Only after markers of token
	// kinds (tailKinds), so "bob@example.com:urgent" keeps ":urgent".
	{name: "secret-tail", find: findSecretTails},
	{name: "email", re: regexp.MustCompile(`[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}`)},
}

// maxRedactPasses bounds the passes RedactLine makes until nothing more
// changes; a replacement can expose a new match for an earlier pattern.
const maxRedactPasses = 4

// RedactLine replaces every recognized secret/PII shape in s with
// "[redacted:<kind>]", leaving the rest of the line intact. It is
// idempotent: RedactLine(RedactLine(s)) == RedactLine(s).
func RedactLine(s string) string {
	s, _ = redact(s, nil)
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
	s, _ = redact(s, counts)
	return s, counts
}

// redact runs every pattern over s until a pass changes nothing (at most
// maxRedactPasses), adding replacements by kind to counts when non-nil.
func redact(s string, counts map[string]int) (string, bool) {
	changedAny := false
	for pass := 0; pass < maxRedactPasses; pass++ {
		changed := false
		for i := range secretPatterns {
			var n int
			s, n = secretPatterns[i].apply(s)
			if n > 0 {
				changed = true
				if counts != nil {
					counts[secretPatterns[i].name] += n
				}
			}
		}
		if !changed {
			break
		}
		changedAny = true
	}
	return s, changedAny
}

// apply replaces every match of p in s and returns the result and the
// number of replacements.
func (p *secretPattern) apply(s string) (string, int) {
	var matches [][]int
	if p.find != nil {
		matches = p.find(s)
	} else {
		matches = p.re.FindAllStringSubmatchIndex(s, -1)
	}
	if len(matches) == 0 {
		return s, 0
	}
	marker := redactPrefix + p.name + "]"
	var b strings.Builder
	last, n := 0, 0
	for _, m := range matches {
		if m[0] < last {
			continue // inside a value an earlier match already replaced
		}
		start, end := m[0], m[1]
		if len(m) >= 6 && m[4] >= 0 {
			start, end = m[4], m[5] // only the second capture group
		} else if len(m) >= 4 && m[2] >= 0 {
			start = m[3] // keep the first capture group
		}
		if p.value != nil {
			start, end = p.value(s, m[1])
		}
		secret := s[start:end]
		if secret == "" || strings.HasPrefix(secret, redactPrefix) || (p.check != nil && !p.check(secret)) {
			continue
		}
		b.WriteString(s[last:start])
		b.WriteString(marker)
		last = end
		n++
	}
	if n == 0 {
		return s, 0
	}
	b.WriteString(s[last:])
	return b.String(), n
}

// isBasicCredential reports whether v is base64 of "user:password".
func isBasicCredential(v string) bool {
	raw, err := base64.RawStdEncoding.DecodeString(strings.TrimRight(v, "="))
	if err != nil || !utf8.Valid(raw) {
		return false
	}
	i := strings.IndexByte(string(raw), ':')
	return i >= 0 && i < len(raw)-1
}

// secretValue is assignedValue for a value that may be a secret: an
// object or array (a value starting with '{' or '['), a boolean or null, a
// well-known non-secret word (credentials: include), an unexpanded
// variable reference (${DB_PASSWORD}) and a file path are not secrets and
// give an empty extent, so structured log lines stay valid and readable.
func secretValue(s string, pos int) (int, int) {
	if pos < len(s) && (s[pos] == '{' || s[pos] == '[') && !strings.HasPrefix(s[pos:], redactPrefix) {
		return pos, pos
	}
	start, end := assignedValue(s, pos)
	if notSecret(s[start:end]) {
		return pos, pos
	}
	return start, end
}

// nonSecretWords are scalar values that configure, not authenticate.
var nonSecretWords = map[string]bool{
	"true": true, "false": true, "yes": true, "no": true, "on": true, "off": true,
	"null": true, "nil": true, "none": true, "undefined": true, "empty": true,
	"include": true, "omit": true, "same-origin": true, "required": true, "optional": true,
	"enabled": true, "disabled": true,
}

// notSecret reports whether v is a value that is never a secret: see
// secretValue.
func notSecret(v string) bool {
	if nonSecretWords[strings.ToLower(v)] {
		return true
	}
	// The unquoted scan stops before the closing '}' or ')'.
	if strings.HasPrefix(v, "${") || strings.HasPrefix(v, "$(") {
		return true
	}
	if strings.HasPrefix(v, "/") || strings.HasPrefix(v, "./") || strings.HasPrefix(v, "../") || strings.HasPrefix(v, "~/") {
		return true
	}
	// A Windows path: C:\ or C:/.
	return len(v) >= 3 && (v[0] >= 'A' && v[0] <= 'Z' || v[0] >= 'a' && v[0] <= 'z') && v[1] == ':' && (v[2] == '\\' || v[2] == '/')
}

// assignedValue returns the extent of the value that starts at pos: the
// text inside matching quotes ('...', "...", or \"...\" inside an escaped
// JSON string), or else a run up to whitespace or a list, object or query
// separator. A quoted value with no closing quote runs to the end.
func assignedValue(s string, pos int) (int, int) {
	if pos >= len(s) {
		return pos, pos
	}
	switch {
	case strings.HasPrefix(s[pos:], `\"`):
		start := pos + 2
		if i := strings.Index(s[start:], `\"`); i >= 0 {
			return start, start + i
		}
		return start, len(s)
	case s[pos] == '"':
		start := pos + 1
		for i := start; i < len(s); i++ {
			switch s[i] {
			case '\\':
				i++
			case '"':
				return start, i
			}
		}
		return start, len(s)
	case s[pos] == '\'':
		start := pos + 1
		if i := strings.IndexByte(s[start:], '\''); i >= 0 {
			return start, start + i
		}
		return start, len(s)
	}
	end := pos
	for end < len(s) {
		c := s[end]
		if c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == ',' || c == ';' || c == '&' || c == '"' || c == '\'' || c == '}' || c == ']' || c == ')' || c == '<' || c == '>' {
			break
		}
		end++
	}
	// An escaped closing quote (\") belongs to the surrounding string.
	if end > pos && end < len(s) && s[end] == '"' && s[end-1] == '\\' {
		end--
	}
	return pos, end
}

// authorizationValue returns the credential of an Authorization header
// value that starts at pos. When the value is "<scheme> <credential>" with
// a known scheme, the scheme stays readable and only the credential is
// returned. A value with no scheme is returned only when it looks like a
// credential (has a non-letter, or is long), so prose such as
// "authorization: denied" is left alone.
func authorizationValue(s string, pos int) (int, int) {
	start, end := secretValue(s, pos)
	v := s[start:end]
	if i := strings.IndexAny(v, " \t"); i > 0 && authSchemes[strings.ToLower(v[:i])] {
		// Quoted "<scheme> <credential>".
		rest := strings.TrimLeft(v[i:], " \t")
		start = end - len(rest)
		if j := strings.IndexAny(rest, " \t"); j >= 0 {
			end = start + j
		}
		return start, end
	}
	if start == pos && authSchemes[strings.ToLower(v)] {
		// Unquoted "<scheme> <credential>": the run stopped at the space.
		if next := skipSpaces(s, end); next > end {
			return secretValue(s, next)
		}
		return pos, pos
	}
	if len(v) < 20 && strings.IndexFunc(v, func(r rune) bool { return !unicode.IsLetter(r) }) < 0 {
		return pos, pos
	}
	return start, end
}

// authSchemes are HTTP authorization scheme names, kept readable.
var authSchemes = map[string]bool{"basic": true, "bearer": true, "digest": true, "token": true, "negotiate": true, "ntlm": true, "apikey": true, "api-key": true, "key": true, "oauth": true, "dpop": true, "hoba": true, "mutual": true, "aws4-hmac-sha256": true}

// flagValue returns the value of a "--flag value" pair at pos, or an
// empty extent when the next word is another flag.
func flagValue(s string, pos int) (int, int) {
	if pos < len(s) && s[pos] == '-' {
		return pos, pos
	}
	return secretValue(s, pos)
}

func skipSpaces(s string, i int) int {
	for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
		i++
	}
	return i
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

func isTokenByte(c byte) bool {
	return c == '_' || c == '-' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

// tailKinds are the marker kinds findSecretTails looks after: tokens and
// credential values, whose pattern may stop before the rest of a glued
// token. An e-mail address or URL userinfo marker is followed by ordinary
// text ("[redacted:email]:urgent", "[redacted:url-credentials]@host").
var tailKinds = map[string]bool{
	"jwt": true, "aws-access-key": true, "grafana-service-account-token": true,
	"provider-api-key": true, "bearer-token": true, "basic-auth": true,
	"authorization-header": true, "secret-assignment": true, "secret-tail": true,
}

// findSecretTails returns, after each redaction marker of a kind in
// tailKinds, the text glued to it: a run of token characters (letters,
// digits, "_" and "-"), or the value of an "=" or ":" written right after
// it, up to a space, a quote or a separator.
func findSecretTails(s string) [][]int {
	var out [][]int
	for i := 0; ; {
		j := strings.Index(s[i:], redactPrefix)
		if j < 0 {
			return out
		}
		k := strings.IndexByte(s[i+j:], ']')
		if k < 0 {
			return out
		}
		kind := s[i+j+len(redactPrefix) : i+j+k]
		end := i + j + k + 1
		if !tailKinds[kind] {
			i = end
			continue
		}
		start := end
		if end < len(s) && (s[end] == '=' || s[end] == ':') {
			start = end + 1
		}
		stop := start
		if start > end {
			// The value of "=" or ":": up to a space, a quote or a separator.
			for stop < len(s) && !strings.ContainsRune(" \t\r\n\"'`,;&|<>()[]{}", rune(s[stop])) {
				stop++
			}
		} else {
			// A token glued on: token characters only, so the "@host",
			// ".domain" or "/path" after a redacted URL password stays.
			for stop < len(s) && isTokenByte(s[stop]) {
				stop++
			}
		}
		if stop > start && (start > end || stop-start >= 4) {
			out = append(out, []int{start, stop})
		}
		i = end
	}
}
