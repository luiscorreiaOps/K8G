package local

import (
	"regexp"
	"strings"
)

// Grounding reasons, fixed strings safe for logs and metrics.
const (
	GroundingUngroundedURL   = "url-not-in-context"
	GroundingMutatingCommand = "mutating-command"
	GroundingShellCommand    = "shell-command"
	GroundingMarkup          = "markup"
	// maxGroundingCommandWindow bounds how many words after a tool name
	// are read to find its subcommand. Global flags and their values
	// ("--context prod -n kube-system --as admin") come before the
	// subcommand and each pair uses two words, so the window must cover
	// several pairs or a write command hides behind them.
	maxGroundingCommandWindow = 16
)

// GroundExplanation checks a sanitized model note against the prompt
// context it answers (the system and user prompts). A note is dropped
// whole, the result "" and reason naming the first problem, when it cites
// a URL or host absent from context (with or without a scheme, including
// data: and javascript: links), suggests a mutating kubectl, oc or helm
// command, suggests a shell or host command or shell syntax (pipes,
// command substitution, chaining), or carries HTML or markdown link markup
// a renderer could act on. A note is a few plain things to check; it never
// needs any of these. A grounded note comes back unchanged with an empty
// reason.
//
// Dropping is deliberately simpler and safer than cutting the offending
// part out: a note built around an invented link or a write command is
// not worth keeping, and an edited note could read as something the model
// never said.
func GroundExplanation(note, promptContext string) (string, string) {
	if note == "" {
		return "", ""
	}
	for _, u := range noteURLs(note) {
		if !strings.Contains(promptContext, u) {
			return "", GroundingUngroundedURL
		}
	}
	for _, h := range noteHosts(note) {
		if !strings.Contains(strings.ToLower(promptContext), h) {
			return "", GroundingUngroundedURL
		}
	}
	if suggestsMutatingCommand(note) {
		return "", GroundingMutatingCommand
	}
	if suggestsShellCommand(note) {
		return "", GroundingShellCommand
	}
	if markup.MatchString(note) {
		return "", GroundingMarkup
	}
	return note, ""
}

// GroundLinks applies GroundExplanation's link and markup checks only: it
// returns GroundingUngroundedURL or GroundingMarkup for the first problem,
// or "" for none. A caller that reports suggested commands one by one
// (internal/sre/ask) checks commands with SuggestsMutatingCommand and
// SuggestsShellCommand instead of dropping the whole text.
func GroundLinks(note, promptContext string) string {
	for _, u := range noteURLs(note) {
		if !strings.Contains(promptContext, u) {
			return GroundingUngroundedURL
		}
	}
	for _, h := range noteHosts(note) {
		if !strings.Contains(strings.ToLower(promptContext), h) {
			return GroundingUngroundedURL
		}
	}
	if markup.MatchString(note) {
		return GroundingMarkup
	}
	return ""
}

// SuggestsMutatingCommand reports whether s names kubectl, oc or helm
// with a subcommand that changes cluster or release state (see
// GroundExplanation).
func SuggestsMutatingCommand(s string) bool { return suggestsMutatingCommand(s) }

// SuggestsShellCommand reports whether s names a host tool a note has no
// reason to suggest, or uses shell syntax (pipes, substitution, chaining).
func SuggestsShellCommand(s string) bool { return suggestsShellCommand(s) }

// inlineScheme matches URL schemes written without "//" that can carry
// content or code by themselves.
var inlineScheme = regexp.MustCompile(`(?i)\b(?:data|javascript|vbscript|file):\S+`)

// bareHost matches a host name without a scheme: either one with at least
// three labels (evil.example.com) or one followed by a path
// (example.com/fix.sh). A two-label word alone ("config.yaml") does not
// match, so file names in prose pass.
var bareHost = regexp.MustCompile(`(?i)\b(?:[a-z0-9-]+\.){2,}[a-z]{2,24}\b|\b[a-z0-9-]+\.[a-z]{2,24}/[^\s]*`)

// shortHost matches a two-label host name that bareHost leaves alone: one
// with an internationalized (punycode) label, or one under a top-level
// domain that is not also a common file extension (evil.com, x.ru). A
// file name such as config.yaml, main.go or run.sh still passes.
var shortHost = regexp.MustCompile(`(?i)\b(?:xn--[a-z0-9-]+\.[a-z0-9-]{2,24}|[a-z0-9-]+\.xn--[a-z0-9-]+|[a-z0-9-]+\.(?:com|net|org|info|biz|xyz|top|online|site|club|ru|cn|tk|ga|cf|gq|su|onion|io|dev|link|click|live|shop|store|cloud|tech|pw|ws))\b`)

// noteHosts returns inline-scheme links and scheme-less host names in s,
// lower-cased, for the grounding check.
func noteHosts(s string) []string {
	var out []string
	for _, m := range inlineScheme.FindAllString(s, -1) {
		out = append(out, strings.ToLower(m))
	}
	for _, m := range bareHost.FindAllString(s, -1) {
		out = append(out, strings.ToLower(strings.TrimRight(m, ".,;:!?)]}>")))
	}
	for _, m := range shortHost.FindAllString(s, -1) {
		out = append(out, strings.ToLower(m))
	}
	return out
}

// markup matches an HTML tag or comment opener and a markdown link or
// image target.
var markup = regexp.MustCompile(`<[a-zA-Z/!?]|\]\(`)

// shellTools are host programs a note has no reason to tell an operator
// to run; a note naming one as a word is dropped. Read-only diagnosis is
// phrased as things to check, never as a host command.
var shellTools = set("curl", "wget", "rm", "sudo", "su", "chmod", "chown", "dd", "mkfs", "sh", "bash", "zsh", "pwsh", "powershell", "iex", "invoke-expression", "invoke-webrequest", "remove-item", "base64", "nc", "ncat", "netcat", "eval", "crictl", "terraform")

// suggestsShellCommand reports whether s names a host tool in shellTools
// or uses shell syntax: a pipe, command substitution or command chaining.
func suggestsShellCommand(s string) bool {
	if strings.ContainsAny(s, "|`") || strings.Contains(s, "$(") || strings.Contains(s, "&&") {
		return true
	}
	for _, w := range commandWords(s) {
		if shellTools[toolName(w)] {
			return true
		}
	}
	return false
}

// noteURLs returns every URL-like token in s: scheme://... with any scheme,
// and bare www. hosts. Trailing sentence punctuation is not part of the
// URL.
func noteURLs(s string) []string {
	var out []string
	for _, tok := range strings.FieldsFunc(s, isURLBoundary) {
		tok = strings.TrimLeft(tok, "([{<")
		lower := strings.ToLower(tok)
		start := -1
		if i := strings.Index(lower, "://"); i > 0 {
			start = i
			for start > 0 && isSchemeByte(lower[start-1]) {
				start--
			}
			if start == i {
				continue
			}
		} else if j := strings.Index(lower, "www."); j >= 0 && (j == 0 || !isHostByte(lower[j-1])) {
			start = j
		}
		if start < 0 {
			continue
		}
		u := strings.TrimRight(tok[start:], ".,;:!?)]}>")
		if len(u) > len("www.") {
			out = append(out, u)
		}
	}
	return out
}

func isURLBoundary(r rune) bool {
	switch r {
	case ' ', '\t', '\n', '\r', '"', '\'', '`':
		return true
	}
	return false
}

func isSchemeByte(b byte) bool {
	return b >= 'a' && b <= 'z' || b >= '0' && b <= '9' || b == '+' || b == '.' || b == '-'
}

func isHostByte(b byte) bool {
	return b >= 'a' && b <= 'z' || b >= '0' && b <= '9' || b == '.' || b == '-'
}

// mutatingVerbs are the subcommands of each CLI that change cluster or
// release state. A group word in groupVerbs counts only with one of its
// own mutating subcommands ("kubectl rollout restart", "oc adm drain").
var mutatingVerbs = map[string]map[string]bool{
	"kubectl": set("delete", "apply", "patch", "edit", "scale", "replace", "create", "drain", "cordon", "uncordon", "taint", "label", "annotate", "set", "exec", "cp", "run", "expose", "autoscale"),
	"oc":      set("delete", "apply", "patch", "edit", "scale", "replace", "create", "drain", "cordon", "uncordon", "taint", "label", "annotate", "set", "exec", "cp", "run", "expose", "autoscale"),
	"helm":    set("install", "upgrade", "uninstall", "rollback", "delete"),
}

var groupVerbs = map[string]map[string]map[string]bool{
	"kubectl": {"rollout": set("undo", "restart")},
	"oc":      {"rollout": set("undo", "restart"), "adm": set("drain", "cordon", "uncordon", "taint")},
}

func set(words ...string) map[string]bool {
	m := make(map[string]bool, len(words))
	for _, w := range words {
		m[w] = true
	}
	return m
}

// suggestsMutatingCommand reports whether s names kubectl, oc or helm
// followed by a mutating subcommand, allowing global flags in between
// ("kubectl -n prod delete pod x"). Prose that only describes what
// happened ("the pod was deleted by the eviction") has no tool name and
// passes, as does a read-only command ("kubectl describe pod x").
func suggestsMutatingCommand(s string) bool {
	words := commandWords(s)
	for i, w := range words {
		tool := toolName(w)
		verbs, ok := mutatingVerbs[tool]
		if !ok {
			continue
		}
		verb, next := subcommand(words[i+1:])
		if verbs[verb] {
			return true
		}
		if sub, ok := groupVerbs[tool][verb]; ok {
			if v, _ := subcommand(words[i+1+next:]); sub[v] {
				return true
			}
		}
	}
	return false
}

// commandWords splits s on whitespace and shell punctuation, lower-cased.
func commandWords(s string) []string {
	return strings.FieldsFunc(strings.ToLower(s), func(r rune) bool {
		switch r {
		case ' ', '\t', '\n', '\r', '`', '"', '\'', ';', '|', '&', '(', ')', '$', '>', '<', ',':
			return true
		}
		return false
	})
}

// toolName is w's base name without a trailing colon or period or a
// Windows ".exe" suffix, so "/usr/local/bin/kubectl", "kubectl:" and
// "kubectl.exe" all read as kubectl.
func toolName(w string) string {
	if i := strings.LastIndexAny(w, `/\`); i >= 0 {
		w = w[i+1:]
	}
	w = strings.TrimRight(w, ".:")
	return strings.TrimSuffix(w, ".exe")
}

// subcommand returns the first word of words that is not a flag, looking
// at most maxGroundingCommandWindow words ahead, and the index just past
// it. A flag's separate value ("-n prod") is skipped when the word after
// it is a known subcommand of any tool; otherwise the value is taken as
// the subcommand, which errs towards matching.
func subcommand(words []string) (string, int) {
	for i := 0; i < len(words) && i < maxGroundingCommandWindow; i++ {
		w := strings.TrimRight(words[i], ".:")
		if strings.HasPrefix(w, "-") {
			continue
		}
		if i > 0 && strings.HasPrefix(words[i-1], "-") && !strings.Contains(words[i-1], "=") && !knownSubcommand(w) {
			continue
		}
		return w, i + 1
	}
	return "", len(words)
}

func knownSubcommand(w string) bool {
	for tool, verbs := range mutatingVerbs {
		if _, group := groupVerbs[tool][w]; verbs[w] || group {
			return true
		}
	}
	return false
}
