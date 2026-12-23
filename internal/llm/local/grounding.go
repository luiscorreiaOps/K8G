package local

import (
	"strings"
)

// Grounding reasons, fixed strings safe for logs and metrics.
const (
	GroundingUngroundedURL    = "url-not-in-context"
	GroundingMutatingCommand  = "mutating-command"
	maxGroundingCommandWindow = 4
)

// GroundExplanation checks a sanitized model note against the prompt
// context it answers (the system and user prompts). A note that cites a URL absent from context, or
// suggests a mutating kubectl, oc or helm command, is dropped whole: the
// result is "" and reason names the first problem. A grounded note comes
// back unchanged with an empty reason.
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
	if suggestsMutatingCommand(note) {
		return "", GroundingMutatingCommand
	}
	return note, ""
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

// toolName is w's base name without a trailing colon or period, so
// "/usr/local/bin/kubectl" and "kubectl:" both read as kubectl.
func toolName(w string) string {
	if i := strings.LastIndexByte(w, '/'); i >= 0 {
		w = w[i+1:]
	}
	return strings.TrimRight(w, ".:")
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
