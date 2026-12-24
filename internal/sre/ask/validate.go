package ask

import (
	"regexp"
	"sort"
	"strings"

	"github.com/luiscorreiaOps/K8G/internal/llm/local"
)

// Answer bounds. maxRawBytes is read of a raw answer before anything
// else; the rest bound what is kept.
const (
	maxRawBytes    = 16 << 10
	maxAnswerRunes = 2400
	extraLines     = 4
)

// Answer statuses.
const (
	StatusAnswered = "answered"
	StatusRefused  = "refused"
)

// Answer is one validated answer. It is never an action: Commands are
// text to read, none is run by K8G.
type Answer struct {
	Question string `json:"question"`
	Label    string `json:"label"`
	Target   string `json:"target"`
	Model    string `json:"model"`
	// Status is "answered" or "refused"; Reason says why it was refused.
	Status string `json:"status"`
	Reason string `json:"reason,omitempty"`
	// Unverified is always true: K8G's rules decide, not this text.
	Unverified bool     `json:"unverified"`
	Lines      []string `json:"lines,omitempty"`
	// Cited are the sent evidence items the answer cites.
	Cited []Citation `json:"cited"`
	// UnknownCitations are labels the answer cited that were not sent;
	// they are removed from Lines.
	UnknownCitations []string  `json:"unknownCitations,omitempty"`
	Commands         []Command `json:"commands,omitempty"`
	// Truncated is true when the answer was cut to its bounds;
	// DataShortened when the item's lists were shortened to fit the
	// prompt.
	Truncated     bool `json:"truncated,omitempty"`
	DataShortened bool `json:"dataShortened,omitempty"`
	// DataLeftMachine is true when the model is not on this machine.
	DataLeftMachine bool   `json:"dataLeftMachine"`
	PromptVersion   string `json:"promptVersion"`
}

// Citation is one cited evidence item.
type Citation struct {
	Label      string `json:"label"`
	EvidenceID string `json:"evidenceID"`
	Summary    string `json:"summary"`
}

// Command is a command the answer suggests. K8G never runs it.
type Command struct {
	Text string `json:"text"`
	// ReadOnly is true for a kubectl or oc read verb without shell
	// syntax; anything else is not endorsed.
	ReadOnly bool   `json:"readOnly"`
	Note     string `json:"note"`
}

// Command notes.
const (
	NoteReadOnly    = "read-only; not run by K8G"
	NoteNotEndorsed = "not run and not endorsed: "
)

var (
	citation = regexp.MustCompile(`(?i)\[\s*(E\d{1,3}(?:\s*[,;]\s*E\d{1,3})*)\s*\]`)
	label    = regexp.MustCompile(`(?i)E\d{1,3}`)
	toolWord = regexp.MustCompile(`(?i)(?:^|[\s"'` + "`" + `(])((?:\S*/)?(?:kubectl|oc|helm)(?:\.exe)?)\s+\S`)
)

// readVerbs are kubectl and oc verbs that only read; groups maps a group
// verb to its read-only subcommands.
var (
	readVerbs  = map[string]bool{"get": true, "describe": true, "logs": true, "top": true, "events": true, "explain": true, "api-resources": true, "api-versions": true, "version": true, "cluster-info": true}
	readGroups = map[string]map[string]bool{"rollout": {"history": true, "status": true}, "auth": {"can-i": true}}
)

// Validate turns a raw model answer to p into an Answer: sanitized line
// by line (terminal escapes, control, bidirectional and other format
// characters removed, secrets redacted), bounded, refused when it carries
// a link absent from the prompt or markup, when it is empty, or when most
// of its citations name evidence that was not sent. Unknown citations are
// stripped; every suggested command is listed and marked.
func Validate(raw string, p Prompt) Answer {
	a := Answer{Question: p.Question.Name(), Label: p.Question.Label, Status: StatusAnswered, Unverified: true, Cited: []Citation{}, PromptVersion: PromptVersion}
	if len(raw) > maxRawBytes {
		raw, a.Truncated = raw[:maxRawBytes], true
	}
	raw = strings.NewReplacer("\r\n", "\n", "\r", "\n", "\u2028", "\n", "\u2029", "\n").Replace(raw)
	maxLines := p.Question.MaxLines + extraLines
	runes := 0
	for _, l := range strings.Split(raw, "\n") {
		l = strings.TrimSpace(local.SanitizeExplanation(l))
		l = strings.TrimSpace(strings.Trim(l, "`"))
		if l == "" || l == "```" {
			continue
		}
		if len(a.Lines) == maxLines || runes >= maxAnswerRunes {
			a.Truncated = true
			break
		}
		if r := []rune(l); runes+len(r) > maxAnswerRunes {
			l, a.Truncated = string(r[:maxAnswerRunes-runes])+"...", true
		}
		runes += len([]rune(l))
		a.Lines = append(a.Lines, l)
	}
	if len(a.Lines) == 0 {
		return refuse(a, "the answer was empty after sanitizing")
	}
	text := strings.Join(a.Lines, "\n")
	if reason := local.GroundLinks(text, p.System+"\n"+p.User); reason != "" {
		return refuse(a, map[string]string{local.GroundingUngroundedURL: "the answer has a link or host that is not in the data sent", local.GroundingMarkup: "the answer has HTML or markdown link markup"}[reason])
	}
	cited := map[string]bool{}
	unknown := map[string]bool{}
	for i, l := range a.Lines {
		a.Lines[i] = strings.TrimSpace(citation.ReplaceAllStringFunc(l, func(m string) string {
			var kept []string
			for _, lb := range label.FindAllString(m, -1) {
				lb = strings.ToUpper(lb)
				if _, ok := p.Labels[lb]; ok {
					cited[lb] = true
					kept = append(kept, lb)
				} else {
					unknown[lb] = true
				}
			}
			if len(kept) == 0 {
				return ""
			}
			return "[" + strings.Join(kept, ", ") + "]"
		}))
	}
	for lb := range unknown {
		a.UnknownCitations = append(a.UnknownCitations, lb)
	}
	sort.Strings(a.UnknownCitations)
	if len(unknown) >= 2 && len(unknown) > len(cited) {
		return refuse(a, "most citations name evidence that was not sent")
	}
	for lb := range cited {
		e := p.Labels[lb]
		a.Cited = append(a.Cited, Citation{Label: lb, EvidenceID: e.ID, Summary: e.Summary})
	}
	sort.Slice(a.Cited, func(i, j int) bool { return labelNumber(a.Cited[i].Label) < labelNumber(a.Cited[j].Label) })
	for _, l := range a.Lines {
		a.Commands = append(a.Commands, commands(l)...)
	}
	return a
}

func labelNumber(l string) int {
	n := 0
	for _, r := range l[1:] {
		n = n*10 + int(r-'0')
	}
	return n
}

func refuse(a Answer, reason string) Answer {
	a.Status, a.Reason = StatusRefused, reason
	a.Lines, a.Cited, a.Commands, a.UnknownCitations = nil, []Citation{}, nil, nil
	return a
}

// commands lists the commands line suggests: each kubectl, oc or helm
// invocation, and the whole line when it names another host tool or uses
// shell syntax.
func commands(line string) []Command {
	var out []Command
	idx := toolWord.FindAllStringSubmatchIndex(line, -1)
	for i, m := range idx {
		end := len(line)
		if i+1 < len(idx) {
			end = idx[i+1][2]
		}
		text := strings.TrimSpace(line[m[2]:end])
		if j := strings.IndexAny(text, "`\""); j > 0 {
			text = text[:j]
		}
		text = strings.TrimRight(strings.TrimSpace(text), ".,;:)")
		out = append(out, classify(text))
	}
	if len(out) == 0 && local.SuggestsShellCommand(line) {
		out = append(out, Command{Text: line, Note: NoteNotEndorsed + "a host or shell command"})
	}
	return out
}

// classify marks one command read-only or not endorsed.
func classify(text string) Command {
	c := Command{Text: text}
	words := strings.Fields(strings.ToLower(text))
	tool := words[0]
	if k := strings.LastIndexAny(tool, `/\`); k >= 0 {
		tool = tool[k+1:]
	}
	tool = strings.TrimSuffix(tool, ".exe")
	verb, rest := verbOf(words[1:])
	switch {
	case local.SuggestsShellCommand(text):
		c.Note = NoteNotEndorsed + "shell syntax or a host tool"
	case local.SuggestsMutatingCommand(text):
		c.Note = NoteNotEndorsed + "it changes the cluster"
	case tool == "helm":
		c.Note = NoteNotEndorsed + "only kubectl read commands are endorsed"
	case readGroups[verb] != nil:
		sub, _ := verbOf(rest)
		if readGroups[verb][sub] {
			c.ReadOnly = true
		} else {
			c.Note = NoteNotEndorsed + "not a read-only command"
		}
	case !readVerbs[verb]:
		c.Note = NoteNotEndorsed + "not a read-only command"
	case rawAPI(rest):
		c.Note = NoteNotEndorsed + "it calls the API directly (--raw)"
	case verb != "describe" && readsSecrets(rest):
		c.Note = NoteNotEndorsed + "it would print Secret data"
	case verb == "cluster-info" && len(rest) > 0 && rest[0] == "dump":
		c.Note = NoteNotEndorsed + "it writes files"
	default:
		c.ReadOnly = true
	}
	if c.ReadOnly {
		c.Note = NoteReadOnly
	}
	return c
}

// verbOf is the first word that is not a flag or a flag's value.
func verbOf(words []string) (string, []string) {
	for i := 0; i < len(words); i++ {
		w := words[i]
		if strings.HasPrefix(w, "-") {
			if !strings.Contains(w, "=") && i+1 < len(words) && !readVerbs[words[i+1]] && readGroups[words[i+1]] == nil {
				i++
			}
			continue
		}
		return w, words[i+1:]
	}
	return "", nil
}

// readsSecrets reports whether a command names Secrets anywhere: a
// resource list ("get all,secrets"), a type/name ("secret/db"), a full
// resource name ("secrets.v1.") or a path segment ("/api/v1/.../secrets/x").
func readsSecrets(words []string) bool {
	for _, w := range words {
		w = strings.TrimLeft(w, "-")
		if _, v, ok := strings.Cut(w, "="); ok {
			w = v
		}
		for _, part := range strings.FieldsFunc(w, func(r rune) bool { return r == ',' || r == '/' }) {
			if part == "secret" || part == "secrets" || strings.HasPrefix(part, "secrets.") || strings.HasPrefix(part, "secret.") {
				return true
			}
		}
	}
	return false
}

// rawAPI reports whether a command calls the API server directly, which
// no read-only label can vouch for.
func rawAPI(words []string) bool {
	for _, w := range words {
		if w == "--raw" || strings.HasPrefix(w, "--raw=") {
			return true
		}
	}
	return false
}
