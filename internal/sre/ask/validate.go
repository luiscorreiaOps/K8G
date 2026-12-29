package ask

import (
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/luiscorreiaOps/K8G/internal/domain"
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
	// Pointers are the resources the answer points to (workload/why-down
	// asks for one), each one of the subject's resources: a model outside
	// this machine names them by pseudonym, restored before validation.
	// A resource named in the answer that is not in the subject is
	// removed from Lines, marked, and counted in UnknownResources.
	Pointers         []domain.ResourceRef `json:"pointers,omitempty"`
	UnknownResources int                  `json:"unknownResources,omitempty"`
	// Deterministic is true for an answer K8G wrote from its own rules,
	// without a model (WhyDownFallback); it is then not Unverified.
	Deterministic bool `json:"deterministic,omitempty"`
	// Truncated is true when the answer was cut to its bounds;
	// DataShortened when the item's lists were shortened to fit the
	// prompt.
	Truncated     bool `json:"truncated,omitempty"`
	DataShortened bool `json:"dataShortened,omitempty"`
	// DataLeftMachine is true when the model is not on this machine.
	DataLeftMachine bool   `json:"dataLeftMachine"`
	PromptVersion   string `json:"promptVersion"`
	// Tools says whether the model could call K8G's read-only tools
	// (ToolsOff, ToolsOffered, ToolsUnavailable with ToolsReason), and
	// ToolCalls lists every call it chose, as K8G ran or refused it.
	Tools       string     `json:"tools,omitempty"`
	ToolsReason string     `json:"toolsReason,omitempty"`
	ToolCalls   []ToolCall `json:"toolCalls,omitempty"`
}

// Citation is one cited evidence item, or one tool result (Tool set,
// Label T1, ...).
type Citation struct {
	Label      string `json:"label"`
	EvidenceID string `json:"evidenceID"`
	Tool       string `json:"tool,omitempty"`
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
	// NoteReadOnly is a command K8G checked only reads the cluster.
	NoteReadOnly = "only reads the cluster: safe to run in your terminal"
	// NoteNotEndorsed opens the note of any other command, then the
	// reason K8G could not confirm it only reads.
	NoteNotEndorsed = "check it yourself before you run it: "
)

var (
	citation = regexp.MustCompile(`(?i)\[\s*([ET]\d{1,3}(?:\s*[,;]\s*[ET]\d{1,3})*)\s*\]`)
	label    = regexp.MustCompile(`(?i)[ET]\d{1,3}`)
	toolWord = regexp.MustCompile(`(?i)(?:^|[\s"'` + "`" + `(])((?:\S*/)?(?:kubectl|oc|helm)(?:\.exe)?)\s+\S`)
)

// readVerbs are kubectl and oc verbs that only read; groups maps a group
// verb to its read-only subcommands. Anything else, including plugins
// and unknown subcommands, is not endorsed.
var (
	readVerbs  = map[string]bool{"get": true, "describe": true, "logs": true, "top": true, "events": true, "explain": true, "api-resources": true, "api-versions": true, "version": true, "cluster-info": true}
	readGroups = map[string]map[string]bool{"rollout": {"history": true, "status": true}, "auth": {"can-i": true}}
)

// valueFlags are the global kubectl and oc flags that take the next word
// as their value when written without "=", and boolFlags the global
// flags that never do; kubectl reads its verb the same way. Any other
// flag before the verb is a doubt (its value or the verb could come
// next), and the command is not endorsed.
var (
	valueFlags = set("-n", "--namespace", "--context", "--cluster", "--user", "--kubeconfig", "-s", "--server", "--token", "--as", "--as-group", "--as-uid",
		"--certificate-authority", "--client-certificate", "--client-key", "--tls-server-name", "--request-timeout", "--cache-dir", "-v", "--v",
		"--username", "--password", "--profile", "--profile-output", "--log-file", "--log-dir", "--vmodule", "--log-backtrace-at", "--log-flush-frequency",
		"--log-file-max-size", "--stderrthreshold", "--kuberc")
	boolFlags = set("--insecure-skip-tls-verify", "--match-server-version", "--warnings-as-errors", "--disable-compression")
	// trustFlags change who K8G's reader is or which server and files
	// kubectl trusts: a kubeconfig can run a credential plugin, a server
	// receives the reader's credentials, and the rest switch identity or
	// write files. A command with one is not endorsed.
	trustFlags = set("--kubeconfig", "-s", "--server", "--token", "--as", "--as-group", "--as-uid", "--username", "--password",
		"--certificate-authority", "--client-certificate", "--client-key", "--insecure-skip-tls-verify", "--tls-server-name",
		"--cache-dir", "--log-file", "--log-dir", "--profile-output")
	// runners are words that run the next word as a program.
	runners = set("sudo", "doas", "env", "exec", "nohup", "xargs", "watch", "timeout", "nice", "eval", "sh", "bash", "zsh", "su", "builtin", "stdbuf", "chroot", "nsenter")
	// secretResources name resources that hold credentials.
	secretResources = set("secret", "secrets", "oauthaccesstokens", "oauthaccesstoken", "oauthauthorizetokens", "oauthauthorizetoken", "useroauthaccesstokens", "useroauthaccesstoken", "tokenrequests")
	// envAssign is a word that sets an environment variable.
	envAssign = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*=`)
)

func set(words ...string) map[string]bool {
	m := make(map[string]bool, len(words))
	for _, w := range words {
		m[w] = true
	}
	return m
}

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
		l, cut := local.SanitizeLine(l)
		l = strings.TrimSpace(strings.Trim(strings.TrimSpace(l), "`"))
		if cut && l != "" {
			a.Truncated = true
		}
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
	if reason := local.GroundLinks(text, p.System+"\n"+p.User+"\n"+p.ToolText); reason != "" {
		return refuse(a, map[string]string{local.GroundingUngroundedURL: "the answer has a link or host that is not in the data sent", local.GroundingMarkup: "the answer has HTML or markdown link markup"}[reason])
	}
	cited := map[string]bool{}
	unknown := map[string]bool{}
	for i, l := range a.Lines {
		a.Lines[i] = strings.TrimSpace(citation.ReplaceAllStringFunc(l, func(m string) string {
			var kept []string
			for _, lb := range label.FindAllString(m, -1) {
				lb = strings.ToUpper(lb)
				if p.knownLabel(lb) {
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
		a.Cited = append(a.Cited, p.citationOf(lb))
	}
	sortCitations(a.Cited)
	if pointing[p.Question.Name()] {
		if reason := a.point(p.Refs, p.User+"\n"+p.ToolText); reason != "" {
			return refuse(a, reason)
		}
	}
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
	a.Lines, a.Cited, a.Commands, a.UnknownCitations, a.Pointers = nil, []Citation{}, nil, nil, nil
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
		// A command opened by a backtick or quote ends at its closing
		// one; any other quote or backtick belongs to the command and is
		// judged with it.
		if m[2] > 0 {
			if open := line[m[2]-1]; open == '`' || open == '"' || open == '\'' {
				if j := strings.IndexByte(text, open); j > 0 {
					text = text[:j]
				}
			}
		}
		text = strings.TrimRight(strings.TrimSpace(text), ".,:)")
		text = strings.TrimSuffix(text, ";")
		text, tail := cutAtProse(text)
		c := classify(text)
		if c.ReadOnly {
			if why, prefix := runBy(line, m[2]); why != "" {
				c = Command{Text: strings.TrimSpace(prefix + " " + text), Note: NoteNotEndorsed + why}
			}
		}
		out = append(out, c)
		if tail != "" && (hasShellSyntax(tail) || local.SuggestsShellCommand(tail) || local.SuggestsMutatingCommand(tail)) {
			out = append(out, Command{Text: tail, Note: NoteNotEndorsed + "a host or shell command"})
		}
	}
	if len(out) == 0 && local.SuggestsShellCommand(line) {
		out = append(out, Command{Text: line, Note: NoteNotEndorsed + "a host or shell command"})
	}
	return out
}

// runBy says why what comes before a command at start decides what it
// does: chained after another command (a pipe, ;, &&, $( ), run by
// another program (sudo, xargs, env) or with an environment variable
// set (KUBECONFIG=...), and returns that word. It is "" when only prose
// comes before the command.
func runBy(line string, start int) (string, string) {
	before := line[:start]
	if n := len(before); n > 0 && strings.IndexByte("`\"'(", before[n-1]) >= 0 {
		if before[n-1] == '(' && strings.HasSuffix(before[:n-1], "$") {
			return "it runs inside another command", "$("
		}
		before = before[:n-1]
	}
	fields := strings.Fields(before)
	if len(fields) == 0 {
		return "", ""
	}
	last := strings.TrimLeft(fields[len(fields)-1], "`\"'(")
	switch {
	case strings.HasSuffix(last, "|") || strings.HasSuffix(last, "&") || strings.HasSuffix(last, ";") || strings.HasSuffix(last, "$("):
		return "it is chained to another command", last
	case envAssign.MatchString(last):
		return "an environment variable before it changes what it does", last
	case runners[strings.ToLower(last)]:
		return "another program runs it", last
	}
	return "", ""
}

// shellSyntax are characters and sequences that chain, redirect or
// substitute commands; a command holding one is not endorsed.
var shellSyntax = []string{";", "|", "&", ">", "<", "`", "$(", "${", "\n", "\r"}

// classify marks one command read-only or not endorsed. Any doubt means
// not endorsed: every word that could be the verb must be a read verb.
func classify(text string) Command {
	c := Command{Text: text}
	words := strings.Fields(strings.ToLower(text))
	if len(words) == 0 {
		c.Note = NoteNotEndorsed + "not a read-only command"
		return c
	}
	tool := words[0]
	if k := strings.LastIndexAny(tool, `/\`); k >= 0 {
		tool = tool[k+1:]
	}
	tool = strings.TrimSuffix(tool, ".exe")
	verb, rest, ok := verbOf(words[1:])
	sub := ""
	if ok && readGroups[verb] != nil {
		sub, rest, ok = verbOf(rest)
	}
	switch {
	case hasShellSyntax(text) || local.SuggestsShellCommand(text):
		c.Note = NoteNotEndorsed + "shell syntax or a host tool"
	case local.SuggestsMutatingCommand(text):
		c.Note = NoteNotEndorsed + "it changes the cluster"
	case tool == "helm":
		c.Note = NoteNotEndorsed + "only kubectl read commands are endorsed"
	case tool != words[0] && tool+".exe" != words[0]:
		c.Note = NoteNotEndorsed + "it names the program by a path"
	case trusts(words[1:]):
		c.Note = NoteNotEndorsed + "it changes the identity, server or files kubectl trusts"
	case !ok:
		c.Note = NoteNotEndorsed + "a flag before the verb leaves the verb in doubt, or there is none"
	case readGroups[verb] != nil:
		if readGroups[verb][sub] {
			c.ReadOnly = true
		} else {
			c.Note = NoteNotEndorsed + "not a read-only command"
		}
	case !readVerbs[verb]:
		c.Note = NoteNotEndorsed + "not a read-only command"
	case rawAPI(rest):
		c.Note = NoteNotEndorsed + "it calls the API directly (--raw)"
	case readsSecrets(rest):
		c.Note = NoteNotEndorsed + "it would print Secret or token data"
	case verb == "cluster-info" && slices.Contains(rest, "dump"):
		c.Note = NoteNotEndorsed + "it writes files"
	default:
		c.ReadOnly = true
	}
	if c.ReadOnly {
		c.Note = NoteReadOnly
	}
	return c
}

func hasShellSyntax(text string) bool {
	for _, s := range shellSyntax {
		if strings.Contains(text, s) {
			return true
		}
	}
	return false
}

// flagName is a flag word without its "=value".
func flagName(w string) string {
	name, _, _ := strings.Cut(w, "=")
	return name
}

// trusts reports whether a command has a flag from trustFlags.
func trusts(words []string) bool {
	for _, w := range words {
		if trustFlags[flagName(w)] {
			return true
		}
	}
	return false
}

// verbOf reads global flags up to the verb: a value flag takes the next
// word, a boolean flag none. ok is false when there is no verb, or when
// any other flag comes first, since its value or the verb could follow.
func verbOf(words []string) (string, []string, bool) {
	for i := 0; i < len(words); i++ {
		w := words[i]
		if !strings.HasPrefix(w, "-") {
			return w, words[i+1:], true
		}
		name, _, hasValue := strings.Cut(w, "=")
		switch {
		case !valueFlags[name] && !boolFlags[name]:
			return "", nil, false
		case valueFlags[name] && !hasValue:
			i++
		}
	}
	return "", nil, false
}

// readsSecrets reports whether a command names Secrets or tokens
// anywhere: a resource list ("get all,secrets"), a type/name
// ("secret/db"), a full resource name ("secrets.v1.") or a path segment
// ("/api/v1/.../secrets/x").
func readsSecrets(words []string) bool {
	for _, w := range words {
		w = strings.TrimLeft(w, "-")
		if _, v, ok := strings.Cut(w, "="); ok {
			w = v
		}
		for _, part := range strings.FieldsFunc(w, func(r rune) bool { return r == ',' || r == '/' }) {
			name, _, _ := strings.Cut(part, ".")
			if secretResources[name] {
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
