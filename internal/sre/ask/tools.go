package ask

import (
	"context"
	"errors"
	"sort"
	"strings"

	"github.com/luiscorreiaOps/K8G/internal/llm/local"
)

// Tool states of an answer (Answer.Tools).
const (
	// ToolsOff: tools were not offered (--ai-tools off, or no broker).
	ToolsOff = "off"
	// ToolsOffered: the model could call K8G's read-only tools;
	// Answer.ToolCalls lists the calls it chose.
	ToolsOffered = "offered"
	// ToolsUnavailable: tools were on, but this model cannot call them;
	// the question was asked once without them (Answer.ToolsReason).
	ToolsUnavailable = "unavailable"
)

// Tool call outcomes.
const (
	OutcomeOK      = "ok"
	OutcomeRefused = "refused"
	OutcomeError   = "error"
)

// ToolCall is one call the model chose, as K8G ran (or refused) it. Args
// are the validated arguments with real names: the record is for the
// person who asked, on this machine. A call that returned data has a
// Label ("T1") the answer may cite.
type ToolCall struct {
	Label string `json:"label,omitempty"`
	Tool  string `json:"tool"`
	// Args is the validated arguments as JSON, or the reason they were
	// not valid is in Reason and Args is empty.
	Args string `json:"args,omitempty"`
	// Command is the k8g command that shows the same data.
	Command    string `json:"command,omitempty"`
	Outcome    string `json:"outcome"`
	Reason     string `json:"reason,omitempty"`
	Cached     bool   `json:"cached,omitempty"`
	DurationMS int64  `json:"durationMs"`
	Bytes      int    `json:"bytes"`
}

// Tools is a question's tool broker (internal/aitools): the runner the
// model's calls go to, a primer the system prompt gets, and the record of
// the calls.
type Tools interface {
	local.ToolRunner
	// Primer is fixed text: what K8G is, what each tool returns and how
	// to cite a tool result.
	Primer() string
	// Calls are the calls so far, in order, of every model conversation
	// of the question (a Router may fail over to another profile).
	Calls() []ToolCall
	// Received are the calls of the conversation that answered: only
	// their labels may be cited.
	Received() []ToolCall
	// ResultText is every result of the Received calls, as data on this
	// machine, so links in the answer are checked against it too.
	ResultText() string
}

// AskWithTools is Ask with tools: the model may call t's read-only tools
// before it answers, and may cite each result by its label. A model that
// cannot call tools is asked once without them, and the answer says
// tools were unavailable and why. A nil t is Ask.
func AskWithTools(ctx context.Context, m Model, modelName string, external bool, q Question, s Subject, o Options, t Tools) (Answer, error) {
	if m == nil {
		return Answer{}, ErrNoModel
	}
	if err := o.Validate(); err != nil {
		return Answer{}, err
	}
	p, err := BuildWith(q, s, o)
	if err != nil {
		return Answer{}, err
	}
	state, reason := ToolsOff, ""
	var raw string
	ta, ok := m.(local.ToolAnswerer)
	switch {
	case t == nil:
		raw, err = m.Answer(ctx, Task, p.System, p.User, q.MaxLines*tokensPerLine)
	case !ok:
		state, reason = ToolsUnavailable, "this model cannot call tools"
		raw, err = m.Answer(ctx, Task, p.System, p.User, q.MaxLines*tokensPerLine)
	default:
		state = ToolsOffered
		raw, err = ta.AnswerWithTools(ctx, Task, p.System+"\n"+t.Primer(), p.User, q.MaxLines*tokensPerLine, t)
		var tu *local.ToolsUnavailableError
		if errors.As(err, &tu) {
			state, reason = ToolsUnavailable, tu.Reason
			raw, err = m.Answer(ctx, Task, p.System, p.User, q.MaxLines*tokensPerLine)
		}
	}
	if err != nil {
		return Answer{}, err
	}
	// Only the results the answering conversation got may be cited: not
	// those of a profile the Router failed over from, and none when the
	// question was asked again without tools.
	if state == ToolsOffered {
		p.ToolResults = map[string]ToolCall{}
		for _, c := range t.Received() {
			if c.Label != "" && c.Outcome == OutcomeOK {
				p.ToolResults[c.Label] = c
			}
		}
		p.ToolText = t.ResultText()
	}
	a := Validate(raw, p)
	a.Target, a.Model, a.DataLeftMachine = s.Target, modelName, external
	a.DataShortened = p.Truncated
	a.Tools, a.ToolsReason = state, reason
	if t != nil {
		a.ToolCalls = t.Calls()
	}
	return a, nil
}

// knownLabel reports whether label was sent: evidence of the item, or a
// tool result the model got.
func (p Prompt) knownLabel(label string) bool {
	if _, ok := p.Labels[label]; ok {
		return true
	}
	_, ok := p.ToolResults[label]
	return ok
}

// citationOf is the citation of a known label.
func (p Prompt) citationOf(label string) Citation {
	if c, ok := p.ToolResults[label]; ok {
		summary := c.Tool
		if c.Args != "" && c.Args != "{}" {
			summary += " " + c.Args
		}
		return Citation{Label: label, Tool: c.Tool, Summary: summary}
	}
	e := p.Labels[label]
	return Citation{Label: label, EvidenceID: e.ID, Summary: e.Summary}
}

// sortCitations orders evidence (E1, E2, ...) before tool results (T1,
// ...), each by number.
func sortCitations(cs []Citation) {
	sort.Slice(cs, func(i, j int) bool {
		a, b := cs[i].Label, cs[j].Label
		if a[0] != b[0] {
			return a[0] < b[0]
		}
		return labelNumber(a) < labelNumber(b)
	})
}

// conjunctions end a suggested command: "kubectl describe pod x -n demo
// and kubectl delete ..." suggests "kubectl describe pod x -n demo".
var conjunctions = set("and", "or", "then", "but", "so", "to", "if", "because", "since", "which", "that", "when", "while", "after", "before", "until", "unless", "where", "also", "plus", "otherwise", "first")

// cutAtProse cuts a command at the first word after its verb that is a
// conjunction or ends a sentence ("pods. Then"), and returns the command
// and the cut-off tail ("" when nothing was cut). Shell syntax is never a
// cut point: a command holding it stays whole and is not endorsed.
func cutAtProse(text string) (string, string) {
	words := strings.Fields(text)
	if len(words) < 3 {
		return text, ""
	}
	cut := -1
	for i := 2; i < len(words) && cut < 0; i++ {
		w := strings.ToLower(strings.Trim(words[i], ",:"))
		switch {
		case conjunctions[w]:
			cut = i
		case strings.HasSuffix(words[i-1], ".") && i > 2 && startsSentence(words[i]):
			cut = i
		}
	}
	if cut < 0 {
		return text, ""
	}
	head := strings.TrimRight(strings.Join(words[:cut], " "), ".,:")
	tail := words[cut:]
	if conjunctions[strings.ToLower(strings.Trim(tail[0], ",:"))] {
		tail = tail[1:]
	}
	return head, strings.Join(tail, " ")
}

// startsSentence reports whether w opens a sentence: an upper-case
// letter first.
func startsSentence(w string) bool {
	return w != "" && w[0] >= 'A' && w[0] <= 'Z'
}
