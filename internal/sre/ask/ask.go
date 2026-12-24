package ask

import (
	"context"
	"errors"
	"strings"
)

// Model answers one fixed question; local.Advisor, local.Guarded and
// local.Router implement it (local.Answerer), with every endpoint check
// and the egress guard of the shared model plumbing.
type Model interface {
	Answer(ctx context.Context, task, system, prompt string, maxTokens int) (string, error)
}

// Task is the fixed task name questions use in egress audit and metrics.
const Task = "ask"

// maxTokens bounds the model's answer per allowed line.
const tokensPerLine = 48

// ErrNoModel is returned when no model is configured.
var ErrNoModel = errors.New("no model is configured")

// Ask builds q's prompt about s, sends it to m and validates the answer.
// modelName labels the answer; external says whether the model is
// outside this machine. A model error is returned as an error; an answer
// that fails validation comes back refused, with the reason.
func Ask(ctx context.Context, m Model, modelName string, external bool, q Question, s Subject) (Answer, error) {
	return AskWith(ctx, m, modelName, external, q, s, Options{})
}

// AskWith is Ask with options (the answer language).
func AskWith(ctx context.Context, m Model, modelName string, external bool, q Question, s Subject, o Options) (Answer, error) {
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
	raw, err := m.Answer(ctx, Task, p.System, p.User, q.MaxLines*tokensPerLine)
	if err != nil {
		return Answer{}, err
	}
	a := Validate(raw, p)
	a.Target, a.Model, a.DataLeftMachine = s.Target, modelName, external
	a.DataShortened = p.Truncated
	return a, nil
}

// CacheKey identifies one question about one item of one snapshot.
func CacheKey(snapshot string, q Question, s Subject) string {
	return strings.Join([]string{snapshot, q.Name(), s.Key}, "\x00")
}
