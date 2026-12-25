package console

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/sre/ask"
)

// fakeRunner stands in for the cli package's runner: it records what the
// console asked to run and answers with canned output. No program runs.
type fakeRunner struct {
	mu      sync.Mutex
	setup   RunSetup
	out     map[string]RunOutput // by the first argument
	ran     [][]string
	logged  []string
	block   chan struct{}
	started chan struct{}
}

func newFakeRunner() *fakeRunner {
	return &fakeRunner{setup: RunSetup{Live: true}, out: map[string]RunOutput{
		"doctor":  {Output: []byte("\n [K8G] doctor  installation and integration health\n\n   ✓  cluster-connection   ok\n   ✗  incidents-db         not configured\n"), Exit: 0},
		"version": {Output: []byte("k8g 0.1.0-test\n"), Exit: 0},
	}}
}

func (r *fakeRunner) RunSetup() RunSetup {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.setup
}

func (r *fakeRunner) Run(ctx context.Context, args []string, columns int) RunOutput {
	r.mu.Lock()
	r.ran = append(r.ran, append([]string(nil), args...))
	out, ok := r.out[args[0]]
	block, started := r.block, r.started
	r.mu.Unlock()
	if started != nil {
		started <- struct{}{}
	}
	if block != nil {
		select {
		case <-block:
		case <-ctx.Done():
			return RunOutput{Exit: -1, Err: ctx.Err()}
		}
	}
	if !ok {
		out = RunOutput{Output: []byte("ran " + strings.Join(args, " ") + "\n")}
	}
	out.Took = 10 * time.Millisecond
	return out
}

func (r *fakeRunner) RecordRun(args []string, exit int, status string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.logged = append(r.logged, fmt.Sprintf("%s exit=%d %s", strings.Join(args, " "), exit, status))
	return nil
}

func (r *fakeRunner) lastRun() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.ran) == 0 {
		return nil
	}
	return r.ran[len(r.ran)-1]
}

// fakeEngine stands in for internal/sre/correlate behind SelectionEngine.
type fakeEngine struct {
	mu    sync.Mutex
	calls []string
	err   error
	block chan struct{}
}

func (e *fakeEngine) record(c string) error {
	e.mu.Lock()
	e.calls = append(e.calls, c)
	err, block := e.err, e.block
	e.mu.Unlock()
	if block != nil {
		<-block
	}
	return err
}

func (e *fakeEngine) Select(ctx context.Context, snap *Snapshot, q SelectQuery) ([]domain.ResourceRef, int, error) {
	if err := e.record("select " + q.Namespace + " " + strings.Join(q.Kinds, ",") + " " + q.Name); err != nil {
		return nil, 0, err
	}
	var out []domain.ResourceRef
	for _, ev := range snap.Bundle.Evidence {
		r := ev.Observation.Ref
		if r.Kind == "Event" || q.Namespace != "" && r.Namespace != q.Namespace || len(q.Kinds) > 0 && !kindIn(r.Kind, q.Kinds) || q.Name != "" && !strings.Contains(r.Name, q.Name) {
			continue
		}
		out = append(out, r)
	}
	total := len(out)
	if q.Limit > 0 && len(out) > q.Limit {
		out = out[:q.Limit]
	}
	return out, total, nil
}

func (e *fakeEngine) report(action string, sel []domain.ResourceRef) SelectionReport {
	var names []string
	for _, r := range sel {
		names = append(names, r.Kind+" "+r.Name)
	}
	return SelectionReport{Title: action, Sections: []ReportSection{{Title: "members", Note: fmt.Sprint(len(sel)), Lines: names}}, Notes: []string{"fake engine"}}
}

func (e *fakeEngine) Summary(ctx context.Context, snap *Snapshot, sel []domain.ResourceRef) (SelectionReport, error) {
	return e.report("summary", sel), e.record("summary")
}

func (e *fakeEngine) Compare(ctx context.Context, snap *Snapshot, sel []domain.ResourceRef) (SelectionReport, error) {
	return e.report("compare", sel), e.record("compare")
}

func (e *fakeEngine) Correlate(ctx context.Context, snap *Snapshot, sel []domain.ResourceRef, with domain.ResourceRef) (SelectionReport, error) {
	r := e.report("correlate", sel)
	r.Sections = append(r.Sections, ReportSection{Title: "with", Lines: []string{with.Kind + " " + with.Name}})
	return r, e.record("correlate " + with.Name)
}

func (e *fakeEngine) SelectCLI(action string, q *SelectQuery, sel []domain.ResourceRef, with *domain.ResourceRef) string {
	cmd := "k8g select"
	if action == "correlate" {
		cmd = "k8g correlate"
	}
	if q != nil {
		return cmd + " --namespace " + q.Namespace + " --" + action
	}
	return fmt.Sprintf("%s --refs %d --%s", cmd, len(sel), action)
}

func (e *fakeEngine) Suggest(snap *Snapshot, sel []domain.ResourceRef) []Suggestion { return nil }

func (e *fakeEngine) AISubject(snap *Snapshot, sel []domain.ResourceRef, with *domain.ResourceRef) (ask.Subject, domain.Report, bool) {
	return ask.Subject{}, domain.Report{}, false
}

// fakeAsker stands in for internal/sre/ask's router and why-down
// question. It records the texts it was given only to let tests check
// they went nowhere else.
type fakeAsker struct {
	mu        sync.Mutex
	routed    []string
	asked     []string
	model     bool
	err       error
	block     chan struct{}
	noPointer bool
}

func (a *fakeAsker) Route(snap *Snapshot, text string) Routed {
	a.mu.Lock()
	a.routed = append(a.routed, text)
	a.mu.Unlock()
	t := strings.ToLower(text)
	var refs []domain.ResourceRef
	for _, ev := range snap.Bundle.Evidence {
		if r := ev.Observation.Ref; r.Kind == "Pod" {
			refs = append(refs, r)
		}
	}
	find := func(name string) *domain.ResourceRef {
		for _, r := range refs {
			if r.Name == name {
				r := r
				return &r
			}
		}
		return nil
	}
	switch {
	case !strings.Contains(t, "down") && !strings.Contains(t, "caiu"):
		return Routed{Reason: "no question word"}
	case strings.Contains(t, "crash"):
		return Routed{Question: QuestionWhyDown, Label: "Why is this app down?", Target: find("crash"), Reason: "named crash"}
	case strings.Contains(t, "nothing"):
		return Routed{Question: QuestionWhyDown, Label: "Why is this app down?"}
	}
	return Routed{Question: QuestionWhyDown, Label: "Why is this app down?", Candidates: refs, Reason: "several apps"}
}

func (a *fakeAsker) Why(ctx context.Context, snap *Snapshot, question string, target domain.ResourceRef) (WhyAnswer, error) {
	a.mu.Lock()
	a.asked = append(a.asked, question+" "+target.Name)
	err, block, model, noPointer := a.err, a.block, a.model, a.noPointer
	a.mu.Unlock()
	if block != nil {
		select {
		case <-block:
		case <-ctx.Done():
			return WhyAnswer{}, ctx.Err()
		}
	}
	if err != nil {
		return WhyAnswer{}, err
	}
	w := WhyAnswer{
		Answer:        ask.Answer{Label: "Why is this app down?", Model: "fake-model", Status: "answered", Cited: []ask.Citation{{Label: "E1", Summary: "container exited 137"}}},
		Cause:         []string{target.Name + " keeps restarting: its container is OOM killed [E1]"},
		Alternatives:  []string{"a bad image tag", "a failing probe"},
		Checks:        []string{"kubectl -n demo describe pod " + target.Name},
		Deterministic: !model,
	}
	if !noPointer {
		w.Pointers = []domain.ResourceRef{target}
		for _, ev := range snap.Bundle.Evidence {
			if r := ev.Observation.Ref; r.Kind == "Deployment" {
				w.Pointers = append(w.Pointers, r)
			}
		}
	}
	return w, nil
}

func (a *fakeAsker) AskCLI(question string, target *domain.ResourceRef, text string) string {
	if target == nil {
		return "k8g ask --text '" + text + "'"
	}
	return "k8g ask " + question + " " + target.Namespace + "/" + strings.ToLower(target.Kind) + "/" + target.Name
}

// fullSource is the replay fixture with a model, settings, a runner, a
// selection engine and the question router.
type fullSource struct {
	*fakeAI
	*fakeRunner
	*fakeEngine
	*fakeAsker
}

func fullFixture(t *testing.T) *fullSource {
	t.Helper()
	return &fullSource{aiFixture(t), newFakeRunner(), &fakeEngine{}, &fakeAsker{}}
}

// runnerSource is the plain fixture with a runner only.
type runnerSource struct {
	*fakeSource
	*fakeRunner
}
