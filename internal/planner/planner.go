// Package planner evaluates bounded read-only queries against collected evidence.
package planner

import (
	"context"
	"errors"
	"sort"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/evaluator"
	"github.com/luiscorreiaOps/K8G/internal/graph"
	"github.com/luiscorreiaOps/K8G/internal/runbook"
)

type Advisor interface {
	Choose(context.Context, string) (string, error)
}
type Step = domain.InvestigationStep
type Result = domain.Investigation

// informationGain estimates how much evidence probeID would actually
// surface for the current targets, without running it -- a cheap local
// count over already-collected evidence, used only by RunAdaptive to
// reorder its (always exactly two, today) candidate probes.
// attachGraphAndBlastRadius derives HypothesisEdges from result.Hypotheses
// (evaluator.BuildGraph) and BlastRadius for the investigation's own
// target (r.Findings[0], the same resource the runbook/advisor prompt
// already single out) -- called only from RunAdaptive's two return paths,
// never by RunBounded/Run.
func attachGraphAndBlastRadius(result Result, b domain.Bundle, r domain.Report) Result {
	result.HypothesisEdges = evaluator.BuildGraph(result.Hypotheses)
	g := graph.Build(b)
	br := graph.CalculateBlastRadius(g, r.Findings[0].Resource.Key(), b.Coverage)
	result.BlastRadius = &br
	return result
}

// informationGain estimates how much evidence probeID would actually
// surface for the current targets, without running it -- a cheap local
// count over already-collected evidence, used only by RunAdaptive to
// reorder its (always exactly two, today) candidate probes.
func informationGain(b domain.Bundle, targets map[string]bool, probeID string) int {
	count := 0
	for _, e := range b.Evidence {
		o := e.Observation
		if probeID == runbook.Events {
			if o.Regarding != nil && targets[o.Regarding.Key()] {
				count++
			}
		} else if targets[o.Ref.Key()] && o.Ref.Kind != "Event" {
			count++
		}
	}
	return count
}

func Run(ctx context.Context, b domain.Bundle, r domain.Report, advisor Advisor) Result {
	return run(ctx, b, r, advisor, 1, false, false)
}

// RunBounded executes at most two compiled snapshot queries with one optional model call.
func RunBounded(ctx context.Context, b domain.Bundle, r domain.Report, advisor Advisor, maxSteps int) (Result, error) {
	if maxSteps < 1 || maxSteps > 2 {
		return Result{}, errors.New("max-steps must be 1 or 2")
	}
	return run(ctx, b, r, advisor, maxSteps, true, false), nil
}

// adaptiveConfidenceStopThreshold is the one new decision RunAdaptive adds
// on top of RunBounded: after EACH step (not just once at the end), it
// re-evaluates and ranks hypotheses from the evidence gathered so far, and
// stops without spending the remaining step budget once the single
// leading hypothesis is this confident (see evaluator.confidence) -- a
// real, if modest, "replan on new evidence" loop, scoped to this
// package's existing two fixed candidate probes rather than an open-ended
// probe search. Deliberately the exact same bar evaluator.Rank itself
// uses to classify a Hypothesis as RoleProbableCause, so this package
// never stops early on a hypothesis Rank would not also call probable.
const adaptiveConfidenceStopThreshold = evaluator.ProbableCauseThreshold

// RunAdaptive is RunBounded plus one additional behavior: it re-evaluates
// and ranks hypotheses after every step instead of only once at the end,
// and stops early (before spending its full maxSteps budget) once the
// leading hypothesis is confident enough that another compiled snapshot
// query is unlikely to change the ranking. RunBounded's own behavior and
// every existing caller of it are completely unaffected -- this is a new,
// separate entry point, not a change to RunBounded's semantics.
func RunAdaptive(ctx context.Context, b domain.Bundle, r domain.Report, advisor Advisor, maxSteps int) (Result, error) {
	return RunAdaptiveWithLogs(ctx, b, r, advisor, maxSteps, nil, "", 0)
}

// LogProbe is an optional REAL, network-backed probe RunAdaptiveWithLogs
// can run as a genuine concurrent worker alongside its existing
// sequential, purely-local snapshot-probe loop -- e.g.
// internal/observability/loki.Client wrapped by its own caller (this
// package has no dependency on any specific log backend). query is
// already a complete, ready-to-run query string; building one from a
// target Resource is this package's caller's job, not this package's
// (keeping this package free of any one log backend's query language).
type LogProbe interface {
	Query(ctx context.Context, query string, limit int) ([]string, error)
}

// RunAdaptiveWithLogs is RunAdaptive plus one real concurrent worker: if
// logs is non-nil and query is non-empty, its own log query is started
// in its own goroutine IMMEDIATELY, sharing this call's own ctx deadline
// as its budget too ("orçamento compartilhado") -- it runs alongside,
// never blocking, the existing sequential snapshot-probe replanning loop
// (which stays completely synchronous and local, exactly as before), and
// its result (if the goroutine finished before ctx expires) is folded in
// as LogSample only at the very end, never in the middle of the
// already-tested early-stop decision. A log backend that is down,
// unreachable or simply too slow (ctx expires first) never fails the
// investigation itself -- LogSample is left nil (or has Err set, if the
// goroutine did finish, just with an error) and every other result field
// is completely unaffected.
func RunAdaptiveWithLogs(ctx context.Context, b domain.Bundle, r domain.Report, advisor Advisor, maxSteps int, logs LogProbe, query string, limit int) (Result, error) {
	if maxSteps < 1 || maxSteps > 2 {
		return Result{}, errors.New("max-steps must be 1 or 2")
	}
	var logCh chan domain.LogSample
	if logs != nil && query != "" {
		logCh = make(chan domain.LogSample, 1)
		go func() {
			lines, err := logs.Query(ctx, query, limit)
			sample := domain.LogSample{Query: query}
			if err != nil {
				sample.Err = err.Error()
			} else {
				sample.Lines = lines
			}
			logCh <- sample
		}()
	}
	result := run(ctx, b, r, advisor, maxSteps, true, true)
	if logCh != nil {
		select {
		case sample := <-logCh:
			result.LogSample = &sample
		case <-ctx.Done():
			// The concurrent log probe simply didn't finish in time (or
			// ctx was cancelled); the investigation itself is already
			// complete via the fully synchronous path above, which was
			// never blocked waiting on this goroutine. It will still
			// finish and send on logCh (buffered, size 1) -- nothing
			// leaks, the value is just never read.
		}
	}
	return result, nil
}

func run(ctx context.Context, b domain.Bundle, r domain.Report, advisor Advisor, maxSteps int, typed, adaptive bool) Result {
	result := Result{Mode: "off", Selection: "A", DecisionSource: "deterministic", Steps: []Step{}, StopReason: "snapshot-query-budget-exhausted"}
	a := Step{ID: "inspect-related-events", ReadOnly: true, Question: "Inspect observed events related to affected resource UIDs.", EvidenceRefs: []string{}, Status: "no-matching-evidence"}
	c := Step{ID: "inspect-workload-status", ReadOnly: true, Question: "Inspect current workload and container states.", EvidenceRefs: []string{}, Status: "no-matching-evidence"}
	if len(r.Findings) == 0 {
		result.StopReason = "no-findings-in-available-evidence"
		return result
	}
	if ctx.Err() != nil {
		result.StopReason = "cancelled"
		return result
	}
	if typed {
		procedure, ok := runbook.Lookup(r.Findings[0].Analyzer)
		if !ok && adaptive {
			// Local, real "RAG local com busca textual" fallback (see
			// runbook.LookupSimilar's own doc comment): only in adaptive
			// mode, and only ever disclosed, never silent -- a caller can
			// always tell an approximate match from an exact one via
			// RunbookMatchScore/RunbookMatchTrigger.
			if approx, trigger, score, found := runbook.LookupSimilar(r.Findings[0].Analyzer); found {
				procedure, ok = approx, true
				result.RunbookMatchScore = score
				result.RunbookMatchTrigger = trigger
			}
		}
		if !ok {
			result.StopReason = "no-matching-runbook"
			return result
		}
		result.RunbookID = procedure.ID
		result.RunbookVersion = procedure.Version
		result.MaxSteps = maxSteps
		if procedure.Steps[0] == runbook.Status {
			result.Selection = "B"
		}
	}
	if advisor != nil {
		result.Mode = "choice"
		result.Calls = 1
		choice, err := advisor.Choose(ctx, "Observed symptom class: "+r.Findings[0].Analyzer+"\nA: "+a.Question+"\nB: "+c.Question+"\nReply with exactly A or B.")
		if err != nil {
			result.FallbackReason = "local-model-unavailable-or-invalid-output"
		} else if choice == "A" || choice == "B" {
			result.Selection = choice
			result.DecisionSource = "local-model-advisory"
		} else {
			result.FallbackReason = "invalid-choice"
		}
	}
	if ctx.Err() != nil {
		result.StopReason = "cancelled"
		return result
	}
	targets := map[string]bool{}
	regarding := map[string]domain.ResourceRef{}
	for _, e := range b.Evidence {
		if ctx.Err() != nil {
			result.StopReason = "cancelled"
			return result
		}
		if e.Observation.Regarding != nil {
			regarding[e.Observation.Ref.Key()] = *e.Observation.Regarding
		}
	}
	for _, f := range r.Findings {
		targets[f.Resource.Key()] = true
		// Warning-event findings refer to Event objects. Resolve their regarding UID
		// without treating the event message as an instruction.
		if ref, ok := regarding[f.Resource.Key()]; ok {
			targets[ref.Key()] = true
		}
	}
	candidates := []Step{a, c}
	if result.Selection == "B" {
		candidates = []Step{c, a}
	}
	if adaptive {
		// Probe selection by (estimated) information gain: reorder the
		// runbook/model-chosen candidate order by how much NEW evidence
		// each probe would actually surface, computed from the evidence
		// already collected (no extra cluster calls). Cost and risk are
		// identical for both of this package's only two probes (both a
		// fixed-cost, read-only local scan), so information gain is the
		// only real differentiator available today; novelty/relevance are
		// implicit in the count itself (a probe that would surface
		// nothing new sorts last). Ties keep the runbook/model's own
		// order (sort.SliceStable), so a genuine tie never overrides that
		// otherwise-meaningful signal for no reason.
		type scoredStep struct {
			step Step
			gain int
		}
		scored := make([]scoredStep, len(candidates))
		for i, s := range candidates {
			scored[i] = scoredStep{step: s, gain: informationGain(b, targets, s.ID)}
		}
		sort.SliceStable(scored, func(i, j int) bool { return scored[i].gain > scored[j].gain })
		for i, s := range scored {
			candidates[i] = s.step
		}
	}
	activeCandidates := candidates[:maxSteps]
	for i, selected := range activeCandidates {
		if ctx.Err() != nil {
			result.StopReason = "cancelled"
			return result
		}
		refs := map[string]bool{}
		for _, e := range b.Evidence {
			if ctx.Err() != nil {
				result.StopReason = "cancelled"
				return result
			}
			o := e.Observation
			if selected.ID == runbook.Events {
				if o.Regarding != nil && targets[o.Regarding.Key()] {
					refs[e.ID] = true
				}
			} else if targets[o.Ref.Key()] && o.Ref.Kind != "Event" {
				refs[e.ID] = true
			}
		}
		for ref := range refs {
			selected.EvidenceRefs = append(selected.EvidenceRefs, ref)
		}
		sort.Strings(selected.EvidenceRefs)
		if len(selected.EvidenceRefs) > 0 {
			selected.Status = "snapshot-evidence-found"
		}
		result.Steps = append(result.Steps, selected)
		if adaptive && i < len(activeCandidates)-1 {
			hyps, truncated := evaluator.Evaluate(b, r, result.Steps)
			ranked := evaluator.Rank(hyps)
			if len(ranked) > 0 && ranked[0].Confidence >= adaptiveConfidenceStopThreshold {
				result.Hypotheses, result.HypothesesTruncated = ranked, truncated
				result.StopReason = "hypothesis-confirmed-early-stop"
				return attachGraphAndBlastRadius(result, b, r)
			}
		}
	}
	if maxSteps == 2 {
		result.StopReason = "runbook-complete"
	}
	if typed {
		result.Hypotheses, result.HypothesesTruncated = evaluator.Evaluate(b, r, result.Steps)
		if adaptive {
			result.Hypotheses = evaluator.Rank(result.Hypotheses)
			result = attachGraphAndBlastRadius(result, b, r)
		}
	}
	return result
}
