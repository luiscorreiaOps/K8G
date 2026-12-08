// Package planner evaluates bounded read-only queries against collected evidence.
package planner

import (
	"context"
	"errors"
	"sort"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/evaluator"
	"github.com/luiscorreiaOps/K8G/internal/runbook"
)

type Advisor interface {
	Choose(context.Context, string) (string, error)
}
type Step = domain.InvestigationStep
type Result = domain.Investigation

func Run(ctx context.Context, b domain.Bundle, r domain.Report, advisor Advisor) Result {
	return run(ctx, b, r, advisor, 1, false)
}

// RunBounded executes at most two compiled snapshot queries with one optional model call.
func RunBounded(ctx context.Context, b domain.Bundle, r domain.Report, advisor Advisor, maxSteps int) (Result, error) {
	if maxSteps < 1 || maxSteps > 2 {
		return Result{}, errors.New("max-steps must be 1 or 2")
	}
	return run(ctx, b, r, advisor, maxSteps, true), nil
}

func run(ctx context.Context, b domain.Bundle, r domain.Report, advisor Advisor, maxSteps int, typed bool) Result {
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
	for _, selected := range candidates[:maxSteps] {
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
	}
	if maxSteps == 2 {
		result.StopReason = "runbook-complete"
	}
	if typed {
		result.Hypotheses, result.HypothesesTruncated = evaluator.Evaluate(b, r, result.Steps)
	}
	return result
}
