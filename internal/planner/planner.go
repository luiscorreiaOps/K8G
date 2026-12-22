// Package planner evaluates bounded read-only queries against collected evidence.
package planner

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/evaluator"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
	"github.com/luiscorreiaOps/K8G/internal/graph"
	"github.com/luiscorreiaOps/K8G/internal/runbook"
	"github.com/luiscorreiaOps/K8G/internal/telemetry"
	"go.opentelemetry.io/otel/trace"
)

// Advisor optionally picks one of the labeled candidate steps, or ABSTAIN.
type Advisor interface {
	Choose(context.Context, string, []string) (string, error)
}
type Step = domain.InvestigationStep
type Result = domain.Investigation

// attachGraphAndBlastRadius adds hypothesis edges and the blast radius of
// the primary target (r.Findings[0]). Used only by the adaptive mode.
func attachGraphAndBlastRadius(result Result, b domain.Bundle, r domain.Report) Result {
	result.HypothesisEdges = evaluator.BuildGraph(result.Hypotheses)
	g := graph.Build(b)
	br := graph.CalculateBlastRadius(g, r.Findings[0].Resource.Key(), b.Coverage)
	result.BlastRadius = &br
	return result
}

// informationGain counts the collected evidence probeID would match,
// without running it. Events counts evidence regarding targets; Topology
// counts non-Event evidence about neighbors (a set disjoint from what
// Status counts); Status counts non-Event evidence about targets.
func informationGain(b domain.Bundle, targets, neighbors map[string]bool, probeID string) int {
	count := 0
	for _, e := range b.Evidence {
		o := e.Observation
		switch probeID {
		case runbook.Events:
			if o.Regarding != nil && targets[o.Regarding.Key()] {
				count++
			}
		case runbook.Topology:
			if neighbors[o.Ref.Key()] && o.Ref.Kind != "Event" {
				count++
			}
		default:
			if targets[o.Ref.Key()] && o.Ref.Kind != "Event" {
				count++
			}
		}
	}
	return count
}

// hasRelatedEvents reports whether any collected observation regards
// target, the fact runbook.PreconditionNoRelatedEvents checks.
func hasRelatedEvents(b domain.Bundle, target string) bool {
	for _, e := range b.Evidence {
		if e.Observation.Regarding != nil && e.Observation.Regarding.Key() == target {
			return true
		}
	}
	return false
}

// Run executes one compiled snapshot query without runbook matching.
func Run(ctx context.Context, b domain.Bundle, r domain.Report, advisor Advisor) Result {
	return run(ctx, b, r, advisor, 1, false, false)
}

// maxBoundedSteps is the two steps a runbook.Procedure declares.
const maxBoundedSteps = 2

// maxAdaptiveSteps adds the compiled probe the matched Procedure did not
// declare. Raising either bound requires another compiled probe.
const maxAdaptiveSteps = maxBoundedSteps + 1

// RunBounded executes at most maxBoundedSteps compiled snapshot queries
// with one optional model call.
func RunBounded(ctx context.Context, b domain.Bundle, r domain.Report, advisor Advisor, maxSteps int) (Result, error) {
	if maxSteps < 1 || maxSteps > maxBoundedSteps {
		return Result{}, fmt.Errorf("max-steps must be between 1 and %d", maxBoundedSteps)
	}
	return run(ctx, b, r, advisor, maxSteps, true, false), nil
}

// adaptiveConfidenceStopThreshold stops the adaptive loop early once the
// leading hypothesis reaches it. It equals the bar evaluator.Rank uses for
// RoleProbableCause, so the planner never stops on a hypothesis Rank would
// not call probable.
const adaptiveConfidenceStopThreshold = evaluator.ProbableCauseThreshold

// RunAdaptive is RunBounded with a third candidate probe, re-ranking of
// hypotheses after every step, and an early stop once the leading
// hypothesis is confident (see adaptiveConfidenceStopThreshold).
func RunAdaptive(ctx context.Context, b domain.Bundle, r domain.Report, advisor Advisor, maxSteps int) (Result, error) {
	return RunAdaptiveWithProbes(ctx, b, r, advisor, maxSteps, nil, nil)
}

// ExternalProbe is a network-backed query (for example a Loki, Prometheus
// or Tempo client wrapped by the caller). The caller builds the complete
// query string; this package has no backend-specific knowledge.
type ExternalProbe interface {
	Query(ctx context.Context, query string, limit int) ([]string, error)
}

// NamedProbe pairs an ExternalProbe with its reported name (e.g. "logs",
// "metrics", "traces") and the query and limit to run.
type NamedProbe struct {
	Name  string
	Probe ExternalProbe
	Query string
	Limit int
	// Timeout, when non-zero, bounds this probe's Query in addition to the
	// shared ctx deadline. There is no cost score: backend costs have no
	// common unit, so the caller-known timeout is the only budget.
	Timeout time.Duration
}

// RunAdaptiveWithProbes is RunAdaptive plus external probes. Each probe
// with a non-nil Probe and non-empty Query runs in its own goroutine,
// bounded by ctx and its Timeout, concurrently with the synchronous local
// loop. Results that arrive before ctx expires are added to
// ExternalProbes at the end, after the early-stop decision. A failed or
// slow backend never fails the investigation: its result carries Err or
// is absent.
//
// progress, when non-nil, receives each result as its probe finishes. Sends
// are non-blocking, so buffer it to len(probes) to receive every event.
// progress is never closed here, and a probe still running after return
// may send to it later.
func RunAdaptiveWithProbes(ctx context.Context, b domain.Bundle, r domain.Report, advisor Advisor, maxSteps int, probes []NamedProbe, progress chan<- domain.ExternalProbeResult) (Result, error) {
	if maxSteps < 1 || maxSteps > maxAdaptiveSteps {
		return Result{}, fmt.Errorf("max-steps must be between 1 and %d in adaptive mode", maxAdaptiveSteps)
	}
	type outcome struct {
		index int
		probe domain.ExternalProbeResult
	}
	var ch chan outcome
	active := 0
	for _, p := range probes {
		if p.Probe != nil && p.Query != "" {
			active++
		}
	}
	if active > 0 {
		ch = make(chan outcome, active)
		for i, p := range probes {
			if p.Probe == nil || p.Query == "" {
				continue
			}
			go func(i int, p NamedProbe) {
				probeCtx := ctx
				if p.Timeout > 0 {
					var cancel context.CancelFunc
					probeCtx, cancel = context.WithTimeout(ctx, p.Timeout)
					defer cancel()
				}
				started := time.Now()
				lines, err := p.Probe.Query(probeCtx, p.Query, p.Limit)
				res := domain.ExternalProbeResult{Probe: p.Name, Query: p.Query, Start: started, End: time.Now()}
				if err != nil {
					res.Err = err.Error()
				} else {
					// Backend lines are untrusted free text that bypassed
					// the collector allowlist, so redact secrets and PII.
					res.Lines = evidence.RedactLines(lines)
				}
				if progress != nil {
					select {
					case progress <- res:
					default:
					}
				}
				ch <- outcome{index: i, probe: res}
			}(i, p)
		}
	}
	result := run(ctx, b, r, advisor, maxSteps, true, true)
	if ch != nil {
		collected := make(map[int]domain.ExternalProbeResult, active)
	collectLoop:
		for len(collected) < active {
			select {
			case out := <-ch:
				collected[out.index] = out.probe
			case <-ctx.Done():
				// Unfinished probes are dropped. ch is buffered to
				// active, so their goroutines can still send and exit.
				break collectLoop
			}
		}
		for i := range probes {
			if res, ok := collected[i]; ok {
				result.ExternalProbes = append(result.ExternalProbes, res)
			}
		}
		if len(result.ExternalProbes) > 0 {
			result.Hypotheses = evaluator.AttachExternalProbes(result.Hypotheses, result.ExternalProbes)
			// Trace correlation can change Confidence, so re-rank.
			result.Hypotheses = evaluator.CorrelateByTraceID(result.Hypotheses, result.ExternalProbes)
			result.Hypotheses = evaluator.Rank(result.Hypotheses)
			// Connectivity-path hops are diagnosed separately from
			// Hypotheses; nil when no hop was configured.
			result.ConnectivityPathDiagnosis = evaluator.CorrelateConnectivityPath(result.ExternalProbes)
		}
	}
	return result, nil
}

func run(ctx context.Context, b domain.Bundle, r domain.Report, advisor Advisor, maxSteps int, typed, adaptive bool) Result {
	result := Result{Mode: "off", Selection: "A", DecisionSource: "deterministic", Steps: []Step{}, StopReason: "snapshot-query-budget-exhausted"}
	a := Step{ID: "inspect-related-events", ReadOnly: true, Question: "Inspect observed events related to affected resource UIDs.", EvidenceRefs: []string{}, Status: "no-matching-evidence"}
	c := Step{ID: "inspect-workload-status", ReadOnly: true, Question: "Inspect current workload and container states.", EvidenceRefs: []string{}, Status: "no-matching-evidence"}
	t := Step{ID: runbook.Topology, ReadOnly: true, Question: "Inspect topologically related resources (owning controller, scheduling node, selecting services).", EvidenceRefs: []string{}, Status: "no-matching-evidence"}
	// A Procedure may name any two of the three ops, but each op's label is
	// fixed (Events "A", Status "B", Topology "C") regardless of order.
	stepByID := map[string]Step{runbook.Events: a, runbook.Status: c, runbook.Topology: t}
	opLabel := map[string]string{runbook.Events: "A", runbook.Status: "B", runbook.Topology: "C"}
	// Default when no Procedure applies: Events/Status, with Topology as
	// the adaptive-only third candidate.
	pairOps := [2]string{runbook.Events, runbook.Status}
	thirdOp := runbook.Topology
	if len(r.Findings) == 0 {
		result.StopReason = "no-findings-in-available-evidence"
		return result
	}
	if ctx.Err() != nil {
		result.StopReason = "cancelled"
		return result
	}
	if typed {
		facts := runbook.Facts{HasRelatedEvents: hasRelatedEvents(b, r.Findings[0].Resource.Key())}
		procedure, variant, ok := runbook.SelectVariant(r.Findings[0].Analyzer, facts)
		if !ok && adaptive {
			// Approximate textual match, adaptive mode only. Disclosed via
			// RunbookMatchScore and RunbookMatchTrigger.
			if approx, trigger, score, found := runbook.LookupSimilar(r.Findings[0].Analyzer); found {
				procedure, variant, ok = approx, "", true
				result.RunbookMatchScore = score
				result.RunbookMatchTrigger = trigger
			}
		}
		result.MaxSteps = maxSteps
		if !ok {
			if !adaptive {
				result.StopReason = "no-matching-runbook"
				return result
			}
			// Events/Status/Topology are safe for any failure mode, so
			// adaptive mode runs them without a runbook instead of stopping
			// on a novel analyzer rule. Disclosed via RunbookGenericFallback.
			result.RunbookGenericFallback = true
		} else {
			result.RunbookID = procedure.ID
			result.RunbookVersion = procedure.Version
			result.RunbookVariant = variant
			pairOps = [2]string{procedure.Steps[0], procedure.Steps[1]}
			result.Selection = opLabel[procedure.Steps[0]]
			for _, id := range []string{runbook.Events, runbook.Status, runbook.Topology} {
				if id != pairOps[0] && id != pairOps[1] {
					thirdOp = id
				}
			}
		}
	}
	// Present the pair in canonical order (Events, Status, Topology);
	// result.Selection carries the preference.
	var pairSteps []Step
	var pairLabels []string
	for _, id := range []string{runbook.Events, runbook.Status, runbook.Topology} {
		if id == pairOps[0] || id == pairOps[1] {
			pairSteps = append(pairSteps, stepByID[id])
			pairLabels = append(pairLabels, opLabel[id])
		}
	}
	// Adaptive mode adds the third op, making it a three-way choice.
	labels := append([]string{}, pairLabels...)
	prompt := "Observed symptom class: " + r.Findings[0].Analyzer
	for i, s := range pairSteps {
		prompt += "\n" + pairLabels[i] + ": " + s.Question
	}
	if adaptive {
		labels = append(labels, opLabel[thirdOp])
		prompt += "\n" + opLabel[thirdOp] + ": " + stepByID[thirdOp].Question
	}
	prompt += "\nReply with exactly " + strings.Join(labels, ", ") + ", or ABSTAIN if genuinely uncertain."
	validChoice := func(choice string) bool {
		for _, l := range labels {
			if l == choice {
				return true
			}
		}
		return false
	}
	if advisor != nil {
		result.Mode = "choice"
		result.Calls = 1
		advisorCtx, advisorSpan := telemetry.Tracer().Start(ctx, "k8g.advisor.choose", trace.WithAttributes(
			telemetry.String("gen_ai.operation.name", "chat"),
			telemetry.String("gen_ai.provider.name", "local"),
			telemetry.Int("k8g.advisor.choice_count", len(labels)),
			telemetry.Int("k8g.advisor.base_prompt_bytes", len(prompt)),
		))
		usage := &telemetry.GenAIUsage{}
		choice, err := advisor.Choose(telemetry.WithGenAIUsage(advisorCtx, usage), prompt, labels)
		advisorSpan.SetAttributes(telemetry.Bool("k8g.advisor.failed", err != nil))
		advisorSpan.SetAttributes(usage.Attributes()...)
		advisorSpan.End()
		if err != nil {
			result.FallbackReason = "local-model-unavailable-or-invalid-output"
		} else if validChoice(choice) {
			result.Selection = choice
			result.DecisionSource = "local-model-advisory"
		} else if choice == "ABSTAIN" {
			// Distinct from unavailable or invalid output: the model
			// declined to guess. The deterministic Selection is kept.
			result.FallbackReason = "model-abstained"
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
	// prioritize moves the selected label's step to the front, keeping the
	// rest in order.
	prioritize := func(steps []Step, labels []string, selection string) []Step {
		idx := -1
		for i, l := range labels {
			if l == selection {
				idx = i
				break
			}
		}
		if idx <= 0 {
			return steps
		}
		ordered := make([]Step, 0, len(steps))
		ordered = append(ordered, steps[idx])
		for i, s := range steps {
			if i != idx {
				ordered = append(ordered, s)
			}
		}
		return ordered
	}
	candidates := prioritize(pairSteps, pairLabels, result.Selection)
	// neighbors is needed whenever Topology can run: always in adaptive
	// mode, and in bounded mode when the Procedure declares it. Otherwise
	// the nil map would make the Topology step find nothing.
	var neighbors map[string]bool
	if adaptive || pairOps[0] == runbook.Topology || pairOps[1] == runbook.Topology {
		neighbors = graph.Neighbors(r.Topology, r.Findings[0].Resource.Key())
	}
	if adaptive {
		// Add the third op and prioritize all three by Selection.
		candidates = prioritize(append(append([]Step{}, pairSteps...), stepByID[thirdOp]), append(append([]string{}, pairLabels...), opLabel[thirdOp]), result.Selection)
		// Reorder by estimated information gain over collected evidence.
		// All local probes have the same cost and risk, so gain is the only
		// differentiator; the stable sort keeps the runbook/model order on
		// ties.
		type scoredStep struct {
			step Step
			gain int
		}
		scored := make([]scoredStep, len(candidates))
		for i, s := range candidates {
			scored[i] = scoredStep{step: s, gain: informationGain(b, targets, neighbors, s.ID)}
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
			switch selected.ID {
			case runbook.Events:
				if o.Regarding != nil && targets[o.Regarding.Key()] {
					refs[e.ID] = true
				}
			case runbook.Topology:
				if neighbors[o.Ref.Key()] && o.Ref.Kind != "Event" {
					refs[e.ID] = true
				}
			default:
				if targets[o.Ref.Key()] && o.Ref.Kind != "Event" {
					refs[e.ID] = true
				}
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
	// "runbook-complete" means every candidate of this mode ran without an
	// early stop.
	if len(activeCandidates) == len(candidates) {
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
