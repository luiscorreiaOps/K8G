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

type Advisor interface {
	Choose(context.Context, string, []string) (string, error)
}
type Step = domain.InvestigationStep
type Result = domain.Investigation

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
// surface, without running it -- a cheap local count over already-
// collected evidence, used only by RunAdaptive to select and order its
// candidate probes: Events counts evidence REGARDING one of targets;
// Topology counts non-Event evidence about one of neighbors (resources
// topologically adjacent to the investigation's own target -- see
// internal/graph.Neighbors -- deliberately a DIFFERENT set from targets,
// so Topology never just re-counts what Status already would); every
// other probe (Status) counts non-Event evidence about one of targets.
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

// hasRelatedEvents reports whether b already has at least one Event
// observation regarding target -- the one fact
// runbook.PreconditionNoRelatedEvents checks, computed from evidence
// already collected, never a new query.
func hasRelatedEvents(b domain.Bundle, target string) bool {
	for _, e := range b.Evidence {
		if e.Observation.Regarding != nil && e.Observation.Regarding.Key() == target {
			return true
		}
	}
	return false
}

func Run(ctx context.Context, b domain.Bundle, r domain.Report, advisor Advisor) Result {
	return run(ctx, b, r, advisor, 1, false, false)
}

// maxBoundedSteps is the number of compiled candidate probes RunBounded's
// (non-adaptive) candidate list ever holds -- exactly the two steps any
// runbook.Procedure declares, any two of the three compiled Events/
// Status/Topology probes (see runbook package) -- so this is already the
// real, full budget for that mode, not an arbitrary round number.
const maxBoundedSteps = 2

// maxAdaptiveSteps is maxBoundedSteps plus the one additional compiled
// probe the adaptive family alone explores on top of the matched
// Procedure's own two -- whichever of Events/Status/Topology that
// Procedure did NOT declare (Topology, for every Procedure that sticks
// to the Events/Status default) -- see run's own "adaptive" branch
// below. Raising either bound further requires adding another compiled
// candidate probe, not just changing a number: a genuinely open-ended,
// dynamically-selected probe budget is separate, larger work (see
// internal/planner's own doc comment on adaptiveConfidenceStopThreshold).
const maxAdaptiveSteps = maxBoundedSteps + 1

// RunBounded executes at most maxBoundedSteps compiled snapshot queries
// with one optional model call.
func RunBounded(ctx context.Context, b domain.Bundle, r domain.Report, advisor Advisor, maxSteps int) (Result, error) {
	if maxSteps < 1 || maxSteps > maxBoundedSteps {
		return Result{}, fmt.Errorf("max-steps must be between 1 and %d", maxBoundedSteps)
	}
	return run(ctx, b, r, advisor, maxSteps, true, false), nil
}

// adaptiveConfidenceStopThreshold is the one new decision RunAdaptive adds
// on top of RunBounded: after EACH step (not just once at the end), it
// re-evaluates and ranks hypotheses from the evidence gathered so far, and
// stops without spending the remaining step budget once the single
// leading hypothesis is this confident (see evaluator.confidence) -- a
// real, if modest, "replan on new evidence" loop, scoped to this
// package's compiled candidate probes (Events/Status, plus Topology --
// see runbook.Topology) rather than an open-ended probe search.
// Deliberately the exact same bar evaluator.Rank itself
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
	return RunAdaptiveWithProbes(ctx, b, r, advisor, maxSteps, nil, nil)
}

// ExternalProbe is a REAL, network-backed probe RunAdaptiveWithProbes can
// run as a genuine concurrent worker alongside its existing sequential,
// purely-local snapshot-probe loop -- e.g. internal/observability/loki,
// prometheus or tempo clients, each wrapped by its own caller (this
// package has no dependency on any specific observability backend or its
// query language). query is already a complete, ready-to-run query
// string; building one from a target Resource is this package's
// caller's job, not this package's.
type ExternalProbe interface {
	Query(ctx context.Context, query string, limit int) ([]string, error)
}

// NamedProbe pairs one ExternalProbe with the name it will be reported
// under (domain.ExternalProbeResult.Probe, e.g. "logs", "metrics",
// "traces") and the ready-to-run query/limit to run it with.
type NamedProbe struct {
	Name  string
	Probe ExternalProbe
	Query string
	Limit int
	// Timeout, when non-zero, bounds THIS probe's own Query call with its
	// own context.WithTimeout derived from RunAdaptiveWithProbes's ctx --
	// a genuine per-probe budget, distinct from (and never longer than)
	// the shared ctx deadline every probe already honors. Zero means this
	// probe is bounded only by the shared ctx, exactly as before this
	// field existed. There is deliberately no cost/risk score here: every
	// candidate probe's own backend call is opaque to this package (a
	// Loki range query and a Prometheus instant query have no common,
	// non-invented cost unit), so Timeout -- an explicit budget the
	// CALLER actually knows, e.g. "this log backend is flaky, cut it off
	// at 3s" -- is the one real, non-guessed differentiator available
	// today; the local snapshot probes have no such field because their
	// cost is genuinely identical and fixed (see informationGain).
	Timeout time.Duration
}

// RunAdaptiveWithProbes is RunAdaptive plus any number of real concurrent
// workers: every entry of probes with a non-nil Probe and non-empty Query
// is started in its OWN goroutine IMMEDIATELY, all sharing this call's own
// ctx deadline as their budget too ("orçamento compartilhado"), further
// bounded by that probe's own Timeout when it sets one -- they run
// alongside, never blocking, the existing sequential snapshot-probe
// replanning loop (which stays completely synchronous and local, exactly
// as before), and their results (whichever goroutines finished before ctx
// expires) are folded in as ExternalProbes only at the very end, never in
// the middle of the already-tested early-stop decision. A backend that is
// down, unreachable, too slow (ctx expires first) or over its own Timeout
// never fails the investigation itself -- its probe is simply absent from
// ExternalProbes (or present with Err set, if the goroutine did finish,
// just with an error) and every other result field, including every
// OTHER probe's own outcome, is completely unaffected.
//
// progress, when non-nil, receives each ExternalProbeResult the instant
// that probe's own goroutine finishes -- a real "evento de progresso" a
// caller can observe before the whole investigation returns, rather than
// only ever seeing the final folded-in Result. The send is always
// non-blocking (select/default): exactly like the internal completion
// channel this function already used before progress existed, a slow or
// absent reader can never stall a probe's own goroutine or this
// function's return. A caller that wants every event delivered should
// buffer progress to at least len(probes); this function never closes
// progress (the caller provided it, so the caller decides whether/when to
// close it) and a probe goroutine still running past this function's own
// return (see the ctx-expires-first path below) may still send to it
// afterwards, same as it may still send to the internal channel -- never
// a panic, since neither channel is ever closed from here.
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
					// External probe lines are untrusted free text from
					// whatever backend answered (an application's own log
					// lines, say) -- never collected/allowlisted the way
					// every other evidence field is, so a real secret/PII
					// redaction pass runs here before they ever leave this
					// package.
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
				// Any still-running probes simply didn't finish in time
				// (or ctx was cancelled); the investigation itself is
				// already complete via the fully synchronous path above,
				// which was never blocked waiting on these goroutines.
				// They will still finish and send on ch (buffered to
				// `active`) -- nothing leaks, the remaining values are
				// just never read.
				break collectLoop
			}
		}
		for i := range probes {
			if res, ok := collected[i]; ok {
				result.ExternalProbes = append(result.ExternalProbes, res)
			}
		}
		// Incorporates whatever probes actually finished into the
		// evaluator's own Hypotheses (see evaluator.AttachExternalProbes)
		// instead of leaving ExternalProbes a dead end only the Report
		// ever sees -- still never blocks: this only runs over probes
		// already collected above, never waits on anything new.
		if len(result.ExternalProbes) > 0 {
			result.Hypotheses = evaluator.AttachExternalProbes(result.Hypotheses, result.ExternalProbes)
			// CorrelateByTraceID's signal is strong enough to actually move
			// Confidence (unlike AttachExternalProbes's plain disclosure
			// above), so re-rank afterwards -- run() already ranked once
			// before any external probe had a chance to finish; this is the
			// one and only re-rank, over the final Hypotheses this Result
			// will ever report.
			result.Hypotheses = evaluator.CorrelateByTraceID(result.Hypotheses, result.ExternalProbes)
			result.Hypotheses = evaluator.Rank(result.Hypotheses)
			// A --probe-connectivity-path run's hops are a disjoint
			// concern from Hypotheses entirely (an end-to-end path
			// diagnosis, not a per-resource correlation), so this never
			// touches Hypotheses/Confidence/Role above -- nil when no
			// hop was actually configured.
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
	// stepByID/opLabel let a matched Procedure name ANY two of these
	// three compiled ops as its own Steps (see runbook.Topology's own doc
	// comment) while keeping each op's reported label fixed to its
	// identity -- Events is always "A", Status always "B", Topology
	// always "C" -- regardless of the order a Procedure declares them in.
	// Every existing caller/test asserting a specific Selection letter for
	// the Events/Status-only Procedures every builtin used before this
	// stays completely unaffected.
	stepByID := map[string]Step{runbook.Events: a, runbook.Status: c, runbook.Topology: t}
	opLabel := map[string]string{runbook.Events: "A", runbook.Status: "B", runbook.Topology: "C"}
	// pairOps/thirdOp default to the pre-existing, fixed Events/Status
	// pair (with Topology as the adaptive-only extra) for every case that
	// never consults a Procedure at all: Run's untyped mode, and typed
	// mode with no matching runbook.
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
			// Local, real "RAG local com busca textual" fallback (see
			// runbook.LookupSimilar's own doc comment): only in adaptive
			// mode, and only ever disclosed, never silent -- a caller can
			// always tell an approximate match from an exact one via
			// RunbookMatchScore/RunbookMatchTrigger.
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
			// Adaptive mode never depends on a matching trigger at all,
			// exact or approximate: Events/Status/Topology are universal,
			// runbook-independent reads, always safe to run regardless of
			// which failure mode this is. Fall through to them with no
			// runbook identity at all (RunbookID/Version/Variant stay
			// empty, same disclosed "no runbook governed this" already
			// meaningful via their own omitempty) rather than stopping
			// with zero evidence collected just because this analyzer rule
			// is genuinely novel. Disclosed, never silent, via
			// RunbookGenericFallback.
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
	// pairSteps/pairLabels present the matched Procedure's own two
	// candidates (or the Events/Status default when none matched) in a
	// fixed canonical order (Events, Status, Topology) regardless of how
	// the Procedure itself declared them -- result.Selection (set above)
	// is what actually prefers one over the other; this reproduces
	// exactly the "A: events, B: status" presentation this package always
	// used, for whichever two ops are actually in play.
	var pairSteps []Step
	var pairLabels []string
	for _, id := range []string{runbook.Events, runbook.Status, runbook.Topology} {
		if id == pairOps[0] || id == pairOps[1] {
			pairSteps = append(pairSteps, stepByID[id])
			pairLabels = append(pairLabels, opLabel[id])
		}
	}
	// labels/prompt grow from a plain two-way decision to a three-way one
	// the moment a genuine third candidate (whichever compiled op the
	// matched Procedure did NOT declare, adaptive-only -- see below)
	// exists to ask about at all: Choose never hardcodes "two", so this
	// is the one place that decides how many real candidates there are
	// to put in front of the model.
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
			// A real, honestly-disclosed third outcome, distinct from both
			// "unavailable" (a network/transport failure) and "invalid"
			// (a response this package could not even parse) -- the model
			// was reachable and understood the question, and chose not to
			// guess. The deterministic default Selection computed above is
			// used unchanged, same as every other fallback path.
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
	// prioritize rotates the model/runbook-chosen label to the front,
	// keeping the rest in their original relative order -- the same
	// "swap A and B" this package always did, generalized to however
	// many labels/candidates are actually in play.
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
	// neighbors is computed whenever Topology is actually in play: always
	// in adaptive mode (it always explores whichever op the Procedure did
	// not declare, Topology by default), and also in typed/non-adaptive
	// mode whenever the matched Procedure declared Topology as one of its
	// own two Steps -- without this, a Procedure's own Topology step
	// would silently find zero evidence under RunBounded (nil map reads
	// as empty), even though the exact same step works under RunAdaptive.
	var neighbors map[string]bool
	if adaptive || pairOps[0] == runbook.Topology || pairOps[1] == runbook.Topology {
		neighbors = graph.Neighbors(r.Topology, r.Findings[0].Resource.Key())
	}
	if adaptive {
		// A genuine extra candidate beyond the matched Procedure's own two
		// (see runbook.Topology's own doc comment) -- RunAdaptive alone
		// explores it, so RunBounded/Run's existing, fixed two-candidate
		// behavior is completely unaffected. Now that the model/runbook
		// decision itself is already aware of this third label (see
		// labels above), it is prioritized alongside the Procedure's own
		// pair rather than only ever being appended after a fixed order.
		candidates = prioritize(append(append([]Step{}, pairSteps...), stepByID[thirdOp]), append(append([]string{}, pairLabels...), opLabel[thirdOp]), result.Selection)
		// Probe selection by (estimated) information gain: reorder the
		// runbook/model-chosen candidates by how much NEW evidence each
		// probe would actually surface, computed from the evidence
		// already collected (no extra cluster calls). Cost and risk are
		// identical for all of this package's candidate probes (all a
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
	// "runbook-complete" means every compiled candidate this mode offers
	// was run without an early stop -- maxSteps==2 for RunBounded (its
	// candidates list only ever holds 2) or maxSteps==3 for the adaptive
	// family (3, once Topology is appended above), never a literal "2"
	// that would silently stay true even once adaptive mode's budget was
	// raised to include its third compiled candidate.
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
