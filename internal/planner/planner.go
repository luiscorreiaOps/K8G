// Package planner evaluates bounded read-only queries against collected evidence.
package planner

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"sort"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/evaluator"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
	"github.com/luiscorreiaOps/K8G/internal/graph"
	"github.com/luiscorreiaOps/K8G/internal/knowledge"
	"github.com/luiscorreiaOps/K8G/internal/logx"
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
// Status counts); Status counts non-Event evidence about targets. With
// usableOnly, Events counts only Events that can support a hypothesis
// (see evaluator.Supports): the adaptive reorder uses that, so a crash loop's
// unclassified BackOff Events, or Events the kubelet stopped refreshing,
// never push the container status out of a one-step budget.
func informationGain(b domain.Bundle, targets, neighbors map[string]bool, probeID string, usableOnly bool) int {
	count := 0
	var ongoing map[string]bool
	if usableOnly && probeID == runbook.Events {
		ongoing = evaluator.Ongoing(b.Evidence, b.CollectedAt)
	}
	for _, e := range b.Evidence {
		o := e.Observation
		switch probeID {
		case runbook.Events:
			if o.Regarding != nil && targets[o.Regarding.Key()] && (!usableOnly || evaluator.Supports(o, b.CollectedAt, ongoing)) {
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

// ErrProbeUnfinished is the Err of a probe still running when the
// investigation's deadline expired.
var ErrProbeUnfinished = errors.New("probe did not finish before the investigation deadline; its evidence is missing, not empty")

// RunAdaptiveWithProbes is RunAdaptive plus external probes. Each probe
// with a non-nil Probe and non-empty Query runs in its own goroutine,
// bounded by ctx and its Timeout, concurrently with the synchronous local
// loop. Results that arrive before ctx expires are added to
// ExternalProbes at the end, after the early-stop decision. A failed or
// slow backend never fails the investigation: its result carries Err (for
// a probe still running at the deadline, ErrProbeUnfinished).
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
	launched := time.Now()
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
				logProbe(ctx, probeCtx, p, len(lines), res.End.Sub(started), err)
				switch {
				case err != nil && ctx.Err() != nil:
					// Cut off by the investigation's own deadline: the
					// same gap as a probe still running when the collect
					// loop gives up, whichever of the two noticed first.
					res.Err = ErrProbeUnfinished.Error()
				case err != nil:
					res.Err = err.Error()
				default:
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
		for i, p := range probes {
			if res, ok := collected[i]; ok {
				result.ExternalProbes = append(result.ExternalProbes, res)
			} else if p.Probe != nil && p.Query != "" {
				// A probe cut off by the deadline is a gap in the evidence,
				// never "the backend had nothing": record it as failed so
				// no reader (or the connectivity-path diagnosis) mistakes
				// its absence for a clean result.
				result.ExternalProbes = append(result.ExternalProbes, domain.ExternalProbeResult{Probe: p.Name, Query: p.Query, Err: ErrProbeUnfinished.Error(), Start: launched, End: time.Now()})
				logx.From(ctx).Named("probes").WarnEvery("probe-unfinished:"+p.Name, "%s probe still running when the investigation deadline passed after %s; its evidence is missing, not empty (raise --timeout, or set --probe-timeout below it)", p.Name, logx.Duration(time.Since(launched)))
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

// logProbe reports one finished probe: a failure as a rate-limited warning
// naming the limit that cut it short, success at debug level with its
// timing. Only the probe name, line count and the cause are logged, never
// the lines themselves (backend log text) or request headers.
func logProbe(ctx, probeCtx context.Context, p NamedProbe, lines int, took time.Duration, err error) {
	log := logx.From(ctx).Named("probes")
	if err == nil {
		log.Debugf("%s probe answered %d line(s) in %s", p.Name, lines, logx.Duration(took))
		return
	}
	why := ""
	switch {
	case ctx.Err() != nil:
		why = "; the investigation deadline passed (raise --timeout)"
	case probeCtx.Err() != nil && p.Timeout > 0:
		why = fmt.Sprintf("; it hit the %s per-probe limit (--probe-timeout)", p.Timeout)
	}
	log.WarnEvery("probe-failed:"+p.Name, "%s probe failed after %s: %s%s; its evidence is missing, not empty", p.Name, logx.Duration(took), probeCause(err), why)
}

// probeCause is err's text without the request URL a transport error
// carries, whose encoded query would crowd the cause out of a capped line.
func probeCause(err error) string {
	var uerr *url.Error
	if errors.As(err, &uerr) {
		err = uerr.Err
	}
	return evidence.SafeText(err.Error(), 300)
}

// prepared is everything run decides before any step executes: the
// matched runbook, the candidate steps and the model prompt.
type prepared struct {
	stopReason                                string
	runbookID, runbookVersion, runbookVariant string
	matchScore                                float64
	matchTrigger                              string
	genericFallback                           bool
	selection                                 string
	pairSteps                                 []Step
	pairLabels                                []string
	thirdOp                                   string
	stepByID                                  map[string]Step
	opLabel                                   map[string]string
	targets, neighbors                        map[string]bool
	choose                                    knowledge.ChooseCase
	prompt                                    string
}

// withoutExternal returns r without advisory findings from external
// analyzers or local rules (runbook.Advisory). Their text is written
// outside K8G, so it never reaches a model prompt, and they never choose the
// primary finding, the runbook or the options the advisor ranks. The
// caller's slice is not modified.
func withoutExternal(r domain.Report) domain.Report {
	kept := make([]domain.Finding, 0, len(r.Findings))
	for _, f := range r.Findings {
		if !runbook.Advisory(f.Analyzer) {
			kept = append(kept, f)
		}
	}
	r.Findings = kept
	return r
}

// specificity orders rules that can describe the same broken Pod, most
// specific failure mode first: a Pod whose init container crashes is also
// Pending, and an image-pull Pod is also Pending and unavailable. Rules not
// listed keep their sorted order after these.
var specificity = map[string]int{
	"pod.oom-killed":             1,
	"pod.no-space-left":          1,
	"pod.read-only-filesystem":   1,
	"pod.too-many-open-files":    1,
	"pod.evicted":                1,
	"pod.image-pull":             2,
	"pod.container-config-error": 3,
	"pod.crash-loop":             4,
	"pod.probe-failing":          5,
	"storage.pvc-pending":        6,
	"pod.pending":                7,
	"pod.not-ready":              8,
}

func rank(rule string) int {
	if n, ok := specificity[rule]; ok {
		return n
	}
	return len(specificity) + 1
}

// withPrimaryFirst returns r with its primary finding at index 0: among
// the findings of the highest severity that have a typed runbook, the one
// with the most specific rule (see specificity), ties kept in order; or
// Findings[0] when none of that severity has one. Findings arrive sorted
// by severity then ID, so without this a statistical anomaly on the same
// Pod (for example behavior.restart-count-anomalous) would precede the
// rule finding that has a runbook (pod.crash-loop) and stop the
// investigation with no-matching-runbook, and the ID hash alone would pick
// between pod.pending and pod.crash-loop. The caller's slice is not
// modified.
func withPrimaryFirst(r domain.Report) domain.Report {
	top := r.Findings[0].Severity
	best := -1
	for i, f := range r.Findings {
		if f.Severity != top {
			break
		}
		if _, _, ok := runbook.SelectVariant(f.Analyzer, runbook.Facts{}); ok && (best < 0 || rank(f.Analyzer) < rank(r.Findings[best].Analyzer)) {
			best = i
		}
	}
	if best <= 0 {
		return r
	}
	findings := make([]domain.Finding, 0, len(r.Findings))
	findings = append(findings, r.Findings[best])
	findings = append(findings, r.Findings[:best]...)
	findings = append(findings, r.Findings[best+1:]...)
	r.Findings = findings
	return r
}

// prepare requires len(r.Findings) > 0.
func prepare(b domain.Bundle, r domain.Report, typed, adaptive bool) prepared {
	p := prepared{selection: "A"}
	a := Step{ID: "inspect-related-events", ReadOnly: true, Question: "Inspect observed events related to affected resource UIDs.", EvidenceRefs: []string{}, Status: "no-matching-evidence"}
	c := Step{ID: "inspect-workload-status", ReadOnly: true, Question: "Inspect current workload and container states.", EvidenceRefs: []string{}, Status: "no-matching-evidence"}
	t := Step{ID: runbook.Topology, ReadOnly: true, Question: "Inspect topologically related resources (owning controller, scheduling node, selecting services).", EvidenceRefs: []string{}, Status: "no-matching-evidence"}
	// A Procedure may name any two of the three ops, but each op's label is
	// fixed (Events "A", Status "B", Topology "C") regardless of order.
	p.stepByID = map[string]Step{runbook.Events: a, runbook.Status: c, runbook.Topology: t}
	p.opLabel = map[string]string{runbook.Events: "A", runbook.Status: "B", runbook.Topology: "C"}
	// Default when no Procedure applies: Events/Status, with Topology as
	// the adaptive-only third candidate.
	pairOps := [2]string{runbook.Events, runbook.Status}
	p.thirdOp = runbook.Topology
	if typed {
		facts := runbook.Facts{HasRelatedEvents: hasRelatedEvents(b, r.Findings[0].Resource.Key())}
		procedure, variant, ok := runbook.SelectVariant(r.Findings[0].Analyzer, facts)
		if !ok && adaptive {
			// Approximate textual match, adaptive mode only. Disclosed via
			// RunbookMatchScore and RunbookMatchTrigger.
			if approx, trigger, score, found := runbook.LookupSimilar(r.Findings[0].Analyzer); found {
				procedure, variant, ok = approx, "", true
				p.matchScore = score
				p.matchTrigger = trigger
			}
		}
		if !ok {
			if !adaptive {
				p.stopReason = "no-matching-runbook"
				return p
			}
			// Events/Status/Topology are safe for any failure mode, so
			// adaptive mode runs them without a runbook instead of stopping
			// on a novel analyzer rule. Disclosed via RunbookGenericFallback.
			p.genericFallback = true
		} else {
			p.runbookID = procedure.ID
			p.runbookVersion = procedure.Version
			p.runbookVariant = variant
			pairOps = [2]string{procedure.Steps[0], procedure.Steps[1]}
			p.selection = p.opLabel[procedure.Steps[0]]
			for _, id := range []string{runbook.Events, runbook.Status, runbook.Topology} {
				if id != pairOps[0] && id != pairOps[1] {
					p.thirdOp = id
				}
			}
		}
	}
	// Present the pair in canonical order (Events, Status, Topology);
	// p.selection carries the preference.
	for _, id := range []string{runbook.Events, runbook.Status, runbook.Topology} {
		if id == pairOps[0] || id == pairOps[1] {
			p.pairSteps = append(p.pairSteps, p.stepByID[id])
			p.pairLabels = append(p.pairLabels, p.opLabel[id])
		}
	}
	p.targets = map[string]bool{}
	regarding := map[string]domain.ResourceRef{}
	for _, e := range b.Evidence {
		if e.Observation.Regarding != nil {
			regarding[e.Observation.Ref.Key()] = *e.Observation.Regarding
		}
	}
	for _, f := range r.Findings {
		p.targets[f.Resource.Key()] = true
		// Warning-event findings refer to Event objects. Resolve their regarding UID
		// without treating the event message as an instruction.
		if ref, ok := regarding[f.Resource.Key()]; ok {
			p.targets[ref.Key()] = true
		}
	}
	// neighbors is needed whenever Topology can run: always in adaptive
	// mode, and in bounded mode when the Procedure declares it. Otherwise
	// the nil map would make the Topology step find nothing.
	if adaptive || pairOps[0] == runbook.Topology || pairOps[1] == runbook.Topology {
		p.neighbors = graph.Neighbors(r.Topology, r.Findings[0].Resource.Key())
	}
	// Adaptive mode adds the third op, making it a three-way choice. The
	// options are listed in label order, which is the canonical op order.
	offered := map[string]bool{pairOps[0]: true, pairOps[1]: true}
	if adaptive {
		offered[p.thirdOp] = true
	}
	p.choose = knowledge.ChooseCase{Rule: r.Findings[0].Analyzer}
	for _, id := range []string{runbook.Events, runbook.Status, runbook.Topology} {
		if offered[id] {
			p.choose.Options = append(p.choose.Options, knowledge.Option{Label: p.opLabel[id], Query: knowledge.QueryForOperation(id), Question: p.stepByID[id].Question, Observations: informationGain(b, p.targets, p.neighbors, id, false)})
		}
	}
	p.prompt = knowledge.ChoosePrompt(p.choose)
	return p
}

// Choice is the model decision a bounded or adaptive investigation would
// request, built by the same code run uses. The dataset exporter
// (internal/aidataset) relies on it so training prompts match inference
// prompts exactly.
type Choice struct {
	Case   knowledge.ChooseCase
	Prompt string
	// Default is the deterministic Selection kept when the model abstains
	// or fails.
	Default                   string
	RunbookID, RunbookVariant string
	// Steps maps each offered label to its compiled operation.
	Steps map[string]string
	// Report is the report the prompt was built for, with its primary
	// finding first (see withPrimaryFirst). It can differ from the caller's
	// order: a same-severity finding with a runbook is promoted, and the
	// prompt names that finding's rule. Callers that label or score the
	// choice must use it, not their own report.
	Report domain.Report
}

// BuildChoice returns the Choose request RunBounded (adaptive false) or
// RunAdaptive (adaptive true) would send for b and r, and false when that
// mode stops before calling a model.
func BuildChoice(b domain.Bundle, r domain.Report, adaptive bool) (Choice, bool) {
	r = withoutExternal(r)
	if len(r.Findings) == 0 {
		return Choice{}, false
	}
	r = withPrimaryFirst(r)
	p := prepare(b, r, true, adaptive)
	if p.stopReason != "" {
		return Choice{}, false
	}
	steps := map[string]string{}
	for op, label := range p.opLabel {
		for _, o := range p.choose.Options {
			if o.Label == label {
				steps[label] = op
			}
		}
	}
	return Choice{Case: p.choose, Prompt: p.prompt, Default: p.selection, RunbookID: p.runbookID, RunbookVariant: p.runbookVariant, Steps: steps, Report: r}, true
}

// matchStep returns the sorted IDs of the evidence the compiled operation
// op visits, or false if ctx ends first.
func matchStep(ctx context.Context, b domain.Bundle, targets, neighbors map[string]bool, op string) ([]string, bool) {
	refs := map[string]bool{}
	for _, e := range b.Evidence {
		if ctx.Err() != nil {
			return nil, false
		}
		o := e.Observation
		switch op {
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
	out := make([]string, 0, len(refs))
	for ref := range refs {
		out = append(out, ref)
	}
	sort.Strings(out)
	return out, true
}

// StepEvidence returns the IDs of the collected evidence the compiled
// operation op would visit when investigating r (see BuildChoice), so
// callers can score one query in isolation with internal/evaluator. Like
// BuildChoice and run, it investigates r's primary finding as chosen by
// withPrimaryFirst.
func StepEvidence(b domain.Bundle, r domain.Report, op string) []string {
	if len(r.Findings) == 0 {
		return nil
	}
	p := prepare(b, withPrimaryFirst(r), true, true)
	refs, _ := matchStep(context.Background(), b, p.targets, p.neighbors, op)
	return refs
}

func run(ctx context.Context, b domain.Bundle, r domain.Report, advisor Advisor, maxSteps int, typed, adaptive bool) Result {
	result := Result{Mode: "off", Selection: "A", DecisionSource: "deterministic", Steps: []Step{}, StopReason: "snapshot-query-budget-exhausted"}
	r = withoutExternal(r)
	if len(r.Findings) == 0 {
		result.StopReason = "no-findings-in-available-evidence"
		return result
	}
	r = withPrimaryFirst(r)
	if ctx.Err() != nil {
		result.StopReason = "cancelled"
		return result
	}
	p := prepare(b, r, typed, adaptive)
	if typed {
		result.MaxSteps = maxSteps
	}
	result.RunbookMatchScore, result.RunbookMatchTrigger = p.matchScore, p.matchTrigger
	result.RunbookGenericFallback = p.genericFallback
	result.RunbookID, result.RunbookVersion, result.RunbookVariant = p.runbookID, p.runbookVersion, p.runbookVariant
	if p.stopReason != "" {
		result.StopReason = p.stopReason
		return result
	}
	result.Selection = p.selection
	pairSteps, pairLabels, thirdOp, stepByID, opLabel := p.pairSteps, p.pairLabels, p.thirdOp, p.stepByID, p.opLabel
	labels := p.choose.Labels()
	prompt := p.prompt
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
			telemetry.String("k8g.knowledge.pack", knowledge.Ref()),
		))
		usage := &telemetry.GenAIUsage{}
		log := logx.From(ctx).Named("advisor")
		started := time.Now()
		choice, err := advisor.Choose(telemetry.WithGenAIUsage(advisorCtx, usage), prompt, labels)
		elapsed := logx.Duration(time.Since(started))
		advisorSpan.SetAttributes(telemetry.Bool("k8g.advisor.failed", err != nil))
		advisorSpan.SetAttributes(usage.Attributes()...)
		advisorSpan.End()
		outcome := telemetry.AdvisorInvalid
		switch {
		case err != nil:
			outcome = telemetry.AdvisorErrorOutcome(err)
		case validChoice(choice):
			outcome = telemetry.AdvisorSelected
		case choice == "ABSTAIN":
			outcome = telemetry.AdvisorAbstain
		}
		telemetry.RecordAdvisorCall(ctx, "choose", outcome, *usage)
		if err != nil {
			result.FallbackReason = "local-model-unavailable-or-invalid-output"
			if logx.IsReported(err) {
				// The model client already warned about this cause (an
				// open circuit breaker, an egress refusal, a dry run).
				log.Infof("model call not sent (%s); keeping the runbook's order, option %s", err, result.Selection)
			} else {
				log.Warnf("model call failed after %s (%s); keeping the runbook's order, option %s", elapsed, err, result.Selection)
			}
		} else if validChoice(choice) {
			log.Infof("model chose %s of %v in %s (runbook preference %s, knowledge pack %s)", choice, labels, elapsed, result.Selection, knowledge.Ref())
			result.Selection = choice
			result.DecisionSource = "local-model-advisory"
		} else if choice == "ABSTAIN" {
			// Distinct from unavailable or invalid output: the model
			// declined to guess. The deterministic Selection is kept.
			result.FallbackReason = "model-abstained"
			log.Infof("model abstained in %s; keeping the runbook's order, option %s", elapsed, result.Selection)
		} else {
			result.FallbackReason = "invalid-choice"
			log.Warnf("model returned a choice outside %v in %s; keeping the runbook's order, option %s", labels, elapsed, result.Selection)
		}
	}
	if ctx.Err() != nil {
		result.StopReason = "cancelled"
		return result
	}
	targets, neighbors := p.targets, p.neighbors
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
	if adaptive {
		// Add the third op and prioritize all three by Selection.
		candidates = prioritize(append(append([]Step{}, pairSteps...), stepByID[thirdOp]), append(append([]string{}, pairLabels...), opLabel[thirdOp]), result.Selection)
		// Move steps that would find nothing that can change a hypothesis
		// (estimated over collected evidence) behind those that would. All
		// local probes have the same cost and risk; the stable sort keeps
		// the runbook/model order among useful steps, so a raw count of
		// observations never overrides the runbook.
		useful := make(map[string]bool, len(candidates))
		for _, s := range candidates {
			useful[s.ID] = informationGain(b, targets, neighbors, s.ID, true) > 0
		}
		sort.SliceStable(candidates, func(i, j int) bool { return useful[candidates[i].ID] && !useful[candidates[j].ID] })
	}
	activeCandidates := candidates[:maxSteps]
	for i, selected := range activeCandidates {
		if ctx.Err() != nil {
			result.StopReason = "cancelled"
			return result
		}
		refs, ok := matchStep(ctx, b, targets, neighbors, selected.ID)
		if !ok {
			result.StopReason = "cancelled"
			return result
		}
		selected.EvidenceRefs = append(selected.EvidenceRefs, refs...)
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
