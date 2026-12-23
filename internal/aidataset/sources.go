package aidataset

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/analyzers"
	collector "github.com/luiscorreiaOps/K8G/internal/collect/kubernetes"
	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/evaluator"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
	"github.com/luiscorreiaOps/K8G/internal/graph"
	"github.com/luiscorreiaOps/K8G/internal/incidentstore"
	"github.com/luiscorreiaOps/K8G/internal/knowledge"
	"github.com/luiscorreiaOps/K8G/internal/monitor"
	"github.com/luiscorreiaOps/K8G/internal/planner"
	"github.com/luiscorreiaOps/K8G/internal/runbook"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

const (
	maxScenarioObjects  = 10000
	maxFindingsPerScene = 512
	historyReadTimeout  = 30 * time.Second
)

// scenarioTime is the collection time assigned to scenario object lists,
// the same fixed instant the analyzer fixtures use, so event freshness is
// reproducible.
var scenarioTime = time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)

// chooseExample turns a planner Choice and its answer into an example.
func chooseExample(source, basis string, choice planner.Choice, expected string, dropped *Dropped) (Example, bool) {
	labels := choice.Case.Labels()
	return newExample(TaskChoose, source, basis, choice.Case.Rule, knowledge.ChooseSystemPrompt(labels), choice.Prompt, expected, labels, nil, dropped)
}

// fromScenario replays one scenario file: a bundle (as written by
// 'k8g export') or a JSON list of Kubernetes objects normalized the way the
// collector does. Each finding becomes the primary finding of a bounded and
// an adaptive Choose case.
func fromScenario(path string, dropped *Dropped) ([]Example, error) {
	b, err := loadScenario(path)
	if err != nil {
		return nil, err
	}
	r := analyzers.Analyze(b)
	var out []Example
	for i, f := range r.Findings {
		if i == maxFindingsPerScene {
			dropped.ScenarioFindingsCap += len(r.Findings) - i
			break
		}
		scoped := r
		scoped.Findings = []domain.Finding{f}
		for _, other := range r.Findings {
			if other.ID != f.ID && other.Resource.Key() == f.Resource.Key() {
				scoped.Findings = append(scoped.Findings, other)
			}
		}
		for _, adaptive := range []bool{false, true} {
			choice, ok := planner.BuildChoice(b, scoped, adaptive)
			if !ok {
				continue
			}
			// BuildChoice may promote another finding on the resource (a
			// same-severity one with a runbook) and the prompt then names
			// that finding's rule, so the label is computed from the
			// report the prompt was built for.
			expected, basis := replayLabel(b, choice)
			if ex, ok := chooseExample(SourceReplay, basis, choice, expected, dropped); ok {
				out = append(out, ex)
			}
		}
	}
	return out, nil
}

// replayLabel scores each offered query in isolation with the evaluator:
// the query whose evidence alone gives the strongest supported hypothesis
// is the answer. When no query yields a supported hypothesis, or two tie,
// the knowledge pack decides. It scores choice.Report, the report the
// prompt was built for.
func replayLabel(b domain.Bundle, choice planner.Choice) (string, string) {
	// Only hypotheses about the primary finding count: the prompt names
	// its rule, not the other findings on the same resource.
	r := choice.Report
	primary := r
	primary.Findings = r.Findings[:1]
	best, bestScore, tie := "", 0.0, false
	for _, o := range choice.Case.Options {
		step := domain.InvestigationStep{ID: choice.Steps[o.Label], ReadOnly: true, EvidenceRefs: planner.StepEvidence(b, r, choice.Steps[o.Label])}
		hyps, _ := evaluator.Evaluate(b, primary, []domain.InvestigationStep{step})
		score := 0.0
		for _, h := range evaluator.Rank(hyps) {
			if (h.State == "supporting-event-observed" || h.State == "independently-confirmed") && h.Confidence > score {
				score = h.Confidence
			}
		}
		switch {
		case score > bestScore:
			best, bestScore, tie = o.Label, score, false
		case score == bestScore && score > 0:
			tie = true
		}
	}
	if best != "" && !tie {
		return best, BasisEvaluator
	}
	return packLabel(choice.Case)
}

func packLabel(c knowledge.ChooseCase) (string, string) {
	if d := knowledge.Decide(c); d != knowledge.Abstain {
		return d, BasisKnowledgePack
	}
	return knowledge.Abstain, BasisNoDiscrimination
}

func loadScenario(path string) (domain.Bundle, error) {
	f, err := os.Open(path)
	if err != nil {
		return domain.Bundle{}, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, evidence.MaxBundleBytes+1))
	if err != nil {
		return domain.Bundle{}, err
	}
	if len(raw) > evidence.MaxBundleBytes {
		return domain.Bundle{}, errors.New("scenario exceeds the bundle size limit")
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return domain.Bundle{}, errors.New("empty scenario")
	}
	if trimmed[0] == '{' {
		return evidence.Decode(bytes.NewReader(trimmed))
	}
	var objects []json.RawMessage
	if err := json.Unmarshal(trimmed, &objects); err != nil {
		return domain.Bundle{}, errors.New("scenario is neither a bundle nor a JSON list of Kubernetes objects")
	}
	if len(objects) == 0 || len(objects) > maxScenarioObjects {
		return domain.Bundle{}, fmt.Errorf("scenario must hold 1 to %d objects", maxScenarioObjects)
	}
	b := domain.Bundle{SchemaVersion: domain.Version, Cluster: "scenario-cluster", ClusterIdentity: "synthetic", CollectedAt: scenarioTime}
	for _, o := range objects {
		var u unstructured.Unstructured
		if err := u.UnmarshalJSON(o); err != nil {
			return domain.Bundle{}, errors.New("scenario object is not a Kubernetes object")
		}
		if b.Namespace == "" && u.GetNamespace() != "" {
			b.Namespace = u.GetNamespace()
		}
		b.Evidence = append(b.Evidence, evidence.New(collector.Normalize(u, b.Cluster), scenarioTime))
	}
	if b.Namespace == "" {
		b.Namespace = "default"
	}
	for _, r := range collector.Resources {
		b.Coverage = append(b.Coverage, domain.Coverage{Resource: r.String(), Namespace: b.Namespace, Status: "complete", Pages: 1})
	}
	return b, nil
}

// syntheticCase builds a minimal bundle whose target Pod has exactly the
// given numbers of matching observations per query, so planner.BuildChoice
// produces the same prompt it would for a real snapshot with those counts.
// A positive topology count needs a target observation to carry the owner
// edge, so status is raised to 1 in that case.
func syntheticCase(rule string, events, status, topology int) (domain.Bundle, domain.Report) {
	if topology > 0 && status == 0 {
		status = 1
	}
	pod := domain.ResourceRef{Cluster: "synthetic", APIVersion: "v1", Kind: "Pod", Namespace: "synthetic", Name: "target", UID: "target"}
	rs := domain.ResourceRef{Cluster: "synthetic", APIVersion: "apps/v1", Kind: "ReplicaSet", Namespace: "synthetic", Name: "owner", UID: "owner"}
	b := domain.Bundle{SchemaVersion: domain.Version, Cluster: "synthetic", ClusterIdentity: "synthetic", Namespace: "synthetic", CollectedAt: scenarioTime}
	add := func(kind string, i int, o domain.Observation) {
		b.Evidence = append(b.Evidence, domain.Evidence{ID: domain.Hash([]any{"synthetic", kind, i}), Observation: o})
	}
	for i := 0; i < status; i++ {
		o := domain.Observation{Ref: pod}
		if topology > 0 {
			o.Owners = []domain.ResourceRef{rs}
		}
		add("status", i, o)
	}
	for i := 0; i < events; i++ {
		target := pod
		add("event", i, domain.Observation{Ref: domain.ResourceRef{Cluster: "synthetic", APIVersion: "v1", Kind: "Event", Namespace: "synthetic", Name: fmt.Sprintf("event-%d", i), UID: fmt.Sprintf("event-%d", i)}, Regarding: &target})
	}
	for i := 0; i < topology; i++ {
		add("topology", i, domain.Observation{Ref: rs})
	}
	r := domain.Report{Findings: []domain.Finding{{Analyzer: rule, Resource: pod}}, Topology: graph.Build(b)}
	return b, r
}

// novelRules have no knowledge pack entry and share no token with a runbook
// trigger; they teach that a model without reference notes abstains.
var novelRules = []string{"custom.app-alert", "external.synthetic-check", "vendor.license-expiry"}

// syntheticCounts are the per-query observation counts combined for every
// rule: zero (nothing to inspect), one and several.
var syntheticCounts = []int{0, 1, 4}

// synthetic derives Choose examples from the knowledge pack for every
// finding rule over a grid of observation counts, in bounded and adaptive
// mode, labeled by knowledge.Decide; and Explain examples for anomaly rules
// from findings produced by the real monitor classifier.
func synthetic() []Example {
	var dropped Dropped
	p, err := knowledge.Default()
	if err != nil {
		return nil
	}
	var rules []string
	for _, e := range p.Entries {
		if len(e.Queries) > 0 {
			rules = append(rules, e.Rule)
		}
	}
	rules = append(rules, novelRules...)
	var out []Example
	for _, rule := range rules {
		for _, ev := range syntheticCounts {
			for _, st := range syntheticCounts {
				for _, tp := range syntheticCounts {
					if tp > 0 && st == 0 {
						continue
					}
					b, r := syntheticCase(rule, ev, st, tp)
					for _, adaptive := range []bool{false, true} {
						choice, ok := planner.BuildChoice(b, r, adaptive)
						if !ok {
							continue
						}
						expected, basis := packLabel(choice.Case)
						if ex, ok := chooseExample(SourceSynthetic, basis, choice, expected, &dropped); ok {
							out = append(out, ex)
						}
					}
				}
			}
		}
	}
	return append(out, syntheticExplain(&dropped)...)
}

// anomalyScenario is a steady Pod that spikes in the last sample. The
// baseline is long enough for both the restart detector and the
// multivariate forest (one 30-sample reference window) to warm up.
type anomalyScenario struct {
	namespace, name   string
	baseline, spike   int32
	oomLast, notReady bool
}

const anomalyBaselineSamples = 32

var anomalyScenarios = []anomalyScenario{
	{"shop", "checkout-7d9f", 0, 9, false, false},
	{"shop", "cart-5c2a", 1, 14, true, false},
	{"payments", "ledger-0", 0, 6, false, true},
	{"payments", "gateway-84bd", 2, 25, true, true},
	{"search", "indexer-1", 0, 3, false, false},
	{"search", "query-6f7c", 1, 12, false, true},
	{"platform", "ingest-2", 0, 40, true, false},
	{"platform", "scheduler-9a1e", 3, 18, false, false},
	{"data", "etl-worker-3", 0, 7, true, true},
	{"data", "stream-5b8d", 2, 9, false, false},
	{"identity", "auth-6c4f", 0, 15, false, true},
	{"identity", "session-0", 1, 5, true, false},
	{"edge", "proxy-3e2a", 0, 22, false, false},
	{"edge", "ratelimit-1", 4, 30, true, true},
	{"ops", "backup-28f1", 0, 4, true, false},
	{"ops", "reporter-0", 1, 11, false, true},
}

// syntheticExplain runs each scenario through monitor.Classifier, the code
// that produces anomaly findings at runtime, and turns every finding into
// an Explain example whose target is the pack's reference note. The
// reference (the entry's checks) is not in the prompt (see
// knowledge.ExplainPrimer), and the recorded keywords are those absent from
// the prompt; an example whose reference mentions none of them is skipped
// because no answer could be scored as relevant without echoing the prompt.
func syntheticExplain(dropped *Dropped) []Example {
	var out []Example
	for _, sc := range anomalyScenarios {
		c := monitor.NewClassifier(nil, nil)
		for i := 0; i <= anomalyBaselineSamples; i++ {
			last := i == anomalyBaselineSamples
			ctr := domain.Container{Name: "app", Restarts: sc.baseline, Ready: "True"}
			if last {
				ctr.Restarts = sc.spike
				if sc.oomLast {
					ctr.PreviousTermination = "OOMKilled"
				}
				if sc.notReady {
					ctr.Ready = "False"
				}
			}
			pod := domain.ResourceRef{Cluster: "synthetic", APIVersion: "v1", Kind: "Pod", Namespace: sc.namespace, Name: sc.name, UID: sc.name}
			b := domain.Bundle{SchemaVersion: domain.Version, Cluster: "synthetic", Namespace: sc.namespace, CollectedAt: scenarioTime.Add(time.Duration(i) * time.Minute), Evidence: []domain.Evidence{{ID: domain.Hash([]any{sc.name, i}), Observation: domain.Observation{Ref: pod, Phase: "Running", Containers: []domain.Container{ctr}}}}}
			report := domain.Report{Status: "complete"}
			findings, _, _ := c.Classify(&report, b)
			if !last {
				continue
			}
			sort.Slice(findings, func(i, j int) bool { return findings[i].ID < findings[j].ID })
			for _, f := range findings {
				e, ok := knowledge.Lookup(f.Analyzer)
				if !ok {
					continue
				}
				ex, ok := newExample(TaskExplain, SourceSynthetic, BasisKnowledgePack, f.Analyzer, knowledge.ExplainSystemPrompt(), knowledge.ExplainPrompt(f), knowledge.ExplainReference(f.Analyzer), nil, nil, dropped)
				if !ok {
					continue
				}
				// Only keywords the prompt does not already contain are
				// recorded for scoring, and the reference must mention one
				// of them, so neither training nor evaluation rewards
				// echoing the prompt.
				ex.Metadata.Keywords = knowledge.UnpromptedKeywords(ex.Messages[1].Content, e.Keywords)
				if !mentionsAny(ex.Metadata.Expected, ex.Metadata.Keywords) {
					continue
				}
				out = append(out, ex)
			}
		}
	}
	return out
}

// fromHistory reads stored investigations. A record becomes an example
// only when everything the prompt depends on can be reconstructed and the
// outcome names one useful query:
//   - an exact runbook match (no approximate or generic fallback), whose
//     single trigger, or the stored incident's single matching rule, gives
//     the symptom class;
//   - every offered query ran ("runbook-complete"), so all observation
//     counts are known, and rebuilding the case selects the same runbook
//     and variant;
//   - supported hypotheses whose evidence came mostly from one step.
func fromHistory(path string, limit int, dropped *Dropped) ([]Example, error) {
	if _, err := os.Stat(path); err != nil {
		return nil, fmt.Errorf("incidents database: %w", err)
	}
	store, err := incidentstore.Open(path)
	if err != nil {
		return nil, fmt.Errorf("cannot open incidents database: %w", err)
	}
	defer store.Close()
	ctx, cancel := context.WithTimeout(context.Background(), historyReadTimeout)
	defer cancel()
	records, undecodable, err := store.RecentInvestigations(ctx, limit)
	if err != nil {
		return nil, fmt.Errorf("cannot read investigation history: %w", err)
	}
	dropped.HistoryUndecodable += undecodable
	var out []Example
	for _, rec := range records {
		ex, ok := historyExample(ctx, store, rec, dropped)
		if !ok {
			dropped.HistoryUntrusted++
			continue
		}
		out = append(out, ex)
	}
	return out, nil
}

func historyExample(ctx context.Context, store *incidentstore.Store, rec incidentstore.InvestigationRecord, dropped *Dropped) (Example, bool) {
	inv := rec.Investigation
	if inv.RunbookID == "" || inv.RunbookMatchTrigger != "" || inv.RunbookGenericFallback || inv.StopReason != "runbook-complete" {
		return Example{}, false
	}
	proc, ok := runbook.ByID(inv.RunbookID)
	if !ok {
		return Example{}, false
	}
	rule := ""
	if len(proc.Triggers) == 1 {
		rule = proc.Triggers[0]
	} else if incident, err := store.Get(ctx, rec.IncidentID); err == nil {
		for _, r := range incident.Incident.Rules {
			for _, t := range proc.Triggers {
				if r == t {
					if rule != "" && rule != r {
						return Example{}, false
					}
					rule = r
				}
			}
		}
	}
	if !validRule(rule) {
		return Example{}, false
	}
	adaptive := inv.BlastRadius != nil
	observations := map[string]int{}
	for _, s := range inv.Steps {
		if _, seen := observations[s.ID]; seen || knowledge.QueryForOperation(s.ID) == "" {
			return Example{}, false
		}
		observations[s.ID] = len(s.EvidenceRefs)
	}
	want := 2
	if adaptive {
		want = 3
	}
	if len(observations) != want {
		return Example{}, false
	}
	b, r := syntheticCase(rule, observations[runbook.Events], observations[runbook.Status], observations[runbook.Topology])
	choice, ok := planner.BuildChoice(b, r, adaptive)
	if !ok || choice.RunbookID != inv.RunbookID || choice.RunbookVariant != inv.RunbookVariant || len(choice.Case.Options) != want {
		return Example{}, false
	}
	for _, o := range choice.Case.Options {
		if n, ran := observations[choice.Steps[o.Label]]; !ran || n != o.Observations {
			return Example{}, false
		}
	}
	label, ok := outcomeLabel(inv, choice)
	if !ok {
		return Example{}, false
	}
	return chooseExample(SourceHistory, BasisInvestigationOutcome, choice, label, dropped)
}

// outcomeLabel returns the label of the step that contributed the most
// evidence to supported hypotheses, if exactly one did.
func outcomeLabel(inv domain.Investigation, choice planner.Choice) (string, bool) {
	supporting := map[string]bool{}
	for _, h := range inv.Hypotheses {
		if h.State != "supporting-event-observed" && h.State != "independently-confirmed" {
			continue
		}
		for _, ref := range append(append([]string{}, h.EvidenceRefs...), h.ConfirmingEvidenceRefs...) {
			supporting[ref] = true
		}
	}
	bestOp, best, tie := "", 0, false
	for _, s := range inv.Steps {
		n := 0
		for _, ref := range s.EvidenceRefs {
			if supporting[ref] {
				n++
			}
		}
		switch {
		case n > best:
			bestOp, best, tie = s.ID, n, false
		case n == best && n > 0:
			tie = true
		}
	}
	if bestOp == "" || tie {
		return "", false
	}
	for label, op := range choice.Steps {
		if op == bestOp {
			return label, true
		}
	}
	return "", false
}

// mentionsAny reports whether text contains one of the lowercase keywords,
// case-insensitively, as internal/aieval scores Explain notes.
func mentionsAny(text string, keywords []string) bool {
	lower := strings.ToLower(text)
	for _, k := range keywords {
		if strings.Contains(lower, k) {
			return true
		}
	}
	return false
}
