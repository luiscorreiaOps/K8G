package aidataset

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/analyzers"
	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/graph"
	"github.com/luiscorreiaOps/K8G/internal/incidentstore"
	"github.com/luiscorreiaOps/K8G/internal/knowledge"
	"github.com/luiscorreiaOps/K8G/internal/llm/local"
	"github.com/luiscorreiaOps/K8G/internal/planner"
	"github.com/luiscorreiaOps/K8G/internal/runbook"
)

var fixedNow = func() time.Time { return time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC) }

// imagePullCase is a snapshot where the image-pull runbook's events query
// finds a fresh registry-auth Event, so the evaluator supports that
// hypothesis from the events step alone.
func imagePullCase() (domain.Bundle, domain.Report) {
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	pod := domain.ResourceRef{Cluster: "c", APIVersion: "v1", Kind: "Pod", Namespace: "demo", Name: "pull", UID: "pull"}
	b := domain.Bundle{SchemaVersion: domain.Version, Cluster: "c", ClusterIdentity: "x", Namespace: "demo", CollectedAt: now, Evidence: []domain.Evidence{
		{ID: "pod", Observation: domain.Observation{Ref: pod, Phase: "Running"}},
		{ID: "event", Observation: domain.Observation{Ref: domain.ResourceRef{Cluster: "c", APIVersion: "v1", Kind: "Event", Namespace: "demo", Name: "e", UID: "e"}, Regarding: &pod, EventCategory: "registry-auth", EventTime: now.Add(-time.Minute).Format(time.RFC3339Nano)}},
	}}
	r := domain.Report{Findings: []domain.Finding{{ID: "f", Analyzer: "pod.image-pull", Resource: pod}}, Topology: graph.Build(b)}
	return b, r
}

func historyDB(t *testing.T, investigations ...domain.Investigation) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "incidents.db")
	store, err := incidentstore.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	for i, inv := range investigations {
		if err := store.SaveInvestigation(context.Background(), "incident", "c", "demo", "Pod", "pull", time.Date(2026, 12, 7, 12, i, 0, 0, time.UTC), inv); err != nil {
			t.Fatal(err)
		}
	}
	return path
}

func readJSONL(t *testing.T, path string) []Example {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var out []Example
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	for sc.Scan() {
		dec := json.NewDecoder(bytes.NewReader(sc.Bytes()))
		dec.DisallowUnknownFields()
		var ex Example
		if err := dec.Decode(&ex); err != nil {
			t.Fatal(err)
		}
		out = append(out, ex)
	}
	return out
}

func TestExportWritesASplitDeterministicDataset(t *testing.T) {
	b, r := imagePullCase()
	inv, err := planner.RunBounded(context.Background(), b, r, nil, 2)
	if err != nil || inv.StopReason != "runbook-complete" {
		t.Fatalf("%+v %v", inv, err)
	}
	db := historyDB(t, inv)
	opts := Options{DBPath: db, Scenarios: []string{"../../testdata/scenarios.json", "../../testdata/replay.json"}, ValidationRatio: 0.1, Generator: "k8g test", Now: fixedNow}
	opts.OutDir = filepath.Join(t.TempDir(), "a")
	m, err := Export(opts)
	if err != nil {
		t.Fatal(err)
	}
	if m.Counts.Total != m.Counts.Train+m.Counts.Validation || m.Counts.Validation == 0 || m.Counts.Train == 0 {
		t.Fatalf("bad split: %+v", m.Counts)
	}
	if ratio := float64(m.Counts.Validation) / float64(m.Counts.Total); ratio < 0.05 || ratio > 0.15 {
		t.Fatalf("validation ratio %.3f far from 0.1", ratio)
	}
	for _, key := range []string{"choose/synthetic", "choose/replay", "choose/history", "explain/synthetic"} {
		if m.Counts.ByTaskSource[key] == 0 {
			t.Errorf("no %s examples: %+v", key, m.Counts.ByTaskSource)
		}
	}
	if m.Counts.ByExpected[knowledge.Abstain] == 0 || m.Counts.ByBasis[BasisNoDiscrimination] == 0 {
		t.Errorf("no ABSTAIN class: %+v", m.Counts)
	}
	if m.Dropped.Duplicates == 0 {
		t.Error("the same scenario given twice must be deduplicated")
	}
	if m.KnowledgePack.Version != knowledge.Version() || m.KnowledgePack.SHA256 != knowledge.SHA256() {
		t.Fatalf("manifest pack %+v", m.KnowledgePack)
	}
	if strings.Join(m.Settings.Scenarios, ",") != "scenarios.json,replay.json" {
		t.Fatalf("manifest must record base names only, got %v", m.Settings.Scenarios)
	}
	if m.Settings.Split != SplitMethod {
		t.Fatalf("manifest split %q", m.Settings.Split)
	}
	seen := map[string]bool{}
	groupSplit := map[string]string{}
	for _, name := range []string{TrainFile, ValidationFile} {
		path := filepath.Join(opts.OutDir, name)
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(raw)
		if hex.EncodeToString(sum[:]) != m.Files[name].SHA256 || int64(len(raw)) != m.Files[name].Bytes {
			t.Fatalf("%s hash or size mismatch with manifest", name)
		}
		if info, _ := os.Stat(path); info.Mode().Perm() != 0o600 {
			t.Fatalf("%s mode %v", name, info.Mode().Perm())
		}
		examples := readJSONL(t, path)
		if len(examples) != m.Files[name].Examples {
			t.Fatalf("%s holds %d examples, manifest says %d", name, len(examples), m.Files[name].Examples)
		}
		for _, ex := range examples {
			checkExample(t, ex)
			if seen[ex.Metadata.ID] {
				t.Fatalf("example %s appears twice", ex.Metadata.ID)
			}
			seen[ex.Metadata.ID] = true
			// Whole (task, rule) groups are held out: no rule of a task
			// appears on both sides.
			if g := splitGroup(ex.Metadata); groupSplit[g] == "" {
				groupSplit[g] = name
			} else if groupSplit[g] != name {
				t.Fatalf("%s/%s appears in both splits", ex.Metadata.Task, ex.Metadata.Rule)
			}
			if ex.Metadata.Source == SourceHistory {
				choice, _ := planner.BuildChoice(b, r, false)
				if ex.Messages[1].Content != choice.Prompt || ex.Metadata.Expected != "A" || ex.Metadata.Basis != BasisInvestigationOutcome {
					t.Fatalf("history example does not match the inference prompt or outcome: %+v", ex)
				}
			}
		}
	}
	opts.OutDir = filepath.Join(t.TempDir(), "b")
	opts.Now = func() time.Time { return fixedNow().Add(time.Hour) }
	again, err := Export(opts)
	if err != nil {
		t.Fatal(err)
	}
	if again.Files[TrainFile] != m.Files[TrainFile] || again.Files[ValidationFile] != m.Files[ValidationFile] {
		t.Fatal("export is not deterministic")
	}
	if _, err := Export(opts); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("expected a refusal to overwrite, got %v", err)
	}
}

// checkExample asserts the invariants the evaluation harness and trainer
// rely on, including that each prompt is accepted by the real advisor.
func checkExample(t *testing.T, ex Example) {
	t.Helper()
	md := ex.Metadata
	if len(ex.Messages) != 3 || ex.Messages[0].Role != "system" || ex.Messages[1].Role != "user" || ex.Messages[2].Role != "assistant" || ex.Messages[2].Content != md.Expected {
		t.Fatalf("malformed example %+v", ex)
	}
	if md.KnowledgePack != knowledge.Ref() || md.SchemaVersion != SchemaVersion {
		t.Fatalf("bad metadata %+v", md)
	}
	switch md.Task {
	case TaskChoose:
		if ex.Messages[0].Content != knowledge.ChooseSystemPrompt(md.Labels) || len(ex.Messages[1].Content) > MaxChooseUser {
			t.Fatalf("choose example not built by the inference prompt builders: %+v", ex)
		}
		if _, err := local.Parse(md.Expected, md.Labels); err != nil {
			t.Fatalf("expected answer %q not accepted among %v", md.Expected, md.Labels)
		}
	case TaskExplain:
		if ex.Messages[0].Content != knowledge.ExplainSystemPrompt() || len(ex.Messages[1].Content) > knowledge.MaxExplainPromptBytes || len(md.Keywords) == 0 {
			t.Fatalf("bad explain example %+v", ex)
		}
		// The answer must not be in the prompt, and it must be scorable
		// by a keyword the prompt does not already contain.
		prompt := strings.ToLower(ex.Messages[1].Content)
		e, _ := knowledge.Lookup(md.Rule)
		for _, c := range e.Checks {
			if strings.Contains(prompt, strings.ToLower(c)) {
				t.Fatalf("explain prompt contains the check %q it is trained to produce: %q", c, ex.Messages[1].Content)
			}
		}
		for _, k := range md.Keywords {
			if strings.Contains(prompt, k) {
				t.Fatalf("explain keyword %q is already in the prompt", k)
			}
		}
		if !mentionsAny(md.Expected, md.Keywords) {
			t.Fatalf("explain reference %q mentions none of %v", md.Expected, md.Keywords)
		}
	default:
		t.Fatalf("unknown task %q", md.Task)
	}
}

func TestHistoryRecordsAreUsedOnlyWhenTrustworthy(t *testing.T) {
	b, r := imagePullCase()
	good, _ := planner.RunBounded(context.Background(), b, r, nil, 2)
	early, _ := planner.RunBounded(context.Background(), b, r, nil, 1)
	approx := good
	approx.RunbookMatchTrigger = "pod.image-pull"
	noOutcome := good
	noOutcome.Hypotheses = nil
	tampered := good
	tampered.Steps = append([]domain.InvestigationStep{}, good.Steps...)
	tampered.Steps[0].ID = "run-a-shell"
	// The rebuilt case selects the default variant; a record that names
	// another variant of the same runbook ran a different procedure.
	otherVariant := good
	otherVariant.RunbookVariant = runbook.PreconditionNoRelatedEvents
	var dropped Dropped
	examples, err := fromHistory(historyDB(t, good, early, approx, noOutcome, tampered, otherVariant), 100, &dropped)
	if err != nil {
		t.Fatal(err)
	}
	if len(examples) != 1 || dropped.HistoryUntrusted != 5 {
		t.Fatalf("expected 1 trusted and 5 untrusted records, got %d and %+v", len(examples), dropped)
	}
	if _, err := fromHistory(filepath.Join(t.TempDir(), "missing.db"), 10, &dropped); err == nil {
		t.Fatal("a missing database must not be created")
	}
}

func TestFinalizeResolvesConflictsBySourceTrust(t *testing.T) {
	mk := func(source, expected string) Example {
		return Example{Messages: []Message{{"system", "s"}, {"user", "u"}, {"assistant", expected}}, Metadata: Metadata{ID: "same", Source: source, Expected: expected}}
	}
	var d Dropped
	out := finalize([]Example{mk(SourceSynthetic, "B"), mk(SourceHistory, "A"), mk(SourceReplay, "A")}, 10, &d)
	if len(out) != 1 || out[0].Metadata.Source != SourceHistory || d.Conflicts != 1 || d.Duplicates != 1 {
		t.Fatalf("%+v %+v", out, d)
	}
	d = Dropped{}
	if out := finalize([]Example{mk(SourceReplay, "A"), mk(SourceReplay, "B")}, 10, &d); len(out) != 0 || d.Conflicts != 1 {
		t.Fatalf("equal-trust conflicts must drop the prompt: %+v %+v", out, d)
	}
	many := []Example{}
	for i, id := range []string{"c", "a", "b"} {
		ex := mk(SourceSynthetic, "A")
		ex.Metadata.ID = id
		if i == 0 {
			ex.Metadata.Source = SourceHistory
		}
		many = append(many, ex)
	}
	d = Dropped{}
	out = finalize(many, 2, &d)
	if len(out) != 2 || out[0].Metadata.ID != "a" || out[1].Metadata.ID != "c" || d.OverLimit != 1 {
		t.Fatalf("limit must keep higher-trust examples and sort by ID: %+v", out)
	}
}

func TestNewExampleRedactsAndBounds(t *testing.T) {
	var d Dropped
	ex, ok := newExample(TaskExplain, SourceSynthetic, BasisKnowledgePack, "r", "s", "user AKIA"+"ABCDEFGHIJKLMNOP", "a", nil, []string{"k"}, &d)
	if !ok || strings.Contains(ex.Messages[1].Content, "AKIA") || d.RedactedAndKept != 1 {
		t.Fatalf("%+v %+v", ex, d)
	}
	if _, ok := newExample(TaskExplain, SourceSynthetic, BasisKnowledgePack, "r", "s", strings.Repeat("x", MaxExplainUser+1), "a", nil, nil, &d); ok || d.Oversized != 1 {
		t.Fatal("oversized prompt accepted")
	}
}

func TestExportRejectsBadSettings(t *testing.T) {
	for _, opts := range []Options{{}, {OutDir: t.TempDir(), ValidationRatio: 0.9}, {OutDir: t.TempDir(), ValidationRatio: -0.1}, {OutDir: t.TempDir(), MaxExamples: -1}} {
		if _, err := Export(opts); err == nil {
			t.Errorf("accepted %+v", opts)
		}
	}
}

func TestSyntheticCaseReproducesRequestedCounts(t *testing.T) {
	for _, counts := range [][3]int{{0, 1, 0}, {2, 1, 3}, {4, 4, 4}, {1, 0, 0}} {
		b, r := syntheticCase("pod.crash-loop", counts[0], counts[1], counts[2])
		choice, ok := planner.BuildChoice(b, r, true)
		if !ok {
			t.Fatal("adaptive mode always asks")
		}
		got := map[string]int{}
		for _, o := range choice.Case.Options {
			got[o.Query] = o.Observations
		}
		if got[knowledge.QueryEvents] != counts[0] || got[knowledge.QueryStatus] != counts[1] || got[knowledge.QueryTopology] != counts[2] {
			t.Fatalf("counts %v, prompt options %+v", counts, choice.Case.Options)
		}
	}
}

// crashLoopProbeScenario is a Pod in CrashLoopBackOff with a fresh
// Unhealthy event: the analyzers report pod.crash-loop and
// pod.probe-failing on it, both warnings, and only pod.crash-loop has a
// runbook. The container reports no readiness, so only the event can
// support the crash-loop probe-failure hypothesis.
const crashLoopProbeScenario = `[
 {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "web", "namespace": "demo", "uid": "web-uid", "resourceVersion": "1"},
  "spec": {"containers": [{"name": "app", "image": "example.invalid/web"}]},
  "status": {"phase": "Running", "containerStatuses": [{"name": "app", "restartCount": 5, "state": {"waiting": {"reason": "CrashLoopBackOff"}}}]}},
 {"apiVersion": "v1", "kind": "Event", "metadata": {"name": "web-unhealthy", "namespace": "demo", "uid": "web-unhealthy-uid", "resourceVersion": "1"},
  "type": "Warning", "reason": "Unhealthy", "message": "Readiness probe failed: HTTP probe failed with statuscode: 500", "count": 3,
  "involvedObject": {"apiVersion": "v1", "kind": "Pod", "namespace": "demo", "name": "web", "uid": "web-uid"}, "lastTimestamp": "2026-12-07T11:59:00Z"}
]`

// TestReplayLabelsTheFindingThePromptNames guards against labeling a
// promoted finding's prompt with another finding's outcome: when
// pod.probe-failing is the scoped primary, BuildChoice promotes
// pod.crash-loop, so both iterations must yield the same crash-loop prompt
// with the same evaluator label instead of conflicting and being dropped.
func TestReplayLabelsTheFindingThePromptNames(t *testing.T) {
	path := filepath.Join(t.TempDir(), "crash-probe.json")
	if err := os.WriteFile(path, []byte(crashLoopProbeScenario), 0o600); err != nil {
		t.Fatal(err)
	}
	b, err := loadScenario(path)
	if err != nil {
		t.Fatal(err)
	}
	rules := map[string]bool{}
	for _, f := range analyzers.Analyze(b).Findings {
		rules[f.Analyzer] = true
	}
	if !rules["pod.crash-loop"] || !rules["pod.probe-failing"] {
		t.Fatalf("scenario must produce both findings, got %v", rules)
	}
	var dropped Dropped
	candidates, err := fromScenario(path, &dropped)
	if err != nil {
		t.Fatal(err)
	}
	kept := finalize(candidates, DefaultMaxExamples, &dropped)
	if dropped.Conflicts != 0 {
		t.Fatalf("replay produced %d conflicting labels for the same prompt", dropped.Conflicts)
	}
	byMode := map[int]Example{}
	for _, ex := range kept {
		if ex.Metadata.Rule != "pod.crash-loop" {
			continue
		}
		byMode[len(ex.Metadata.Labels)] = ex
		if ex.Metadata.Basis != BasisEvaluator || ex.Metadata.Expected != "A" {
			t.Errorf("crash-loop prompt with labels %v: want the evaluator's A (the probe-failure event), got %s from %s", ex.Metadata.Labels, ex.Metadata.Expected, ex.Metadata.Basis)
		}
	}
	if len(byMode) != 2 {
		t.Fatalf("want a bounded and an adaptive crash-loop example, got %d: %+v", len(byMode), kept)
	}
}

func TestSplitHoldsOutWholeGroups(t *testing.T) {
	var examples []Example
	for g := 0; g < 20; g++ {
		for i := 0; i <= g%5; i++ {
			examples = append(examples, Example{Metadata: Metadata{ID: fmt.Sprintf("%02d-%d", g, i), Task: TaskChoose, Rule: fmt.Sprintf("rule.%02d", g)}})
		}
	}
	examples = append(examples, Example{Metadata: Metadata{ID: "explain", Task: TaskExplain, Rule: "rule.00"}})
	train, validation := split(examples, 0.2)
	if len(train)+len(validation) != len(examples) || len(validation) == 0 || len(train) == 0 {
		t.Fatalf("bad split: %d train, %d validation", len(train), len(validation))
	}
	if ratio := float64(len(validation)) / float64(len(examples)); ratio < 0.1 || ratio > 0.3 {
		t.Fatalf("validation ratio %.2f far from 0.2", ratio)
	}
	inTrain := map[string]bool{}
	for _, ex := range train {
		inTrain[splitGroup(ex.Metadata)] = true
	}
	for _, ex := range validation {
		if inTrain[splitGroup(ex.Metadata)] {
			t.Fatalf("group %s/%s is in both splits", ex.Metadata.Task, ex.Metadata.Rule)
		}
	}
	// The split depends on the examples, not their order.
	reversed := append([]Example(nil), examples...)
	for i, j := 0, len(reversed)-1; i < j; i, j = i+1, j-1 {
		reversed[i], reversed[j] = reversed[j], reversed[i]
	}
	_, again := split(reversed, 0.2)
	ids := func(set []Example) string {
		out := make([]string, len(set))
		for i, ex := range set {
			out[i] = ex.Metadata.ID
		}
		sort.Strings(out)
		return strings.Join(out, ",")
	}
	if ids(again) != ids(validation) {
		t.Fatal("split depends on example order")
	}
	// Groups all larger than twice the target still leave one group in
	// validation; a single group, or a zero ratio, keeps everything in train.
	two := []Example{{Metadata: Metadata{ID: "a", Rule: "x"}}, {Metadata: Metadata{ID: "b", Rule: "x"}}, {Metadata: Metadata{ID: "c", Rule: "y"}}, {Metadata: Metadata{ID: "d", Rule: "y"}}}
	if train, validation := split(two, 0.01); len(validation) != 2 || len(train) != 2 {
		t.Fatalf("want one held-out group, got %d train, %d validation", len(train), len(validation))
	}
	if train, validation := split(two[:2], 0.5); len(validation) != 0 || len(train) != 2 {
		t.Fatal("a single group cannot be split")
	}
	if train, validation := split(examples, 0); len(validation) != 0 || len(train) != len(examples) {
		t.Fatal("a zero ratio must keep everything in train")
	}
}
