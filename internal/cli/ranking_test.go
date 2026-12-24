package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/config"
	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
	"github.com/luiscorreiaOps/K8G/internal/incidentstore"
	"github.com/luiscorreiaOps/K8G/internal/logx"
	"github.com/luiscorreiaOps/K8G/internal/monitor"
	"github.com/luiscorreiaOps/K8G/internal/ranking"
	"k8s.io/client-go/dynamic"
)

var updateRankingGolden = flag.Bool("update-ranking-golden", false, "Rewrite testdata/watch-ranked.json")

const replayFixture = "../../testdata/replay.json"

func runCLI(t *testing.T, args ...string) (string, string, int) {
	t.Helper()
	var out, errOut bytes.Buffer
	code := Execute(context.Background(), args, &out, &errOut)
	return out.String(), errOut.String(), code
}

// TestRankingOffOutputIsUnchanged compares outputs with goldens of the
// unranked output: with the flag off (including --db without --ranking)
// nothing may change, byte for byte. The JSON goldens predate learned
// ranking; the text goldens follow the text layout (resources by severity, then name).
func TestRankingOffOutputIsUnchanged(t *testing.T) {
	db := filepath.Join(t.TempDir(), "off.db")
	for _, tc := range []struct {
		golden string
		args   []string
	}{
		{"replay.json", []string{"replay", "--file", replayFixture, "-o", "json"}},
		{"replay.txt", []string{"replay", "--file", replayFixture}},
		{"incidents.json", []string{"incidents", "--file", replayFixture, "-o", "json"}},
		{"incidents.json", []string{"incidents", "--file", replayFixture, "--db", db, "-o", "json"}},
		{"incidents.txt", []string{"incidents", "--file", replayFixture}},
		{"investigate.json", []string{"investigate", "deployment/checkout", "--file", replayFixture, "--max-steps", "2", "-o", "json"}},
	} {
		t.Run(strings.Join(tc.args, " "), func(t *testing.T) {
			want, err := os.ReadFile(filepath.Join("testdata", "ranking-off", tc.golden))
			if err != nil {
				t.Fatal(err)
			}
			got, stderr, code := runCLI(t, tc.args...)
			if code != 0 {
				t.Fatalf("exit %d: %s", code, stderr)
			}
			if got != string(want) {
				t.Fatalf("output differs from %s with ranking off", tc.golden)
			}
		})
	}
}

func TestRankingFlagValidation(t *testing.T) {
	for _, args := range [][]string{
		{"incidents", "--file", replayFixture, "--ranking"},
		{"incidents", "--file", replayFixture, "--ranking-scope", "global"},
		{"incidents", "--file", replayFixture, "--db", "x.db", "--ranking", "--ranking-scope", "everything"},
		{"investigate", "deployment/checkout", "--file", replayFixture, "--ranking"},
		{"scan", "--ranking"},
		{"incidents", "feedback", "--db", "x.db", "--id", "a", "--label", "maybe"},
		{"ranking", "status"},
		{"ranking", "promote", "--db", "x.db"},
		{"ranking", "train", "--db", "x.db", "--min-labels", "3"},
	} {
		if _, _, code := runCLI(t, args...); code != 2 {
			t.Fatalf("%v: exit %d, want 2", args, code)
		}
	}
	collect := func(context.Context) (domain.Bundle, error) { return domain.Bundle{}, nil }
	for _, args := range [][]string{{"--ranking"}, {"--ranking-retrain-every", "5"}, {"--db", "x.db", "--ranking", "--ranking-retrain-every", "0"}} {
		cfg := config.Default()
		output, failOn := "json", "none"
		requireComplete, all := false, false
		cmd := watchCommand(&bytes.Buffer{}, &cfg, &output, &requireComplete, &failOn, &all, collect, func() (dynamic.Interface, error) { return nil, nil })
		cmd.SetArgs(args)
		cmd.SilenceUsage, cmd.SilenceErrors = true, true
		cmd.SetContext(context.Background())
		var exit *ExitError
		if err := cmd.Execute(); err == nil || !asExit(err, &exit) || exit.Code != 2 {
			t.Fatalf("watch %v: %v", args, err)
		}
	}
}

func asExit(err error, target **ExitError) bool {
	e, ok := err.(*ExitError)
	if ok {
		*target = e
	}
	return ok
}

type rankedReportJSON struct {
	Findings []struct {
		ID       string       `json:"id"`
		Severity string       `json:"severity"`
		Rank     *domain.Rank `json:"rank"`
	} `json:"findings"`
	Incidents []struct {
		ID       string       `json:"id"`
		Severity string       `json:"severity"`
		Rank     *domain.Rank `json:"rank"`
	} `json:"incidents"`
}

func TestIncidentsRankingAttachesRanksAndSnapshots(t *testing.T) {
	db := filepath.Join(t.TempDir(), "rank.db")
	out, stderr, code := runCLI(t, "incidents", "--file", replayFixture, "--db", db, "--ranking", "-o", "json")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	var r rankedReportJSON
	if err := json.Unmarshal([]byte(out), &r); err != nil {
		t.Fatal(err)
	}
	if len(r.Findings) == 0 || len(r.Incidents) == 0 {
		t.Fatal("fixture must produce findings and incidents")
	}
	last := -1
	order := map[string]int{"critical": 0, "warning": 1, "info": 2}
	for _, f := range r.Findings {
		if f.Rank == nil || f.Rank.ModelVersion != 0 || f.Rank.Scope != ranking.ScopeWithinSeverity {
			t.Fatalf("finding %s rank %+v", f.ID, f.Rank)
		}
		if order[f.Severity] < last {
			t.Fatal("within-severity ranking must keep severity order")
		}
		last = order[f.Severity]
	}
	store, err := incidentstore.Open(db)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	for _, inc := range r.Incidents {
		if inc.Rank == nil {
			t.Fatalf("incident %s has no rank", inc.ID)
		}
		snap, ok, err := store.GetFeatureSnapshot(context.Background(), inc.ID)
		if err != nil || !ok || snap.FeatureSet != ranking.FeatureSet || snap.Score != inc.Rank.Score {
			t.Fatalf("incident %s snapshot %+v %v %v", inc.ID, snap, ok, err)
		}
		rec, err := store.Get(context.Background(), inc.ID)
		if err != nil || strings.Contains(string(mustJSON(t, rec.Incident)), `"rank"`) {
			t.Fatal("the persisted incident must not carry the rank")
		}
	}
	table, _, code := runCLI(t, "incidents", "--file", replayFixture, "--db", db, "--ranking")
	if code != 0 || !strings.Contains(table, "priority 0.50 (v0)") {
		t.Fatalf("text output must show each priority:\n%s", table)
	}
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// seedSyntheticLabels records n operator labels whose only informative
// feature is the forest anomaly score.
func seedSyntheticLabels(t *testing.T, store *incidentstore.Store, n int, start time.Time) {
	t.Helper()
	for i := 0; i < n; i++ {
		score := float64((i*37)%100) / 100
		severity := "warning"
		if i%2 == 1 {
			severity = "info"
		}
		label := ranking.LabelNoise
		if score > 0.5 {
			label = ranking.LabelActionable
		}
		raw := mustJSON(t, ranking.Extract(ranking.Input{Severity: severity, Anomaly: &domain.AnomalySignal{Detector: "mlforest", Score: score}}, start))
		if _, err := store.RecordFeedback(context.Background(), incidentstore.FeedbackRecord{IncidentID: fmt.Sprintf("seed-%d-%d", start.Unix(), i), Label: label, Source: ranking.SourceOperator, Weight: 1, Actor: "tester", FeatureSet: ranking.FeatureSet, Features: raw, FeaturesOrigin: "snapshot", CreatedAt: start.Add(time.Duration(i) * time.Second)}); err != nil {
			t.Fatal(err)
		}
	}
}

func TestFeedbackTrainPromoteExplainRollback(t *testing.T) {
	db := filepath.Join(t.TempDir(), "rank.db")
	out, stderr, code := runCLI(t, "incidents", "--file", replayFixture, "--db", db, "--ranking", "-o", "json")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	var r rankedReportJSON
	if err := json.Unmarshal([]byte(out), &r); err != nil {
		t.Fatal(err)
	}
	id := r.Incidents[0].ID
	out, stderr, code = runCLI(t, "incidents", "feedback", "--db", db, "--id", id, "--label", "actionable", "--actor", "alice", "--note", "real outage\x07", "-o", "json")
	if code != 0 {
		t.Fatalf("feedback exit %d: %s", code, stderr)
	}
	var fb incidentstore.FeedbackRecord
	if err := json.Unmarshal([]byte(out), &fb); err != nil || fb.Actor != "alice" || fb.Note != "real outage" || fb.FeaturesOrigin != "snapshot" || fb.Source != ranking.SourceOperator {
		t.Fatalf("feedback %+v %v", fb, err)
	}
	if _, _, code := runCLI(t, "incidents", "feedback", "--db", db, "--id", "missing", "--label", "noise", "--actor", "alice"); code != 3 {
		t.Fatalf("unknown incident must exit 3, got %d", code)
	}
	out, _, code = runCLI(t, "ranking", "train", "--db", db)
	if code != 0 || !strings.Contains(out, "No candidate stored: 1 labels, 30 required") {
		t.Fatalf("train with one label: %d %s", code, out)
	}
	store, err := incidentstore.Open(db)
	if err != nil {
		t.Fatal(err)
	}
	seedSyntheticLabels(t, store, 60, time.Now().UTC().Add(time.Hour))
	store.Close()
	out, stderr, code = runCLI(t, "ranking", "train", "--db", db, "-o", "json")
	if code != 0 {
		t.Fatalf("train exit %d: %s", code, stderr)
	}
	var outcome ranking.TrainOutcome
	if err := json.Unmarshal([]byte(out), &outcome); err != nil || !outcome.Promoted || outcome.Version != 1 {
		t.Fatalf("train outcome %+v %v\n%s", outcome, err, out)
	}
	out, _, code = runCLI(t, "ranking", "status", "--db", db)
	if code != 0 || !strings.Contains(out, "Active model: version 1") || !strings.Contains(out, "operator  actionable") {
		t.Fatalf("status:\n%s", out)
	}
	out, _, code = runCLI(t, "ranking", "explain", "--db", db, "--id", id, "-o", "json")
	var explained struct {
		ModelVersion  int                       `json:"modelVersion"`
		Contributions []domain.RankContribution `json:"contributions"`
		Labels        []incidentstore.FeedbackRecord
	}
	if code != 0 || json.Unmarshal([]byte(out), &explained) != nil || explained.ModelVersion != 1 || len(explained.Contributions) == 0 || len(explained.Labels) != 1 {
		t.Fatalf("explain %d %s", code, out)
	}
	out, _, code = runCLI(t, "incidents", "--file", replayFixture, "--db", db, "--ranking", "--ranking-scope", "global", "-o", "json")
	if code != 0 || json.Unmarshal([]byte(out), &r) != nil || r.Findings[0].Rank.ModelVersion != 1 || r.Findings[0].Rank.Scope != ranking.ScopeGlobal {
		t.Fatalf("promoted model must score new runs: %d", code)
	}
	if out, _, code = runCLI(t, "ranking", "rollback", "--db", db); code != 0 || !strings.Contains(out, "prior") {
		t.Fatalf("rollback: %d %s", code, out)
	}
	if _, _, code = runCLI(t, "ranking", "promote", "--db", db, "--version", "1"); code != 2 {
		t.Fatalf("promoting a rolled-back version without --force must exit 2, got %d", code)
	}
	if out, _, code = runCLI(t, "ranking", "promote", "--db", db, "--version", "1", "--force"); code != 0 || !strings.Contains(out, "Version 1 is now active") {
		t.Fatalf("forced promote: %d %s", code, out)
	}
}

// TestWatchRankingTrainsContinuously: labels that arrive while watch runs
// are learned online and, once the retrain threshold is reached, a candidate
// is trained, gated and promoted before the next sample is scored.
func TestWatchRankingTrainsContinuously(t *testing.T) {
	b, err := evidence.Load(replayFixture)
	if err != nil {
		t.Fatal(err)
	}
	db := filepath.Join(t.TempDir(), "watch.db")
	calls := 0
	collect := func(context.Context) (domain.Bundle, error) {
		calls++
		if calls == 2 {
			store, err := incidentstore.Open(db)
			if err != nil {
				return b, err
			}
			seedSyntheticLabels(t, store, 60, time.Now().UTC())
			store.Close()
		}
		return b, nil
	}
	cfg := config.Default()
	output, failOn := "json", "none"
	requireComplete, all := false, false
	var out, logs bytes.Buffer
	cmd := watchCommand(&out, &cfg, &output, &requireComplete, &failOn, &all, collect, func() (dynamic.Interface, error) { return nil, nil })
	cmd.SetArgs([]string{"--samples", "2", "--interval", "1s", "--db", db, "--ranking", "--ranking-retrain-every", "30"})
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	// Debug: the per-sample online-learning lines are debug-level.
	cmd.SetContext(logx.WithLogger(ctx, logx.New(&logs, logx.Options{Level: logx.Debug})))
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	dec := json.NewDecoder(&out)
	var versions []int
	for dec.More() {
		var s struct {
			Report rankedReportJSON `json:"report"`
		}
		if err := dec.Decode(&s); err != nil {
			t.Fatal(err)
		}
		if len(s.Report.Incidents) == 0 || s.Report.Incidents[0].Rank == nil {
			t.Fatal("every incident must be ranked")
		}
		versions = append(versions, s.Report.Findings[0].Rank.ModelVersion)
	}
	if len(versions) != 2 || versions[0] != 0 || versions[1] != 1 {
		t.Fatalf("want the prior for sample 1 and promoted version 1 for sample 2, got %v\nlogs:\n%s", versions, logs.String())
	}
	if !strings.Contains(logs.String(), "ranking: active model prior: severity order") || !strings.Contains(logs.String(), "ranking: version 1 promoted") || !strings.Contains(logs.String(), "DEBUG") || !strings.Contains(logs.String(), "prequential log loss") {
		t.Fatalf("training must be logged:\n%s", logs.String())
	}
}

// TestWatchRankedSampleGolden renders one watch sample with an anomaly
// Finding scored by a fixed model, for the schema golden that
// scripts/validate-contracts.py checks. Times are fixed so the document is
// reproducible; regenerate with -update-ranking-golden after review.
func TestWatchRankedSampleGolden(t *testing.T) {
	fixed := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	sequence := []int32{0, 1, 0, 1, 0, 1, 50}
	i := 0
	collect := func(context.Context) (domain.Bundle, error) {
		v := sequence[i]
		if i < len(sequence)-1 {
			i++
		}
		ref := domain.ResourceRef{Cluster: "fixture-cluster", APIVersion: "v1", Kind: "Pod", Namespace: "demo", Name: "noisy", UID: "uid-noisy", ResourceVersion: "1"}
		e := evidence.New(domain.Observation{Ref: ref, Containers: []domain.Container{{Name: "app", Restarts: v}}}, fixed)
		return domain.Bundle{SchemaVersion: domain.Version, Cluster: "fixture-cluster", ClusterIdentity: "synthetic", Namespace: "demo", CollectedAt: fixed, Evidence: []domain.Evidence{e}, Coverage: []domain.Coverage{{Resource: "pods", Namespace: "demo", Status: "complete"}}}, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var last monitor.Sample
	if err := monitor.Run(ctx, len(sequence), time.Millisecond, nil, nil, "", collect, func(s monitor.Sample) error { last = s; return nil }); err != nil {
		t.Fatal(err)
	}
	store, err := incidentstore.Open(filepath.Join(t.TempDir(), "golden.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if err := store.Upsert(ctx, last.Report.Cluster, last.Report.Namespace, last.Report.Incidents, fixed, true, ""); err != nil {
		t.Fatal(err)
	}
	model := ranking.Prior()
	model.Weights[ranking.FAnomalyZ] = 3
	model.Weights[ranking.FFamilyAnomaly] = 0.5
	model.Weights[ranking.FKindPod] = -0.25
	weights, _ := model.MarshalWeights()
	version, err := store.SaveRankingModel(ctx, incidentstore.RankingModelRecord{Status: incidentstore.ModelCandidate, FeatureSet: ranking.FeatureSet, Weights: weights, Metrics: json.RawMessage(`{}`), Labels: 30, Reason: "fixture", CreatedAt: fixed}, "test")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.PromoteRankingModel(ctx, incidentstore.RankingChange{Version: version, Reason: "fixture", At: fixed}); err != nil {
		t.Fatal(err)
	}
	service := ranking.NewService(store)
	service.Now = func() time.Time { return fixed }
	online, err := service.NewOnline(ctx, model)
	if err != nil {
		t.Fatal(err)
	}
	w := &watchRanking{service: service, online: online, scope: ranking.ScopeWithinSeverity, retrainEvery: 20}
	w.sample(ctx, &last)
	var out bytes.Buffer
	if err := renderSample(&out, last, "json"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), `"anomalySignal":{"detector":"ewma-mad-cusum"`) || !strings.Contains(out.String(), `"rank":{"score":`) {
		t.Fatalf("sample lacks the ranking fields: %s", out.String())
	}
	golden := filepath.Join("..", "..", "testdata", "watch-ranked.json")
	if *updateRankingGolden {
		if err := os.WriteFile(golden, out.Bytes(), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(normalizeFloats(t, want), normalizeFloats(t, out.Bytes())) {
		t.Fatal("watch-ranked.json differs; review and run with -update-ranking-golden")
	}
}

// normalizeFloats decodes a JSON document with every number rounded to nine
// significant digits, so the golden comparison does not depend on the last
// bits of floating-point arithmetic, which differ between architectures.
func normalizeFloats(t *testing.T, raw []byte) any {
	t.Helper()
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	var walk func(any) any
	walk = func(v any) any {
		switch x := v.(type) {
		case map[string]any:
			for k, e := range x {
				x[k] = walk(e)
			}
		case []any:
			for i, e := range x {
				x[i] = walk(e)
			}
		case float64:
			return strconv.FormatFloat(x, 'g', 9, 64)
		}
		return v
	}
	return walk(v)
}

// TestModelAndEmbeddingTimeoutsAreBounded: one model or embedding request
// may wait for a local server loading a model, but never more than 2m.
func TestModelAndEmbeddingTimeoutsAreBounded(t *testing.T) {
	base := []string{"investigate", "deployment/checkout", "--file", replayFixture, "--max-steps", "2", "-o", "json", "--llm", "choice", "--model-endpoint", "http://127.0.0.1:9", "--model", "m"}
	for _, extra := range [][]string{
		{"--model-timeout", "500ms"},
		{"--model-timeout", "3m"},
		{"--db", filepath.Join(t.TempDir(), "t.db"), "--runbooks-path", "../../testdata/rag-eval/runbooks", "--embedding-endpoint", "http://127.0.0.1:9", "--embedding-model", "e", "--embedding-timeout", "5m"},
	} {
		_, stderr, code := runCLI(t, append(append([]string{}, base...), extra...)...)
		if code == 0 || !strings.Contains(stderr, "between 1s and 2m0s") {
			t.Fatalf("%v: expected a bounds error, got code %d: %s", extra, code, stderr)
		}
	}
	// In range, the investigation runs; the unreachable model only falls
	// back to the runbook order.
	// The default --timeout (30s) bounds the whole investigation, so a
	// longer model timeout is accepted with a warning naming the flag.
	if _, stderr, code := runCLI(t, append(append([]string{}, base...), "--model-timeout", "90s")...); code != 0 || !strings.Contains(stderr, "raise --timeout") {
		t.Fatalf("a 90s timeout must be accepted with a --timeout warning: %d %s", code, stderr)
	}
	if _, stderr, code := runCLI(t, append(append([]string{}, base...), "--model-timeout", "90s", "--timeout", "3m")...); code != 0 || strings.Contains(stderr, "raise --timeout") {
		t.Fatalf("no warning when --timeout leaves room for the model: %d %s", code, stderr)
	}
}
