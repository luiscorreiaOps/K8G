package aieval

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/aidataset"
	"github.com/luiscorreiaOps/K8G/internal/knowledge"
	"github.com/luiscorreiaOps/K8G/internal/llm/local"
	"github.com/luiscorreiaOps/K8G/internal/logx"
)

// dataset exports a real dataset and keeps every Explain example plus the
// first chooseCount Choose examples, so both tasks are covered.
func dataset(t *testing.T, chooseCount int) (string, []aidataset.Example) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "export")
	if _, err := aidataset.Export(aidataset.Options{OutDir: dir, Scenarios: []string{"../../testdata/replay.json"}, Generator: "test"}); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(filepath.Join(dir, aidataset.TrainFile))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var kept []aidataset.Example
	choose := 0
	sc := bufio.NewScanner(f)
	sc.Buffer(nil, 1<<20)
	for sc.Scan() {
		var ex aidataset.Example
		if err := json.Unmarshal(sc.Bytes(), &ex); err != nil {
			t.Fatal(err)
		}
		if ex.Metadata.Task == aidataset.TaskChoose {
			if choose == chooseCount {
				continue
			}
			choose++
		}
		kept = append(kept, ex)
	}
	path := filepath.Join(t.TempDir(), "eval.jsonl")
	out, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	enc := json.NewEncoder(out)
	for _, ex := range kept {
		if err := enc.Encode(ex); err != nil {
			t.Fatal(err)
		}
	}
	if err := out.Close(); err != nil {
		t.Fatal(err)
	}
	return path, kept
}

// fakeModel is a loopback OpenAI-compatible server. answer receives the
// system and user messages and returns the reply content.
func fakeModel(t *testing.T, answer func(system, user string) string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Model    string `json:"model"`
			Messages []struct{ Role, Content string }
		}
		if r.URL.Path != "/v1/chat/completions" || json.NewDecoder(r.Body).Decode(&req) != nil || len(req.Messages) != 2 {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		content, _ := json.Marshal(answer(req.Messages[0].Content, req.Messages[1].Content))
		fmt.Fprintf(w, `{"model":%q,"choices":[{"message":{"content":%s}}]}`, req.Model, content)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func oracle(examples []aidataset.Example) func(string, string) string {
	byPrompt := map[string]string{}
	for _, ex := range examples {
		byPrompt[ex.Messages[1].Content] = ex.Metadata.Expected
	}
	return func(_, user string) string { return byPrompt[user] }
}

func advisor(url, model string) local.Advisor {
	return local.Advisor{Endpoint: url, Model: model, Timeout: 5 * time.Second}
}

func TestPerfectCandidatePassesTheGateAgainstAWeakBaseline(t *testing.T) {
	path, examples := dataset(t, 40)
	tuned := fakeModel(t, oracle(examples))
	base := fakeModel(t, func(system, _ string) string {
		if strings.Contains(system, "evidence queries") {
			return "A"
		}
		return "Look at things."
	})
	rep, err := Run(context.Background(), Options{Dataset: path, Candidate: Target{Name: "tuned", Advisor: advisor(tuned.URL, "tuned")}, Baseline: &Target{Name: "base", Advisor: advisor(base.URL, "base")}, MinImprovement: 0.05, Concurrency: 4})
	if err != nil {
		t.Fatal(err)
	}
	c := rep.Candidate
	if c.Examples != len(examples) || c.Accuracy != 1 || c.Invalid != 0 || c.Errors != 0 || c.ByTask[aidataset.TaskExplain].Examples == 0 || c.ByTask[aidataset.TaskExplain].Accuracy != 1 {
		t.Fatalf("perfect candidate scored %+v", c)
	}
	if c.AbstainRate == 0 || c.BySource[aidataset.SourceSynthetic].Examples == 0 {
		t.Fatalf("expected ABSTAIN examples and per-source buckets, got %+v", c)
	}
	if rep.Baseline.Accuracy >= 1 || rep.Baseline.ByTask[aidataset.TaskExplain].Accuracy != 0 {
		t.Fatalf("baseline scored %+v", rep.Baseline)
	}
	if rep.Gate == nil || !rep.Gate.Passed || rep.Gate.Improvement <= 0.05 {
		t.Fatalf("gate %+v", rep.Gate)
	}
	if rep.KnowledgePack != knowledge.Ref() || rep.Dataset.File != "eval.jsonl" || len(rep.Dataset.SHA256) != 64 {
		t.Fatalf("report identity %+v", rep)
	}
}

func TestInvalidAnswersAndOutagesFailTheGate(t *testing.T) {
	path, examples := dataset(t, 20)
	good := fakeModel(t, oracle(examples))
	garbage := fakeModel(t, func(string, string) string { return "Sure! The answer is A because events." })
	rep, err := Run(context.Background(), Options{Dataset: path, Candidate: Target{Name: "garbage", Advisor: advisor(garbage.URL, "g")}, Baseline: &Target{Name: "good", Advisor: advisor(good.URL, "good")}})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Candidate.Invalid == 0 || rep.Candidate.InvalidRate == 0 || rep.Gate.Passed {
		t.Fatalf("garbage candidate: %+v gate %+v", rep.Candidate, rep.Gate)
	}
	down := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Error(w, "down", http.StatusServiceUnavailable) }))
	down.Close()
	rep, err = Run(context.Background(), Options{Dataset: path, Candidate: Target{Name: "good", Advisor: advisor(good.URL, "good")}, Baseline: &Target{Name: "down", Advisor: advisor(down.URL, "down")}, MinImprovement: -1})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Baseline.Errors != len(examples) || rep.Gate.Passed || !strings.Contains(strings.Join(rep.Gate.Reasons, ";"), "incomplete") {
		t.Fatalf("an unreachable baseline must fail the gate: %+v %+v", rep.Baseline, rep.Gate)
	}
}

func TestTotalTimeoutBoundsTheRunAndConcurrency(t *testing.T) {
	path, _ := dataset(t, 30)
	var inFlight, peak atomic.Int32
	slow := fakeModel(t, func(string, string) string {
		n := inFlight.Add(1)
		defer inFlight.Add(-1)
		for {
			p := peak.Load()
			if n <= p || peak.CompareAndSwap(p, n) {
				break
			}
		}
		time.Sleep(50 * time.Millisecond)
		return "ABSTAIN"
	})
	start := time.Now()
	rep, err := Run(context.Background(), Options{Dataset: path, Candidate: Target{Name: "slow", Advisor: advisor(slow.URL, "slow")}, TotalTimeout: 200 * time.Millisecond, Concurrency: 2})
	if err != nil {
		t.Fatal(err)
	}
	if time.Since(start) > 2*time.Second || rep.Candidate.Unattempted == 0 {
		t.Fatalf("total timeout not enforced: %s, %+v", time.Since(start), rep.Candidate)
	}
	if peak.Load() > 2 {
		t.Fatalf("concurrency %d exceeded the bound of 2", peak.Load())
	}
}

func TestLoadRejectsForeignOrMalformedDatasets(t *testing.T) {
	path, examples := dataset(t, 2)
	write := func(lines ...string) string {
		p := filepath.Join(t.TempDir(), "d.jsonl")
		if err := os.WriteFile(p, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	good, _ := json.Marshal(examples[0])
	if _, _, err := Load(path, 10); err != nil {
		t.Fatal(err)
	}
	stale := examples[0]
	stale.Metadata.KnowledgePack = "k8g-knowledge/0+sha256:000000000000"
	staleRaw, _ := json.Marshal(stale)
	edited := examples[0]
	edited.Messages = append([]aidataset.Message{}, edited.Messages...)
	edited.Messages[0].Content = "You are a helpful assistant."
	editedRaw, _ := json.Marshal(edited)
	for name, p := range map[string]string{
		"stale pack":     write(string(staleRaw)),
		"edited system":  write(string(editedRaw)),
		"unknown field":  write(strings.Replace(string(good), `"messages"`, `"extra":1,"messages"`, 1)),
		"not json":       write("{"),
		"empty":          write(""),
		"oversized line": write(`{"messages":[{"role":"user","content":"` + strings.Repeat("x", MaxLineBytes) + `"}]}`),
	} {
		if _, _, err := Load(p, 10); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestRunRejectsOutOfBoundsSettings(t *testing.T) {
	for _, opts := range []Options{{MaxExamples: -1}, {MaxExamples: MaxMaxExamples + 1}, {Concurrency: MaxConcurrency + 1}, {TotalTimeout: MaxTotalTimeout + 1}, {MinImprovement: 2}} {
		if _, err := Run(context.Background(), opts); err == nil {
			t.Errorf("accepted %+v", opts)
		}
	}
}

// TestExplainNoteThatEchoesThePromptIsNotCorrect guards the Explain metric:
// the reference notes in the prompt mention some of the rule's keywords,
// so a note that only repeats the prompt must not count as relevant, even
// when an older dataset lists every pack keyword in its metadata.
func TestExplainNoteThatEchoesThePromptIsNotCorrect(t *testing.T) {
	path, examples := dataset(t, 0)
	echo := fakeModel(t, func(_, user string) string { return user })
	rep, err := Run(context.Background(), Options{Dataset: path, Candidate: Target{Name: "echo", Advisor: advisor(echo.URL, "echo")}})
	if err != nil {
		t.Fatal(err)
	}
	if b := rep.Candidate.ByTask[aidataset.TaskExplain]; b.Examples == 0 || b.Examples != len(examples) || b.Correct != 0 || rep.Candidate.Invalid != 0 {
		t.Fatalf("an echo of the prompt must be usable but never correct: %+v", rep.Candidate)
	}
	reference := fakeModel(t, oracle(examples))
	for _, ex := range examples {
		e, _ := knowledge.Lookup(ex.Metadata.Rule)
		full := ex
		full.Metadata.Keywords = e.Keywords
		if !mentionsAny(ex.Messages[1].Content, e.Keywords) {
			t.Fatalf("%s: the prompt mentions no pack keyword, so this test proves nothing", ex.Metadata.Rule)
		}
		if o, _ := score(context.Background(), advisor(echo.URL, "echo"), full); !o.attempted || o.correct {
			t.Fatalf("%s: echo scored %+v against the full keyword list", ex.Metadata.Rule, o)
		}
		if o, _ := score(context.Background(), advisor(reference.URL, "reference"), full); !o.correct {
			t.Fatalf("%s: the reference note %q must stay correct", ex.Metadata.Rule, ex.Metadata.Expected)
		}
	}
}

// coldAdvisor fails its first request, as a local server does when loading
// the model exceeds the request timeout, then answers A.
type coldAdvisor struct {
	mu    sync.Mutex
	calls int
}

func (c *coldAdvisor) Choose(context.Context, string, []string) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.calls++
	if c.calls == 1 {
		return "", errors.New("local model gave no answer within 15s (--timeout)")
	}
	return "A", nil
}

func (c *coldAdvisor) Explain(context.Context, string) (string, error) { return "", nil }

func TestWarmUpKeepsAColdStartOutOfTheMetrics(t *testing.T) {
	ex := aidataset.Example{
		Messages: []aidataset.Message{{Role: "system", Content: "s"}, {Role: "user", Content: "u"}, {Role: "assistant", Content: "A"}},
		Metadata: aidataset.Metadata{Task: aidataset.TaskChoose, Labels: []string{"A", "B"}, Expected: "A"},
	}
	warm := &coldAdvisor{}
	warmUp(context.Background(), Target{Name: "cold", Advisor: warm}, ex)
	if m := evaluate(context.Background(), Target{Name: "cold", Advisor: warm}, []aidataset.Example{ex, ex}, 1); m.ErrorRate != 0 || m.Accuracy != 1 {
		t.Fatalf("after a warm-up the cold start must not count: %+v", m)
	}
	cold := &coldAdvisor{}
	if m := evaluate(context.Background(), Target{Name: "cold", Advisor: cold}, []aidataset.Example{ex, ex}, 1); m.ErrorRate != 0.5 {
		t.Fatalf("without a warm-up the first request fails: %+v", m)
	}
}

// countingAdvisor answers A and counts its Choose calls.
type countingAdvisor struct {
	mu    sync.Mutex
	calls int
	err   error
}

func (c *countingAdvisor) Choose(context.Context, string, []string) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.calls++
	return "A", c.err
}

func (c *countingAdvisor) Explain(context.Context, string) (string, error) { return "a note", c.err }

var (
	chooseOnce sync.Once
	chooseData string
)

// chooseOnly writes a dataset of only Choose examples (exported once per
// test binary: an export takes seconds) and returns its path.
func chooseOnly(t *testing.T) string {
	t.Helper()
	chooseOnce.Do(func() {
		_, examples := dataset(t, 4)
		var b strings.Builder
		for _, ex := range examples {
			if ex.Metadata.Task != aidataset.TaskChoose {
				continue
			}
			raw, err := json.Marshal(ex)
			if err != nil {
				t.Fatal(err)
			}
			b.Write(raw)
			b.WriteByte('\n')
		}
		chooseData = b.String()
	})
	if chooseData == "" {
		t.Fatal("no choose examples")
	}
	path := filepath.Join(t.TempDir(), "choose.jsonl")
	if err := os.WriteFile(path, []byte(chooseData), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestRunWarmsUpEachModelOnceUnlessSkipped(t *testing.T) {
	path := chooseOnly(t)
	examples, _, err := Load(path, MaxMaxExamples)
	if err != nil {
		t.Fatal(err)
	}
	for _, skip := range []bool{false, true} {
		c := &countingAdvisor{}
		if _, err := Run(context.Background(), Options{Dataset: path, Candidate: Target{Name: "c", Advisor: c}, SkipWarmUp: skip}); err != nil {
			t.Fatal(err)
		}
		want := len(examples) + 1
		if skip {
			want = len(examples)
		}
		if c.calls != want {
			t.Fatalf("SkipWarmUp=%t: expected %d calls, got %d", skip, want, c.calls)
		}
	}
}

func TestWarmUpReportsItsCauseAndNeverClaimsSuccessAfterTheDeadline(t *testing.T) {
	ex := aidataset.Example{
		Messages: []aidataset.Message{{Role: "system", Content: "s"}, {Role: "user", Content: "u"}, {Role: "assistant", Content: "A"}},
		Metadata: aidataset.Metadata{ID: "ex-1", Task: aidataset.TaskChoose, Labels: []string{"A", "B"}, Expected: "A"},
	}
	var logs bytes.Buffer
	ctx := logx.WithLogger(context.Background(), logx.New(&logs, logx.Options{}))
	warmUp(ctx, Target{Name: "m", Advisor: &countingAdvisor{err: errors.New("connection refused")}}, ex)
	if !strings.Contains(logs.String(), "warm-up of m failed after") || !strings.Contains(logs.String(), ": connection refused; measuring anyway (raise --timeout for a cold model, or --no-warm-up)") {
		t.Fatalf("got %q", logs.String())
	}
	logs.Reset()
	expired, cancel := context.WithTimeout(ctx, 0)
	defer cancel()
	c := &countingAdvisor{}
	warmUp(expired, Target{Name: "m", Advisor: c}, ex)
	if c.calls != 0 || strings.Contains(logs.String(), "warmed up") || !strings.Contains(logs.String(), "skipped") {
		t.Fatalf("an expired deadline must not be reported as a warm-up: %q", logs.String())
	}
}

func TestEvaluateLogsTheFirstFailuresWithTheirCause(t *testing.T) {
	ex := aidataset.Example{
		Messages: []aidataset.Message{{Role: "system", Content: "s"}, {Role: "user", Content: "u"}, {Role: "assistant", Content: "A"}},
		Metadata: aidataset.Metadata{ID: "ex-1", Task: aidataset.TaskChoose, Labels: []string{"A", "B"}, Expected: "A"},
	}
	examples := make([]aidataset.Example, maxFailureLines+3)
	for i := range examples {
		examples[i] = ex
	}
	var logs bytes.Buffer
	ctx := logx.WithLogger(context.Background(), logx.New(&logs, logx.Options{}))
	m := evaluate(ctx, Target{Name: "m", Advisor: &countingAdvisor{err: errors.New("model provider refused the connection")}}, examples, 2)
	if m.Errors != len(examples) {
		t.Fatalf("got %+v", m)
	}
	out := logs.String()
	if n := strings.Count(out, "request failed after"); n != maxFailureLines || !strings.Contains(out, "(id ex-1)") || !strings.Contains(out, "refused the connection") {
		t.Fatalf("expected %d detailed lines naming the example and cause, got %d:\n%s", maxFailureLines, n, out)
	}
	if !strings.Contains(out, "3 more failed or invalid example(s)") {
		t.Fatalf("expected a closing count, got:\n%s", out)
	}
}

func TestRunSaysWhenTheDatasetHasMoreExamplesThanEvaluated(t *testing.T) {
	path := chooseOnly(t)
	var logs bytes.Buffer
	ctx := logx.WithLogger(context.Background(), logx.New(&logs, logx.Options{}))
	if _, err := Run(ctx, Options{Dataset: path, Candidate: Target{Name: "c", Advisor: &countingAdvisor{}}, MaxExamples: 1, SkipWarmUp: true}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(logs.String(), "evaluating the first 1 examples") {
		t.Fatalf("got %q", logs.String())
	}
}

func TestCanceledRunIsNotReportedAsATimeout(t *testing.T) {
	path := chooseOnly(t)
	var logs bytes.Buffer
	ctx, cancel := context.WithCancel(logx.WithLogger(context.Background(), logx.New(&logs, logx.Options{})))
	cancel()
	if _, err := Run(ctx, Options{Dataset: path, Candidate: Target{Name: "c", Advisor: &countingAdvisor{}}, SkipWarmUp: true}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(logs.String(), "total timeout") || !strings.Contains(logs.String(), "evaluation canceled") {
		t.Fatalf("got %q", logs.String())
	}
}
