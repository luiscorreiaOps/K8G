// Package aieval measures an advisory model on an exported dataset
// (internal/aidataset) through the real internal/llm/local.Advisor path, and
// compares it with a baseline to decide whether a tuned model may replace
// it.
package aieval

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/aidataset"
	"github.com/luiscorreiaOps/K8G/internal/knowledge"
	"github.com/luiscorreiaOps/K8G/internal/llm/local"
	"github.com/luiscorreiaOps/K8G/internal/logx"
)

// Bounds on the dataset file and the run.
const (
	MaxDatasetBytes     = 256 << 20
	MaxLineBytes        = 64 << 10
	DefaultMaxExamples  = 500
	MaxMaxExamples      = 20000
	DefaultConcurrency  = 2
	MaxConcurrency      = 8
	DefaultTotalTimeout = 10 * time.Minute
	MaxTotalTimeout     = 2 * time.Hour
)

// Advisor is the subset of local.Advisor the harness calls.
type Advisor interface {
	Choose(ctx context.Context, prompt string, labels []string) (string, error)
	Explain(ctx context.Context, prompt string) (string, error)
}

// Bucket is accuracy over a subset of examples.
type Bucket struct {
	Examples int     `json:"examples"`
	Correct  int     `json:"correct"`
	Accuracy float64 `json:"accuracy"`
}

// Metrics summarizes one model over the evaluated examples. Every rate has
// the number of examples as its denominator, so an error or an unattempted
// example counts as incorrect.
type Metrics struct {
	Model        string            `json:"model"`
	Examples     int               `json:"examples"`
	Correct      int               `json:"correct"`
	Accuracy     float64           `json:"accuracy"`
	Abstained    int               `json:"abstained"`
	AbstainRate  float64           `json:"abstainRate"`
	Invalid      int               `json:"invalid"`
	InvalidRate  float64           `json:"invalidRate"`
	Errors       int               `json:"errors"`
	ErrorRate    float64           `json:"errorRate"`
	Unattempted  int               `json:"unattempted"`
	LatencyP50Ms float64           `json:"latencyP50Ms"`
	LatencyP95Ms float64           `json:"latencyP95Ms"`
	ByTask       map[string]Bucket `json:"byTask"`
	BySource     map[string]Bucket `json:"bySource"`
}

// Gate is the promotion decision against a baseline.
type Gate struct {
	MinImprovement float64  `json:"minImprovement"`
	Improvement    float64  `json:"improvement"`
	Passed         bool     `json:"passed"`
	Reasons        []string `json:"reasons,omitempty"`
}

// Report is the harness output.
type Report struct {
	SchemaVersion string `json:"schemaVersion"`
	Dataset       struct {
		File     string `json:"file"`
		SHA256   string `json:"sha256"`
		Examples int    `json:"examples"`
	} `json:"dataset"`
	KnowledgePack string   `json:"knowledgePack"`
	Candidate     Metrics  `json:"candidate"`
	Baseline      *Metrics `json:"baseline,omitempty"`
	Gate          *Gate    `json:"gate,omitempty"`
}

// Target is one model to evaluate.
type Target struct {
	Name    string
	Advisor Advisor
}

// Options configure Run.
type Options struct {
	Dataset        string
	Candidate      Target
	Baseline       *Target
	MaxExamples    int
	Concurrency    int
	TotalTimeout   time.Duration
	MinImprovement float64
	// SkipWarmUp turns off the one unscored request each model gets before
	// measuring (see warmUp).
	SkipWarmUp bool
}

// Load reads and validates a dataset file. Every example must have been
// built with the embedded knowledge pack's prompts; a dataset exported by
// another pack version is rejected instead of being scored against prompts
// the model will never see.
func Load(path string, maxExamples int) ([]aidataset.Example, string, error) {
	examples, digest, _, err := load(path, maxExamples)
	return examples, digest, err
}

// load is Load that also reports whether the file has examples past
// maxExamples.
func load(path string, maxExamples int) ([]aidataset.Example, string, bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, "", false, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, MaxDatasetBytes+1))
	if err != nil {
		return nil, "", false, err
	}
	if len(raw) > MaxDatasetBytes {
		return nil, "", false, errors.New("dataset exceeds 256 MiB")
	}
	sum := sha256.Sum256(raw)
	sc := bufio.NewScanner(bytes.NewReader(raw))
	sc.Buffer(make([]byte, 0, 4096), MaxLineBytes)
	var out []aidataset.Example
	line := 0
	for sc.Scan() && len(out) < maxExamples {
		line++
		if len(bytes.TrimSpace(sc.Bytes())) == 0 {
			continue
		}
		dec := json.NewDecoder(bytes.NewReader(sc.Bytes()))
		dec.DisallowUnknownFields()
		var ex aidataset.Example
		if err := dec.Decode(&ex); err != nil {
			return nil, "", false, fmt.Errorf("line %d: %w", line, err)
		}
		if err := validate(ex); err != nil {
			return nil, "", false, fmt.Errorf("line %d: %w", line, err)
		}
		out = append(out, ex)
	}
	more := false
	if len(out) == maxExamples {
		for sc.Scan() {
			if len(bytes.TrimSpace(sc.Bytes())) > 0 {
				more = true
				break
			}
		}
	}
	if err := sc.Err(); err != nil {
		return nil, "", false, fmt.Errorf("line %d: %w", line+1, err)
	}
	if len(out) == 0 {
		return nil, "", false, errors.New("dataset has no examples")
	}
	return out, hex.EncodeToString(sum[:]), more, nil
}

func validate(ex aidataset.Example) error {
	md := ex.Metadata
	if len(ex.Messages) != 3 || ex.Messages[0].Role != "system" || ex.Messages[1].Role != "user" || ex.Messages[2].Role != "assistant" {
		return errors.New("an example needs exactly system, user and assistant messages")
	}
	if md.KnowledgePack != knowledge.Ref() {
		return fmt.Errorf("example was exported with knowledge pack %q, this binary embeds %q; re-export the dataset", md.KnowledgePack, knowledge.Ref())
	}
	switch md.Task {
	case aidataset.TaskChoose:
		if ex.Messages[0].Content != knowledge.ChooseSystemPrompt(md.Labels) {
			return errors.New("choose system prompt differs from the embedded template; re-export the dataset")
		}
		if _, err := local.Parse(md.Expected, md.Labels); err != nil {
			return errors.New("expected answer is not one of the labels or ABSTAIN")
		}
	case aidataset.TaskExplain:
		if ex.Messages[0].Content != knowledge.ExplainSystemPrompt() {
			return errors.New("explain system prompt differs from the embedded template; re-export the dataset")
		}
	default:
		return fmt.Errorf("unknown task %q", md.Task)
	}
	return nil
}

// Run evaluates the candidate and, if set, the baseline over the same
// examples, then applies the promotion gate.
func Run(ctx context.Context, opts Options) (Report, error) {
	if opts.MaxExamples == 0 {
		opts.MaxExamples = DefaultMaxExamples
	}
	if opts.MaxExamples < 1 || opts.MaxExamples > MaxMaxExamples {
		return Report{}, fmt.Errorf("max examples must be between 1 and %d", MaxMaxExamples)
	}
	if opts.Concurrency == 0 {
		opts.Concurrency = DefaultConcurrency
	}
	if opts.Concurrency < 1 || opts.Concurrency > MaxConcurrency {
		return Report{}, fmt.Errorf("concurrency must be between 1 and %d", MaxConcurrency)
	}
	if opts.TotalTimeout == 0 {
		opts.TotalTimeout = DefaultTotalTimeout
	}
	if opts.TotalTimeout < 0 || opts.TotalTimeout > MaxTotalTimeout {
		return Report{}, fmt.Errorf("total timeout must be at most %s", MaxTotalTimeout)
	}
	if opts.MinImprovement < -1 || opts.MinImprovement > 1 || math.IsNaN(opts.MinImprovement) {
		return Report{}, errors.New("min improvement must be between -1 and 1")
	}
	examples, digest, more, err := load(opts.Dataset, opts.MaxExamples)
	if err != nil {
		return Report{}, err
	}
	log := logx.From(ctx).Named("ai-eval")
	if more {
		log.Infof("evaluating the first %d examples of %s, which has more (--max-examples)", len(examples), filepath.Base(opts.Dataset))
	}
	rep := Report{SchemaVersion: aidataset.SchemaVersion, KnowledgePack: knowledge.Ref()}
	rep.Dataset.File = filepath.Base(opts.Dataset)
	rep.Dataset.SHA256 = digest
	rep.Dataset.Examples = len(examples)
	ctx, cancel := context.WithTimeout(ctx, opts.TotalTimeout)
	defer cancel()
	if !opts.SkipWarmUp {
		warmUp(ctx, opts.Candidate, examples[0])
	}
	rep.Candidate = evaluate(ctx, opts.Candidate, examples, opts.Concurrency)
	if opts.Baseline != nil {
		if !opts.SkipWarmUp {
			warmUp(ctx, *opts.Baseline, examples[0])
		}
		base := evaluate(ctx, *opts.Baseline, examples, opts.Concurrency)
		rep.Baseline = &base
		rep.Gate = gate(rep.Candidate, base, opts.MinImprovement)
	}
	switch {
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		log.Warnf("evaluation stopped at the total timeout (%s); unattempted examples count as incorrect and fail the gate; raise --total-timeout or lower --max-examples", opts.TotalTimeout)
	case ctx.Err() != nil:
		log.Warnf("evaluation canceled; unattempted examples count as incorrect and fail the gate")
	}
	return rep, nil
}

// warmUp sends one unscored request so a local server loads the model
// before measuring: a cold load (tens of seconds for a 7B model) would
// otherwise count as an error, fail the gate as incomplete, and skew the
// latency percentiles. A warm-up failure is only logged; the measured
// requests report whatever the model does.
func warmUp(ctx context.Context, t Target, ex aidataset.Example) {
	log := logx.From(ctx).Named("ai-eval")
	started := time.Now()
	o, err := score(ctx, t.Advisor, ex)
	elapsed := time.Since(started).Round(time.Millisecond)
	switch {
	case !o.attempted:
		log.Warnf("warm-up of %s skipped: the evaluation deadline had already passed", t.Name)
	case o.failed:
		log.Warnf("warm-up of %s failed after %s: %v; measuring anyway (raise --timeout for a cold model, or --no-warm-up)", t.Name, elapsed, err)
	default:
		log.Infof("warmed up %s in %s (not scored)", t.Name, elapsed)
	}
}

type outcome struct {
	attempted, correct, abstained, invalid, failed bool
	latency                                        time.Duration
}

// maxFailureLines bounds the per-example failure warnings of one model;
// the rest are counted in a single closing line.
const maxFailureLines = 5

func evaluate(ctx context.Context, t Target, examples []aidataset.Example, concurrency int) Metrics {
	log := logx.From(ctx).Named("ai-eval")
	results := make([]outcome, len(examples))
	jobs := make(chan int)
	var wg sync.WaitGroup
	var mu sync.Mutex
	failures := 0
	for w := 0; w < concurrency; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				var err error
				results[i], err = score(ctx, t.Advisor, examples[i])
				if err == nil {
					continue
				}
				mu.Lock()
				failures++
				n := failures
				mu.Unlock()
				if n <= maxFailureLines {
					kind := "request failed"
					if results[i].invalid {
						kind = "invalid answer"
					}
					id := examples[i].Metadata.ID
					log.Warnf("%s: example %d (id %s) %s after %s: %v", t.Name, i+1, id[:min(len(id), 12)], kind, results[i].latency.Round(time.Millisecond), err)
				}
			}
		}()
	}
feed:
	for i := range examples {
		select {
		case jobs <- i:
		case <-ctx.Done():
			break feed
		}
	}
	close(jobs)
	wg.Wait()
	if failures > maxFailureLines {
		log.Warnf("%s: %d more failed or invalid example(s) not logged individually (see the report's error and invalid rates)", t.Name, failures-maxFailureLines)
	}
	return summarize(t.Name, examples, results)
}

// score runs one example. Choose answers must match exactly; an Explain
// note is correct when it is usable (non-empty after sanitization, no
// commands or markup) and mentions at least one of the example's keywords
// that the prompt does not already contain, a weak relevance proxy rather
// than a judgment of quality that echoing the prompt cannot satisfy. The
// error is the cause of a failed or invalid outcome; it never carries the
// model's answer text (an unusable note is reported by its kind only).
func score(ctx context.Context, a Advisor, ex aidataset.Example) (outcome, error) {
	if ctx.Err() != nil {
		return outcome{}, nil
	}
	var cause error
	o := outcome{attempted: true}
	start := time.Now()
	switch ex.Metadata.Task {
	case aidataset.TaskChoose:
		got, err := a.Choose(ctx, ex.Messages[1].Content, ex.Metadata.Labels)
		o.latency = time.Since(start)
		var invalid *local.InvalidOutputError
		switch {
		case errors.As(err, &invalid):
			o.invalid, cause = true, err
		case err != nil:
			o.failed, cause = true, err
		default:
			o.abstained = got == knowledge.Abstain
			o.correct = got == ex.Metadata.Expected
		}
	case aidataset.TaskExplain:
		text, err := a.Explain(ctx, ex.Messages[1].Content)
		o.latency = time.Since(start)
		var invalid *local.InvalidOutputError
		switch {
		case errors.As(err, &invalid):
			// A model that spent its budget reasoning: invalid, as an
			// empty note is.
			o.invalid, cause = true, err
		case err != nil:
			o.failed, cause = true, err
		case !usableNote(text):
			o.invalid, cause = true, errors.New("note is empty or contains commands or markup")
		default:
			o.correct = mentionsAny(text, knowledge.UnpromptedKeywords(ex.Messages[1].Content, ex.Metadata.Keywords))
		}
	}
	return o, cause
}

func usableNote(text string) bool {
	if strings.TrimSpace(text) == "" {
		return false
	}
	lower := strings.ToLower(text)
	for _, marker := range []string{"`", "kubectl ", "sudo ", "$ ", "rm -", "#!/"} {
		if strings.Contains(lower, marker) {
			return false
		}
	}
	return true
}

func mentionsAny(text string, keywords []string) bool {
	lower := strings.ToLower(text)
	for _, k := range keywords {
		if strings.Contains(lower, k) {
			return true
		}
	}
	return false
}

func summarize(model string, examples []aidataset.Example, results []outcome) Metrics {
	m := Metrics{Model: model, Examples: len(examples), ByTask: map[string]Bucket{}, BySource: map[string]Bucket{}}
	var latencies []time.Duration
	add := func(buckets map[string]Bucket, key string, correct bool) {
		b := buckets[key]
		b.Examples++
		if correct {
			b.Correct++
		}
		buckets[key] = b
	}
	for i, r := range results {
		md := examples[i].Metadata
		add(m.ByTask, md.Task, r.correct)
		add(m.BySource, md.Source, r.correct)
		switch {
		case !r.attempted:
			m.Unattempted++
		case r.failed:
			m.Errors++
		case r.invalid:
			m.Invalid++
		}
		if r.correct {
			m.Correct++
		}
		if r.abstained {
			m.Abstained++
		}
		if r.attempted && !r.failed {
			latencies = append(latencies, r.latency)
		}
	}
	rate := func(n int) float64 { return round(float64(n) / float64(max(m.Examples, 1))) }
	m.Accuracy, m.AbstainRate, m.InvalidRate, m.ErrorRate = rate(m.Correct), rate(m.Abstained), rate(m.Invalid), rate(m.Errors+m.Unattempted)
	for _, buckets := range []map[string]Bucket{m.ByTask, m.BySource} {
		for k, b := range buckets {
			b.Accuracy = round(float64(b.Correct) / float64(b.Examples))
			buckets[k] = b
		}
	}
	m.LatencyP50Ms, m.LatencyP95Ms = percentileMs(latencies, 0.50), percentileMs(latencies, 0.95)
	return m
}

// gate passes only when the candidate's accuracy beats the baseline's by at
// least minImprovement, it produces no more invalid answers than the
// baseline, and both evaluations completed without errors, so an outage
// or a timeout can never promote a model.
func gate(candidate, baseline Metrics, minImprovement float64) *Gate {
	g := &Gate{MinImprovement: minImprovement, Improvement: round(candidate.Accuracy - baseline.Accuracy)}
	if g.Improvement < minImprovement {
		g.Reasons = append(g.Reasons, fmt.Sprintf("accuracy improvement %+.4f is below the required %+.4f", g.Improvement, minImprovement))
	}
	if candidate.InvalidRate > baseline.InvalidRate {
		g.Reasons = append(g.Reasons, fmt.Sprintf("invalid-response rate %.4f is above the baseline's %.4f", candidate.InvalidRate, baseline.InvalidRate))
	}
	for _, m := range []Metrics{candidate, baseline} {
		if m.Errors > 0 || m.Unattempted > 0 {
			g.Reasons = append(g.Reasons, fmt.Sprintf("evaluation of %s is incomplete (%d errors, %d unattempted)", m.Model, m.Errors, m.Unattempted))
		}
	}
	g.Passed = len(g.Reasons) == 0
	return g
}

func percentileMs(values []time.Duration, p float64) float64 {
	if len(values) == 0 {
		return 0
	}
	sorted := append([]time.Duration(nil), values...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i] < sorted[j] })
	idx := int(math.Ceil(float64(len(sorted))*p)) - 1
	idx = min(max(idx, 0), len(sorted)-1)
	return round(float64(sorted[idx].Microseconds()) / 1000)
}

func round(v float64) float64 { return math.Round(v*10000) / 10000 }
