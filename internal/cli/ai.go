package cli

import (
	"cmp"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/aidataset"
	"github.com/luiscorreiaOps/K8G/internal/aieval"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
	"github.com/luiscorreiaOps/K8G/internal/knowledge"
	"github.com/luiscorreiaOps/K8G/internal/llm/local"
	"github.com/spf13/cobra"
)

// exitPromotionGateFailed is returned by 'ai eval' when a baseline was
// given and the candidate did not pass the promotion gate: the tuned model
// must not be deployed.
const exitPromotionGateFailed = 7

// aiCommand groups the model-foundation tooling: dataset export for
// fine-tuning and the evaluation gate. Neither command reads a cluster.
func aiCommand(out io.Writer, output *string) *cobra.Command {
	root := &cobra.Command{Use: "ai", Short: "Export a fine-tuning dataset and evaluate advisory models against it (knowledge pack " + knowledge.Version() + ")",
		Long: `Build a training dataset for the advisory model and test a model before
you use it. The advisory model is the optional AI that picks the next
query or writes a short note during 'k8g investigate'; K8G's own rules
and gates still decide.

'ai dataset export' turns replayed scenarios, your investigation history
and the built-in knowledge pack (` + knowledge.Version() + `) into JSONL files for
fine-tuning. 'ai eval' scores a model on such a file and, against a
baseline model, tells you whether a tuned model is good enough to deploy.

Neither command reads the cluster. 'ai eval' sends the dataset's prompts
to the models you name, under the same endpoint and egress rules as
'k8g models test'.

See docs/ai/model-foundation.md.`,
		Example: `# Export a dataset from the bundled scenarios
k8g ai dataset export --out ./dataset --scenarios testdata/scenarios.json

# Check that a tuned local model beats its base model
k8g ai eval --dataset ./dataset/validation.jsonl \
  --model-endpoint http://127.0.0.1:11434 --model k8g-tuned \
  --baseline-model qwen2.5:1.5b`}
	dataset := &cobra.Command{Use: "dataset", Short: "Build fine-tuning datasets from K8G data",
		Long: `Build fine-tuning datasets for the advisory model from K8G's own data:
replayed scenarios, investigation history and the knowledge pack.

See docs/ai/model-foundation.md.`}
	dataset.AddCommand(aiDatasetExportCommand(out, output))
	root.AddCommand(dataset, aiEvalCommand(out, output))
	return root
}

func aiDatasetExportCommand(out io.Writer, output *string) *cobra.Command {
	var opts aidataset.Options
	cmd := &cobra.Command{Use: "export", Short: "Write a fine-tuning dataset to a directory",
		Long: `Write train.jsonl, validation.jsonl and manifest.json to --out. Each line
is a chat fine-tuning example (OpenAI chat format) built by the same code
that prompts the model during an investigation, so training matches use.

Examples come from three sources, most trusted first: investigations
saved in --db, scenarios replayed from --scenarios, and synthetic cases
from the knowledge pack. Duplicates and conflicting answers are dropped,
and whole (task, rule) groups are held out for validation so the
validation file measures how a model handles rules it never saw.

The command reads only local files and never contacts a cluster or a
model. Output files are created 0600 and never overwritten; the manifest
records hashes, counts and why examples were dropped.

See docs/ai/model-foundation.md.`,
		Example: `# Export from the bundled replay scenarios
k8g ai dataset export --out ./dataset --scenarios testdata/scenarios.json

# Also learn from saved investigations
k8g ai dataset export --out ./dataset --scenarios testdata/scenarios.json \
  --db incidents.db

# Smaller dataset with a larger validation share
k8g ai dataset export --out ./dataset --scenarios testdata/scenarios.json \
  --max-examples 5000 --validation-ratio 0.2`,
		Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
			if opts.OutDir == "" {
				return fail(2, "ai dataset export requires --out")
			}
			opts.Generator = "k8g " + Version
			m, err := aidataset.Export(opts)
			if err != nil {
				return fail(1, "dataset export failed: "+err.Error())
			}
			return renderAI(out, *output, m, func(w *tabwriter.Writer) {
				fmt.Fprintf(w, "KNOWLEDGE PACK\t%s (sha256 %s)\n", m.KnowledgePack.Version, m.KnowledgePack.SHA256[:12])
				fmt.Fprintf(w, "EXAMPLES\t%d (train %d, validation %d)\n", m.Counts.Total, m.Counts.Train, m.Counts.Validation)
				fmt.Fprintf(w, "BY TASK/SOURCE\t%s\n", joinCounts(m.Counts.ByTaskSource))
				fmt.Fprintf(w, "BY ANSWER\t%s\n", joinCounts(m.Counts.ByExpected))
				fmt.Fprintf(w, "DROPPED\tduplicates %d, conflicts %d, oversized %d, over limit %d, untrusted history %d\n", m.Dropped.Duplicates, m.Dropped.Conflicts, m.Dropped.Oversized, m.Dropped.OverLimit, m.Dropped.HistoryUntrusted)
			})
		}}
	cmd.Flags().StringVar(&opts.OutDir, "out", "", "Directory to write to; created 0700 if missing, and must not already hold dataset files")
	cmd.Flags().StringVar(&opts.DBPath, "db", "", "Incidents database from 'investigate --db'; its clear-cut investigations become examples")
	cmd.Flags().StringArrayVar(&opts.Scenarios, "scenarios", nil, "Bundle file or JSON list of Kubernetes objects to replay; repeatable")
	cmd.Flags().Float64Var(&opts.ValidationRatio, "validation-ratio", 0.1, "Approximate share of examples put in validation.jsonl (0 to 0.5)")
	cmd.Flags().IntVar(&opts.MaxExamples, "max-examples", aidataset.DefaultMaxExamples, fmt.Sprintf("Most examples to write, most trusted sources first (1 to %d)", aidataset.MaxMaxExamples))
	cmd.Flags().IntVar(&opts.HistoryLimit, "history-limit", aidataset.DefaultHistoryLimit, "Most recent investigations to read from --db (1 to 10000)")
	return cmd
}

func aiEvalCommand(out io.Writer, output *string) *cobra.Command {
	var dataset, baselineEndpoint, baselineModel, baselineProfile string
	var timeout, totalTimeout time.Duration
	var maxExamples, concurrency int
	var minImprovement float64
	var skipWarmUp bool
	mf := &modelFlags{}
	cmd := &cobra.Command{Use: "eval", Short: "Score a model on a dataset and gate its promotion",
		Long: `Send every example of an exported dataset to a model and report its
accuracy, how often it abstained or answered invalidly, errors and
latency, per task and per source. Use it to decide whether a model, for
example a fine-tuned one, is good enough to use with 'k8g investigate'.

Name the candidate with --model-endpoint (or --model-provider) and the
model name in --model, or pick a profile with --model-config. To
compare it with a baseline, add --baseline-model, --baseline-endpoint
or --baseline-profile-name. The candidate then passes only if its accuracy
beats the baseline's by at least the --min-improvement margin, it
answers invalidly no more often, and both runs complete.
Otherwise the command exits 7: do not deploy the candidate. Without a
baseline, an incomplete run exits 1.

Requests go only to the models you name, under the same endpoint rules
as 'k8g models test': loopback by default; on-premises or hosted
endpoints need explicit flags and pass the egress guard. The cluster is
never read.

See docs/ai/model-foundation.md.`,
		Example: `# Score a local model on the validation file
k8g ai eval --dataset ./dataset/validation.jsonl \
  --model-endpoint http://127.0.0.1:11434 --model qwen2.5:1.5b

# Gate a tuned model against its base (exit 7 if it is not better)
k8g ai eval --dataset ./dataset/validation.jsonl \
  --model-endpoint http://127.0.0.1:11434 --model k8g-tuned \
  --baseline-model qwen2.5:1.5b --min-improvement 0.02

# Compare a hosted profile with a local one from a profiles file
k8g ai eval --dataset ./dataset/validation.jsonl \
  --model-config models.json --model-profile-name gemini \
  --baseline-profile-name local`,
		Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
			defer mf.setup.close()
			useConfig := mf.setup.configFile != ""
			if mf.cliFlags.name != "" {
				return fail(2, "ai eval measures a model server or hosted provider, not --model-cli: a terminal AI CLI's answers spend the person's subscription")
			}
			if dataset == "" || (!useConfig && (mf.model == "" || (mf.endpoint == "" && mf.conn.provider == ""))) {
				return fail(2, "ai eval requires --dataset and --model-endpoint (or --model-provider) and --model, or --model-config")
			}
			if useConfig && (mf.endpoint != "" || mf.model != "" || mf.conn.set()) {
				return fail(2, "--model-config cannot be combined with --model-endpoint, --model or --model-provider flags")
			}
			if err := checkRequestTimeout("--timeout", timeout); err != nil {
				return fail(2, err.Error())
			}
			var candidate local.Advisor
			candidateName := mf.model
			var err error
			if useConfig {
				candidate, _, err = mf.profileAdvisor("", timeout, "--timeout")
				candidateName = candidate.Model
			} else {
				candidate, err = mf.advisorFor(mf.flagSpec(), mf.model, timeout, "--timeout")
			}
			if err != nil {
				return fail(2, "candidate model: "+err.Error())
			}
			opts := aieval.Options{Dataset: dataset, Candidate: aieval.Target{Name: candidateName, Advisor: candidate}, MaxExamples: maxExamples, Concurrency: concurrency, TotalTimeout: totalTimeout, MinImprovement: minImprovement, SkipWarmUp: skipWarmUp}
			var baseline local.Advisor
			haveBaseline := false
			switch {
			case baselineProfile != "":
				if baselineEndpoint != "" || baselineModel != "" {
					return fail(2, "--baseline-profile-name cannot be combined with --baseline-endpoint or --baseline-model")
				}
				if baseline, _, err = mf.profileAdvisor(baselineProfile, timeout, "--timeout"); err != nil {
					return fail(2, "baseline model: "+err.Error())
				}
				haveBaseline = true
			case baselineEndpoint != "" || baselineModel != "":
				spec := mf.flagSpec()
				model := candidate.Model
				if useConfig {
					return fail(2, "with --model-config, name the baseline with --baseline-profile-name")
				}
				if baselineEndpoint != "" {
					spec.Endpoint = baselineEndpoint
				}
				if baselineModel != "" {
					model = baselineModel
				}
				if spec.Endpoint == mf.endpoint && model == mf.model {
					return fail(2, "the baseline must differ from the candidate in --baseline-endpoint or --baseline-model")
				}
				if baseline, err = mf.advisorFor(spec, model, timeout, "--timeout"); err != nil {
					return fail(2, "baseline model: "+err.Error())
				}
				haveBaseline = true
			}
			if haveBaseline {
				if baseline.CacheScope() == candidate.CacheScope() {
					return fail(2, "the baseline must differ from the candidate")
				}
				opts.Baseline = &aieval.Target{Name: baseline.Model, Advisor: baseline}
				if baseline.Model == candidate.Model {
					opts.Candidate.Name, opts.Baseline.Name = "candidate:"+candidate.Model, "baseline:"+baseline.Model
				}
			}
			rep, err := aieval.Run(cmd.Context(), opts)
			if err != nil {
				return fail(2, "evaluation failed: "+err.Error())
			}
			if err := renderAI(out, *output, rep, func(w *tabwriter.Writer) {
				fmt.Fprintf(w, "DATASET\t%s (%d examples, sha256 %s)\n", rep.Dataset.File, rep.Dataset.Examples, rep.Dataset.SHA256[:12])
				fmt.Fprintf(w, "KNOWLEDGE PACK\t%s\n", rep.KnowledgePack)
				fmt.Fprintln(w, "MODEL\tACCURACY\tABSTAIN\tINVALID\tERRORS\tP50 MS\tP95 MS\tBY TASK\tBY SOURCE")
				rows := []aieval.Metrics{rep.Candidate}
				if rep.Baseline != nil {
					rows = append(rows, *rep.Baseline)
				}
				for _, m := range rows {
					fmt.Fprintf(w, "%s\t%.4f\t%.4f\t%.4f\t%.4f\t%.1f\t%.1f\t%s\t%s\n", m.Model, m.Accuracy, m.AbstainRate, m.InvalidRate, m.ErrorRate, m.LatencyP50Ms, m.LatencyP95Ms, joinBuckets(m.ByTask), joinBuckets(m.BySource))
				}
				if g := rep.Gate; g != nil {
					verdict := "PASS"
					if !g.Passed {
						verdict = "FAIL: " + strings.Join(g.Reasons, "; ")
					}
					fmt.Fprintf(w, "GATE\t%s (improvement %+.4f, required %+.4f)\n", verdict, g.Improvement, g.MinImprovement)
				}
			}); err != nil {
				return err
			}
			if rep.Gate != nil && !rep.Gate.Passed {
				return fail(exitPromotionGateFailed, "promotion gate failed: do not deploy the candidate model")
			}
			if c := rep.Candidate; c.Errors > 0 || c.Unattempted > 0 {
				return fail(1, fmt.Sprintf("evaluation incomplete: %d request errors, %d unattempted examples", c.Errors, c.Unattempted))
			}
			return nil
		}}
	cmd.Flags().StringVar(&dataset, "dataset", "", "JSONL file from 'k8g ai dataset export', normally validation.jsonl")
	mf.registerConnection(cmd, "Candidate model URL, e.g. http://127.0.0.1:8000 (same rules as 'k8g models test')", "Candidate model name, e.g. the fine-tuned adapter's name")
	cmd.Flags().StringVar(&baselineEndpoint, "baseline-endpoint", "", "Baseline model URL, using the candidate's provider settings; defaults to --model-endpoint")
	cmd.Flags().StringVar(&baselineModel, "baseline-model", "", "Baseline model name; defaults to --model")
	cmd.Flags().StringVar(&baselineProfile, "baseline-profile-name", "", "Baseline profile from --model-config, so the two models can use different providers")
	cmd.Flags().BoolVar(&skipWarmUp, "no-warm-up", false, "Skip the one unscored request per model that lets a local server load the model first")
	cmd.Flags().Float64Var(&minImprovement, "min-improvement", 0.02, "Accuracy gain the candidate needs over the baseline, e.g. 0.02 = 2 points; may be negative")
	cmd.Flags().IntVar(&maxExamples, "max-examples", aieval.DefaultMaxExamples, fmt.Sprintf("Number of examples to score, from the start of the file (1 to %d)", aieval.MaxMaxExamples))
	cmd.Flags().IntVar(&concurrency, "concurrency", aieval.DefaultConcurrency, fmt.Sprintf("Requests in flight per model (1 to %d)", aieval.MaxConcurrency))
	cmd.Flags().DurationVar(&totalTimeout, "total-timeout", aieval.DefaultTotalTimeout, fmt.Sprintf("Deadline for the whole run (at most %s); examples not reached count as wrong", aieval.MaxTotalTimeout))
	cmd.Flags().DurationVar(&timeout, "timeout", 15*time.Second, "Timeout per request (1s to 2m); overrides a --model-config profile's timeout when set")
	return cmd
}

// renderAI writes v as JSON or YAML, or calls table for the default format.
func renderAI(out io.Writer, format string, v any, table func(*tabwriter.Writer)) error {
	switch format {
	case "json":
		enc := json.NewEncoder(evidence.JSONWriter(out))
		enc.SetIndent("", "  ")
		return enc.Encode(v)
	case "yaml":
		raw, err := json.Marshal(v)
		if err != nil {
			return err
		}
		if raw, err = safeYAML(raw); err != nil {
			return err
		}
		_, err = out.Write(raw)
		return err
	}
	w := tabwriter.NewWriter(out, 0, 2, 2, ' ', 0)
	table(w)
	return w.Flush()
}

// joinCounts lists the largest count first, then by key.
func joinCounts(m map[string]int) string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.SortFunc(keys, func(a, b string) int {
		return cmp.Or(cmp.Compare(m[b], m[a]), cmp.Compare(a, b))
	})
	parts := make([]string, len(keys))
	for i, k := range keys {
		parts[i] = fmt.Sprintf("%s=%d", k, m[k])
	}
	return strings.Join(parts, " ")
}

// joinBuckets lists buckets by key, so the candidate and baseline rows
// name them in the same order.
func joinBuckets(m map[string]aieval.Bucket) string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, len(keys))
	for i, k := range keys {
		parts[i] = fmt.Sprintf("%s=%.2f", k, m[k].Accuracy)
	}
	return strings.Join(parts, " ")
}
