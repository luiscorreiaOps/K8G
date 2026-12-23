// Package aidataset exports a supervised fine-tuning dataset for the
// advisory model from K8G's own data: replayed scenarios, stored
// investigation outcomes and examples derived from the knowledge pack.
//
// Every prompt is built by the code used at inference
// (planner.BuildChoice and knowledge.ExplainPrompt), so a model trained on
// the export sees exactly what it will see in production. Files are JSONL in
// the OpenAI chat fine-tuning shape ({"messages": [...]}) plus a "metadata"
// object the trainer strips; nothing leaves the machine.
package aidataset

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/evidence"
	"github.com/luiscorreiaOps/K8G/internal/knowledge"
)

// SchemaVersion of the example metadata and the manifest.
const SchemaVersion = "k8g.io/v1alpha1"

// Tasks, sources and label bases recorded in Metadata.
const (
	TaskChoose  = "choose"
	TaskExplain = "explain"

	SourceHistory   = "history"
	SourceReplay    = "replay"
	SourceSynthetic = "synthetic"

	BasisInvestigationOutcome = "investigation-outcome"
	BasisEvaluator            = "evaluator"
	BasisKnowledgePack        = "knowledge-pack"
	BasisNoDiscrimination     = "no-discriminating-evidence"
)

// Size bounds for one example. They match the inference caps: Choose
// prompts are capped at 4096 bytes by the advisor, Explain prompts at
// knowledge.MaxExplainPromptBytes.
const (
	MaxSystemBytes    = 1024
	MaxChooseUser     = 4096
	MaxExplainUser    = knowledge.MaxExplainPromptBytes
	MaxAssistantBytes = 1024

	DefaultMaxExamples  = 20000
	MaxMaxExamples      = 100000
	DefaultHistoryLimit = 5000
	MaxValidationRatio  = 0.5
)

// File names written to the output directory.
const (
	TrainFile      = "train.jsonl"
	ValidationFile = "validation.jsonl"
	ManifestFile   = "manifest.json"
)

// sourcePriority decides which example survives when two sources produce
// the same prompt with different answers: observed outcomes beat replayed
// scenarios, which beat pack-derived examples.
var sourcePriority = map[string]int{SourceHistory: 3, SourceReplay: 2, SourceSynthetic: 1}

// Message is one chat message.
type Message struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

// Metadata describes an example for evaluation and auditing. Trainers
// must not feed it to the model.
type Metadata struct {
	SchemaVersion string   `json:"schemaVersion"`
	ID            string   `json:"id"`
	Task          string   `json:"task"`
	Source        string   `json:"source"`
	Basis         string   `json:"basis"`
	Rule          string   `json:"rule"`
	Labels        []string `json:"labels,omitempty"`
	Expected      string   `json:"expected"`
	Keywords      []string `json:"keywords,omitempty"`
	KnowledgePack string   `json:"knowledgePack"`
}

// Example is one JSONL line.
type Example struct {
	Messages []Message `json:"messages"`
	Metadata Metadata  `json:"metadata"`
}

// Options configure Export.
type Options struct {
	OutDir string
	// DBPath is an optional incidents database (investigation_history).
	DBPath string
	// Scenarios are bundle files or Kubernetes object lists to replay.
	Scenarios       []string
	ValidationRatio float64
	MaxExamples     int
	HistoryLimit    int
	// Generator names the producing binary, e.g. "k8g 1.2.3".
	Generator string
	Now       func() time.Time
}

// FileInfo describes one written data file.
type FileInfo struct {
	SHA256   string `json:"sha256"`
	Bytes    int64  `json:"bytes"`
	Examples int    `json:"examples"`
}

// Manifest is written next to the data files. Trainers refuse to run
// without it.
type Manifest struct {
	SchemaVersion string    `json:"schemaVersion"`
	Kind          string    `json:"kind"`
	Generator     string    `json:"generator"`
	GeneratedAt   time.Time `json:"generatedAt"`
	Format        string    `json:"format"`
	KnowledgePack struct {
		Version string `json:"version"`
		SHA256  string `json:"sha256"`
	} `json:"knowledgePack"`
	Settings Settings            `json:"settings"`
	Files    map[string]FileInfo `json:"files"`
	Counts   Counts              `json:"counts"`
	Dropped  Dropped             `json:"dropped"`
}

// Settings records how the dataset was generated.
type Settings struct {
	ValidationRatio float64  `json:"validationRatio"`
	Split           string   `json:"split"`
	MaxExamples     int      `json:"maxExamples"`
	HistoryLimit    int      `json:"historyLimit"`
	Scenarios       []string `json:"scenarios"`
	Database        bool     `json:"database"`
	MaxSystemBytes  int      `json:"maxSystemBytes"`
	MaxChooseUser   int      `json:"maxChooseUserBytes"`
	MaxExplainUser  int      `json:"maxExplainUserBytes"`
	MaxAssistant    int      `json:"maxAssistantBytes"`
}

// Counts summarizes the written examples.
type Counts struct {
	Total      int            `json:"total"`
	Train      int            `json:"train"`
	Validation int            `json:"validation"`
	ByTask     map[string]int `json:"byTask"`
	BySource   map[string]int `json:"bySource"`
	// ByTaskSource is keyed "task/source".
	ByTaskSource map[string]int `json:"byTaskSource"`
	ByBasis      map[string]int `json:"byBasis"`
	// ByExpected counts Choose answers (labels and ABSTAIN).
	ByExpected map[string]int `json:"byExpected"`
}

// Dropped counts candidates that were not written and why.
type Dropped struct {
	Duplicates          int `json:"duplicates"`
	Conflicts           int `json:"conflicts"`
	Oversized           int `json:"oversized"`
	OverLimit           int `json:"overLimit"`
	HistoryUntrusted    int `json:"historyUntrusted"`
	HistoryUndecodable  int `json:"historyUndecodable"`
	RedactedAndKept     int `json:"redactedAndKept"`
	ScenarioFindingsCap int `json:"scenarioFindingsCap"`
}

// Export builds the dataset and writes train.jsonl, validation.jsonl and
// manifest.json into opts.OutDir, which may exist but must not already
// contain those files.
func Export(opts Options) (Manifest, error) {
	if opts.OutDir == "" {
		return Manifest{}, errors.New("an output directory is required")
	}
	if opts.ValidationRatio < 0 || opts.ValidationRatio > MaxValidationRatio || math.IsNaN(opts.ValidationRatio) {
		return Manifest{}, fmt.Errorf("validation ratio must be between 0 and %.1f", MaxValidationRatio)
	}
	if opts.MaxExamples == 0 {
		opts.MaxExamples = DefaultMaxExamples
	}
	if opts.MaxExamples < 1 || opts.MaxExamples > MaxMaxExamples {
		return Manifest{}, fmt.Errorf("max examples must be between 1 and %d", MaxMaxExamples)
	}
	if opts.HistoryLimit == 0 {
		opts.HistoryLimit = DefaultHistoryLimit
	}
	if opts.HistoryLimit < 1 || opts.HistoryLimit > 10000 {
		return Manifest{}, errors.New("history limit must be between 1 and 10000")
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	for _, name := range []string{TrainFile, ValidationFile, ManifestFile} {
		if _, err := os.Lstat(filepath.Join(opts.OutDir, name)); err == nil {
			return Manifest{}, fmt.Errorf("%s already exists in the output directory; choose an empty directory", name)
		}
	}
	var dropped Dropped
	var candidates []Example
	if opts.DBPath != "" {
		examples, err := fromHistory(opts.DBPath, opts.HistoryLimit, &dropped)
		if err != nil {
			return Manifest{}, err
		}
		candidates = append(candidates, examples...)
	}
	for _, path := range opts.Scenarios {
		examples, err := fromScenario(path, &dropped)
		if err != nil {
			return Manifest{}, fmt.Errorf("scenario %s: %w", filepath.Base(path), err)
		}
		candidates = append(candidates, examples...)
	}
	candidates = append(candidates, synthetic()...)
	kept := finalize(candidates, opts.MaxExamples, &dropped)
	train, validation := split(kept, opts.ValidationRatio)
	if err := os.MkdirAll(opts.OutDir, 0o700); err != nil {
		return Manifest{}, err
	}
	m := Manifest{SchemaVersion: SchemaVersion, Kind: "AIDatasetManifest", Generator: opts.Generator, GeneratedAt: opts.Now().UTC().Truncate(time.Second), Format: "openai-chat-jsonl", Files: map[string]FileInfo{}}
	m.KnowledgePack.Version = knowledge.Version()
	m.KnowledgePack.SHA256 = knowledge.SHA256()
	scenarios := make([]string, 0, len(opts.Scenarios))
	for _, s := range opts.Scenarios {
		// Base names only: the manifest may travel with the dataset and
		// must not reveal local paths.
		scenarios = append(scenarios, filepath.Base(s))
	}
	m.Settings = Settings{ValidationRatio: opts.ValidationRatio, Split: SplitMethod, MaxExamples: opts.MaxExamples, HistoryLimit: opts.HistoryLimit, Scenarios: scenarios, Database: opts.DBPath != "", MaxSystemBytes: MaxSystemBytes, MaxChooseUser: MaxChooseUser, MaxExplainUser: MaxExplainUser, MaxAssistant: MaxAssistantBytes}
	for name, set := range map[string][]Example{TrainFile: train, ValidationFile: validation} {
		info, err := writeJSONL(filepath.Join(opts.OutDir, name), set)
		if err != nil {
			return Manifest{}, err
		}
		m.Files[name] = info
	}
	m.Counts = count(kept, len(train), len(validation))
	m.Dropped = dropped
	var raw bytes.Buffer
	enc := json.NewEncoder(&raw)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(m); err != nil {
		return Manifest{}, err
	}
	if err := writeExclusive(filepath.Join(opts.OutDir, ManifestFile), raw.Bytes()); err != nil {
		return Manifest{}, err
	}
	return m, nil
}

// newExample assembles, redacts and bounds an example. It returns false
// when a message exceeds its bound.
func newExample(task, source, basis, rule, system, user, assistant string, labels, keywords []string, dropped *Dropped) (Example, bool) {
	msgs := []Message{{Role: "system", Content: system}, {Role: "user", Content: user}, {Role: "assistant", Content: assistant}}
	for i := range msgs {
		// The builders already clean their inputs; redaction here is
		// defense in depth for anything a future source might add.
		if red := evidence.RedactLine(msgs[i].Content); red != msgs[i].Content {
			msgs[i].Content = red
			dropped.RedactedAndKept++
		}
	}
	userCap := MaxChooseUser
	if task == TaskExplain {
		userCap = MaxExplainUser
	}
	if msgs[0].Content == "" || msgs[1].Content == "" || msgs[2].Content == "" || len(msgs[0].Content) > MaxSystemBytes || len(msgs[1].Content) > userCap || len(msgs[2].Content) > MaxAssistantBytes {
		dropped.Oversized++
		return Example{}, false
	}
	sum := sha256.Sum256([]byte(task + "\x00" + msgs[0].Content + "\x00" + msgs[1].Content))
	return Example{Messages: msgs, Metadata: Metadata{SchemaVersion: SchemaVersion, ID: hex.EncodeToString(sum[:]), Task: task, Source: source, Basis: basis, Rule: rule, Labels: labels, Expected: assistant, Keywords: keywords, KnowledgePack: knowledge.Ref()}}, true
}

// finalize deduplicates by prompt, resolves conflicting answers by source
// priority (dropping ties), applies the size limit and sorts by ID.
func finalize(candidates []Example, maxExamples int, dropped *Dropped) []Example {
	type slot struct {
		ex       Example
		poisoned bool
	}
	byID := map[string]*slot{}
	for _, ex := range candidates {
		cur, ok := byID[ex.Metadata.ID]
		if !ok {
			byID[ex.Metadata.ID] = &slot{ex: ex}
			continue
		}
		if cur.ex.Metadata.Expected == ex.Metadata.Expected {
			dropped.Duplicates++
			if sourcePriority[ex.Metadata.Source] > sourcePriority[cur.ex.Metadata.Source] {
				cur.ex = ex
			}
			continue
		}
		dropped.Conflicts++
		switch np, cp := sourcePriority[ex.Metadata.Source], sourcePriority[cur.ex.Metadata.Source]; {
		case np > cp:
			cur.ex, cur.poisoned = ex, false
		case np == cp:
			// Same trust, different answers for the same prompt: neither
			// can be taught.
			cur.poisoned = true
		}
	}
	out := make([]Example, 0, len(byID))
	for _, s := range byID {
		if s.poisoned {
			continue
		}
		out = append(out, s.ex)
	}
	sort.Slice(out, func(i, j int) bool {
		pi, pj := sourcePriority[out[i].Metadata.Source], sourcePriority[out[j].Metadata.Source]
		if pi != pj {
			return pi > pj
		}
		return out[i].Metadata.ID < out[j].Metadata.ID
	})
	if len(out) > maxExamples {
		dropped.OverLimit += len(out) - maxExamples
		out = out[:maxExamples]
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Metadata.ID < out[j].Metadata.ID })
	return out
}

// SplitMethod describes split; the manifest records it in Settings.Split.
const SplitMethod = "group-holdout/v1: whole (metadata.task, metadata.rule) groups go to validation; groups in order of sha256(\"split\\x00\"+task+\"\\x00\"+rule), each joining when that brings the validation count closer to ratio*total; at least one group when there are two or more"

// splitGroup is the unit the split holds out: every example of one task
// for one rule. Synthetic examples of a rule differ only in observation
// counts, so splitting single examples would leave a near-duplicate of
// almost every validation example in train.
func splitGroup(md Metadata) string { return md.Task + "\x00" + md.Rule }

// split assigns whole groups to validation (see SplitMethod), so the
// validation set measures generalization to rules the model was not
// trained on. It depends only on the examples, not on their order; the
// returned slices keep the input order.
func split(examples []Example, ratio float64) (train, validation []Example) {
	if ratio <= 0 {
		return examples, nil
	}
	sizes := map[string]int{}
	for _, ex := range examples {
		sizes[splitGroup(ex.Metadata)]++
	}
	type group struct{ key, hash string }
	groups := make([]group, 0, len(sizes))
	for key := range sizes {
		sum := sha256.Sum256([]byte("split\x00" + key))
		groups = append(groups, group{key, hex.EncodeToString(sum[:])})
	}
	sort.Slice(groups, func(i, j int) bool {
		if groups[i].hash != groups[j].hash {
			return groups[i].hash < groups[j].hash
		}
		return groups[i].key < groups[j].key
	})
	target := ratio * float64(len(examples))
	held := map[string]bool{}
	count := 0
	for _, g := range groups {
		if next := count + sizes[g.key]; math.Abs(float64(next)-target) < math.Abs(float64(count)-target) {
			held[g.key], count = true, next
		}
	}
	// Every group may be larger than twice the target; hold out the first
	// one anyway so validation is not empty. Train keeps the others, and
	// the greedy rule never takes everything (count stays below 2*target,
	// at most the total, since ratio <= MaxValidationRatio).
	if len(held) == 0 && len(groups) > 1 {
		held[groups[0].key] = true
	}
	for _, ex := range examples {
		if held[splitGroup(ex.Metadata)] {
			validation = append(validation, ex)
		} else {
			train = append(train, ex)
		}
	}
	return train, validation
}

func count(examples []Example, train, validation int) Counts {
	c := Counts{Total: len(examples), Train: train, Validation: validation, ByTask: map[string]int{}, BySource: map[string]int{}, ByTaskSource: map[string]int{}, ByBasis: map[string]int{}, ByExpected: map[string]int{}}
	for _, ex := range examples {
		md := ex.Metadata
		c.ByTask[md.Task]++
		c.BySource[md.Source]++
		c.ByTaskSource[md.Task+"/"+md.Source]++
		c.ByBasis[md.Basis]++
		if md.Task == TaskChoose {
			c.ByExpected[md.Expected]++
		}
	}
	return c
}

func writeJSONL(path string, examples []Example) (FileInfo, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	for _, ex := range examples {
		if err := enc.Encode(ex); err != nil {
			return FileInfo{}, err
		}
	}
	if err := writeExclusive(path, buf.Bytes()); err != nil {
		return FileInfo{}, err
	}
	sum := sha256.Sum256(buf.Bytes())
	return FileInfo{SHA256: hex.EncodeToString(sum[:]), Bytes: int64(buf.Len()), Examples: len(examples)}, nil
}

// writeExclusive creates path with mode 0600, failing if it exists.
func writeExclusive(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

// validRule bounds rule IDs read from storage before they reach a prompt.
func validRule(rule string) bool {
	if rule == "" || len(rule) > 96 {
		return false
	}
	return strings.IndexFunc(rule, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '.' || r == '-' || r == ':')
	}) < 0
}
