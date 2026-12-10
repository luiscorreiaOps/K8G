// Package runbook contains versioned, typed snapshot procedures. Procedures are
// data: only the compiled operation registry can interpret a step.
package runbook

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"io"

	"github.com/luiscorreiaOps/K8G/internal/evidence"
)

const Events = "inspect-related-events"
const Status = "inspect-workload-status"

type Procedure struct {
	ID       string   `json:"id"`
	Version  string   `json:"version"`
	Triggers []string `json:"triggers"`
	Steps    []string `json:"steps"`
}

//go:embed procedures.json
var builtins []byte

// Decode validates data without loading paths, running commands or accepting
// arbitrary instructions. Imported procedures cannot extend the operation set.
func Decode(raw []byte) ([]Procedure, error) {
	if len(raw) > 64<<10 {
		return nil, errors.New("runbooks exceed 64 KiB")
	}
	if err := evidence.RejectDuplicates(raw); err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var list []Procedure
	if err := dec.Decode(&list); err != nil {
		return nil, err
	}
	if dec.Decode(new(any)) != io.EOF {
		return nil, errors.New("trailing runbook data")
	}
	if len(list) == 0 || len(list) > 32 {
		return nil, errors.New("invalid runbook count")
	}
	ids, triggers := map[string]bool{}, map[string]bool{}
	allowed := map[string]bool{"pod.crash-loop": true, "pod.oom-killed": true, "pod.image-pull": true, "pod.pending": true, "workload.unavailable": true, "storage.pvc-pending": true, "service.no-endpoints": true, "event.warning": true}
	for _, p := range list {
		if p.Version != "1" || p.ID == "" || len(p.ID) > 64 || ids[p.ID] || len(p.Triggers) == 0 || len(p.Steps) != 2 {
			return nil, errors.New("invalid runbook identity or shape")
		}
		for _, r := range p.ID {
			if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
				return nil, errors.New("invalid runbook id")
			}
		}
		ids[p.ID] = true
		for _, trigger := range p.Triggers {
			if !allowed[trigger] || triggers[trigger] {
				return nil, errors.New("unknown or ambiguous trigger")
			}
			triggers[trigger] = true
		}
		if !((p.Steps[0] == Events && p.Steps[1] == Status) || (p.Steps[0] == Status && p.Steps[1] == Events)) {
			return nil, errors.New("unknown or repeated operation")
		}
	}
	return list, nil
}

func Lookup(rule string) (Procedure, bool) {
	list, err := Decode(builtins)
	if err != nil {
		return Procedure{}, false
	}
	for _, p := range list {
		for _, trigger := range p.Triggers {
			if trigger == rule {
				return p, true
			}
		}
	}
	return Procedure{}, false
}

// MinSimilarityScore is LookupSimilar's own minimum word-overlap score to
// consider an approximate match trustworthy enough to return at all (a
// plain Jaccard index over "."/"-"-separated tokens, e.g.
// "workload.replicas-not-created" vs "workload.unavailable" share the
// token "workload" out of 5 distinct tokens total: 1/5 = 0.2). Below this,
// LookupSimilar reports no match, same as Lookup.
const MinSimilarityScore = 0.2

// LookupSimilar is this package's own local, real "RAG local com busca
// textual" piece: a plain deterministic word-overlap score over known
// trigger names, no embeddings, no vector store, no model required. It
// is Lookup's EXACT behavior for an exact trigger match (score 1); for
// anything else, it is a new, separate, explicitly-approximate fallback
// -- it never silently substitutes for Lookup (every existing caller of
// Lookup is unaffected; only a caller that explicitly wants this
// approximate fallback, see planner.RunAdaptive, uses it at all).
// matchedTrigger is the known trigger that actually scored highest (NOT
// necessarily rule itself), so a caller can disclose exactly what was
// substituted.
func LookupSimilar(rule string) (p Procedure, matchedTrigger string, score float64, ok bool) {
	if p, ok := Lookup(rule); ok {
		return p, rule, 1, true
	}
	list, err := Decode(builtins)
	if err != nil {
		return Procedure{}, "", 0, false
	}
	ruleTokens := tokenize(rule)
	var best Procedure
	var bestTrigger string
	var bestScore float64
	for _, candidate := range list {
		for _, trigger := range candidate.Triggers {
			if s := jaccard(ruleTokens, tokenize(trigger)); s > bestScore {
				bestScore, best, bestTrigger = s, candidate, trigger
			}
		}
	}
	if bestScore < MinSimilarityScore {
		return Procedure{}, "", 0, false
	}
	return best, bestTrigger, bestScore, true
}

// tokenize splits an analyzer rule name like "pod.crash-loop" into its
// component words (["pod","crash","loop"]) on "." and "-" -- the only
// separators this project's own analyzer names ever use.
func tokenize(rule string) map[string]bool {
	out := map[string]bool{}
	var word []rune
	flush := func() {
		if len(word) > 0 {
			out[string(word)] = true
			word = word[:0]
		}
	}
	for _, r := range rule {
		if r == '.' || r == '-' {
			flush()
			continue
		}
		word = append(word, r)
	}
	flush()
	return out
}

func jaccard(a, b map[string]bool) float64 {
	if len(a) == 0 || len(b) == 0 {
		return 0
	}
	intersection := 0
	for w := range a {
		if b[w] {
			intersection++
		}
	}
	union := len(a) + len(b) - intersection
	if union == 0 {
		return 0
	}
	return float64(intersection) / float64(union)
}
