// Package runbook contains versioned, typed snapshot procedures. Procedures are
// data: only the compiled operation registry can interpret a step.
package runbook

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"github.com/luiscorreiaOps/K8G/internal/evidence"
)

const Events = "inspect-related-events"
const Status = "inspect-workload-status"

// Topology is a third compiled operation, distinct from Events/Status:
// evidence for resources topologically NEIGHBORING the investigation's
// own target (its owning controller, the Node it is scheduled on, a
// Service selecting it -- see internal/graph.Neighbors), never the
// target's own evidence (Status) or Event evidence about it (Events). A
// Procedure MAY declare it as one of its own two Steps, in place of
// either Events or Status (see service-no-endpoints-topology in
// procedures.json for a builtin example) -- planner.run honors that
// choice in every mode, typed or adaptive. planner.RunAdaptive ALSO
// always explores whichever one of these three compiled ops a matched
// Procedure did NOT declare, as a genuine extra candidate on top of the
// Procedure's own two -- Topology only when the Procedure stuck to the
// Events/Status default, same as before this field could name it
// directly.
const Topology = "inspect-related-topology"

// PreconditionNoRelatedEvents is the one fixed, compiled-in precondition
// a Procedure may declare today: "select this variant only when the
// investigation's own target has NO related Event evidence already
// collected" -- a real, if narrow, deterministic fact about the
// ALREADY-collected evidence bundle (never a new query), used by
// SelectVariant to choose a more useful step order for a trigger's first
// probe without needing the adaptive information-gain reorder or any
// model call at all. Exactly one other value is valid: "" (no
// precondition -- the trigger's own default/fallback procedure).
const PreconditionNoRelatedEvents = "no-related-events"

type Procedure struct {
	ID       string   `json:"id"`
	Version  string   `json:"version"`
	Triggers []string `json:"triggers"`
	Steps    []string `json:"steps"`
	// Precondition (omitempty) distinguishes multiple procedures sharing
	// the SAME trigger as conditional variants of one another -- see
	// SelectVariant. Empty means "the trigger's own default procedure",
	// Lookup's exact same behavior as before this field existed. Only a
	// fixed, compiled-in vocabulary is accepted (PreconditionNoRelatedEvents
	// today); an unrecognized value is rejected by Decode, same "only the
	// compiled operation registry can interpret" discipline as Steps.
	Precondition string `json:"precondition,omitempty"`
}

// Facts are deterministic properties of an investigation's ALREADY
// collected evidence bundle, computed once by the caller (see
// planner.run) and passed to SelectVariant -- never derived from a new
// probe, never from a model.
type Facts struct {
	// HasRelatedEvents is true when the bundle already has at least one
	// Event observation regarding the investigation's own target.
	HasRelatedEvents bool
}

func satisfies(precondition string, facts Facts) bool {
	switch precondition {
	case PreconditionNoRelatedEvents:
		return !facts.HasRelatedEvents
	default:
		return false
	}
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
	ids := map[string]bool{}
	allowedSteps := map[string]bool{Events: true, Status: true, Topology: true}
	// triggerPreconditions tracks, per trigger, which Precondition values
	// have already claimed it -- a trigger MAY be shared by more than one
	// Procedure now (conditional variants), but never by two with the
	// SAME Precondition (that would be a genuinely ambiguous selection,
	// not a real variant), and a plain duplicate trigger entry with no
	// Precondition at all (the old, pre-variant shape) stays rejected
	// exactly as before.
	triggerPreconditions := map[string]map[string]bool{}
	allowed := map[string]bool{"pod.crash-loop": true, "pod.oom-killed": true, "pod.image-pull": true, "pod.pending": true, "workload.unavailable": true, "storage.pvc-pending": true, "service.no-endpoints": true, "event.warning": true}
	allowedPreconditions := map[string]bool{"": true, PreconditionNoRelatedEvents: true}
	for _, p := range list {
		if p.Version != "1" || p.ID == "" || len(p.ID) > 64 || ids[p.ID] || len(p.Triggers) == 0 || len(p.Steps) != 2 || !allowedPreconditions[p.Precondition] {
			return nil, errors.New("invalid runbook identity or shape")
		}
		for _, r := range p.ID {
			if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
				return nil, errors.New("invalid runbook id")
			}
		}
		ids[p.ID] = true
		for _, trigger := range p.Triggers {
			if !allowed[trigger] {
				return nil, errors.New("unknown or ambiguous trigger")
			}
			if triggerPreconditions[trigger] == nil {
				triggerPreconditions[trigger] = map[string]bool{}
			}
			if triggerPreconditions[trigger][p.Precondition] {
				return nil, errors.New("unknown or ambiguous trigger")
			}
			triggerPreconditions[trigger][p.Precondition] = true
		}
		if p.Steps[0] == p.Steps[1] || !allowedSteps[p.Steps[0]] || !allowedSteps[p.Steps[1]] {
			return nil, errors.New("unknown or repeated operation")
		}
	}
	for trigger, preconditions := range triggerPreconditions {
		if !preconditions[""] {
			return nil, fmt.Errorf("trigger %q has no default procedure", trigger)
		}
	}
	return list, nil
}

// Lookup returns the trigger's own default procedure (Precondition == "")
// -- a conditional variant (see SelectVariant) is never returned here,
// regardless of its position in the embedded registry, so every existing
// caller of Lookup keeps the exact same behavior it always had, whether
// or not a trigger has gained variants since.
func Lookup(rule string) (Procedure, bool) {
	list, err := Decode(builtins)
	if err != nil {
		return Procedure{}, false
	}
	for _, p := range list {
		if p.Precondition != "" {
			continue
		}
		for _, trigger := range p.Triggers {
			if trigger == rule {
				return p, true
			}
		}
	}
	return Procedure{}, false
}

// SelectVariant is Lookup plus real, deterministic, evidence-based
// variant selection: if any OTHER procedure shares rule as a trigger with
// a non-empty Precondition that facts satisfies, that variant is
// returned instead of the trigger's own default procedure -- precondition
// discloses which one (empty string means the default was used, same
// procedure Lookup itself would have returned). Never an approximate
// match (see LookupSimilar for that, a wholly separate, explicitly-
// fuzzy fallback); an exact trigger with no matching variant still
// falls back to the plain default, same as Lookup.
func SelectVariant(rule string, facts Facts) (p Procedure, precondition string, ok bool) {
	list, err := Decode(builtins)
	if err != nil {
		return Procedure{}, "", false
	}
	var def Procedure
	haveDefault := false
	for _, cand := range list {
		for _, trigger := range cand.Triggers {
			if trigger != rule {
				continue
			}
			if cand.Precondition == "" {
				def, haveDefault = cand, true
				continue
			}
			if satisfies(cand.Precondition, facts) {
				return cand, cand.Precondition, true
			}
		}
	}
	if haveDefault {
		return def, "", true
	}
	return Procedure{}, "", false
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
