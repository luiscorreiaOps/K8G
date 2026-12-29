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
	"strings"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
)

// Compiled operations a Procedure step may name.
const Events = "inspect-related-events"
const Status = "inspect-workload-status"

// Topology inspects resources adjacent to the target (owning controller,
// scheduling Node, selecting Services; see internal/graph.Neighbors), not
// the target itself. A Procedure may declare it as one of its two Steps.
// The adaptive planner also explores whichever of the three operations the
// matched Procedure did not declare.
const Topology = "inspect-related-topology"

// PreconditionNoRelatedEvents selects a variant only when the already
// collected evidence has no Event regarding the target. It is the only
// precondition besides "" (the trigger's default procedure).
const PreconditionNoRelatedEvents = "no-related-events"

// ExternalRulePrefix starts the analyzer IDs of findings from external
// analyzers (internal/extanalyzer). Lookup, SelectVariant and LookupSimilar
// never match such a rule, so an external finding cannot select a typed
// procedure, even approximately.
const ExternalRulePrefix = domain.ExternalAnalyzerPrefix

// LocalRulePrefix starts the analyzer IDs of findings from a cluster's
// local declarative rules (internal/localrules). They are advisory like
// external findings.
const LocalRulePrefix = domain.LocalRulePrefix

// Advisory reports whether rule comes from outside K8G's built-in
// analyzers (an external analyzer or a local rule). Such a finding never
// selects a typed procedure, a remediation operation or a model prompt.
func Advisory(rule string) bool {
	return domain.AdvisoryAnalyzer(rule)
}

func isExternal(rule string) bool { return Advisory(rule) }

// Procedure is a versioned runbook: the analyzer triggers it applies to and
// the two compiled operations it runs.
type Procedure struct {
	ID       string   `json:"id"`
	Version  string   `json:"version"`
	Triggers []string `json:"triggers"`
	Steps    []string `json:"steps"`
	// Precondition marks a conditional variant of the trigger's default
	// procedure (see SelectVariant). Only compiled values are accepted.
	Precondition string `json:"precondition,omitempty"`
}

// Facts are deterministic properties of the already collected evidence,
// used by SelectVariant. They never come from a new probe or a model.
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
	// A trigger may be shared by several procedures only with distinct
	// Preconditions; a duplicate pair would make selection ambiguous.
	triggerPreconditions := map[string]map[string]bool{}
	allowed := map[string]bool{"pod.crash-loop": true, "pod.oom-killed": true, "pod.evicted": true, "pod.no-space-left": true, "pod.read-only-filesystem": true, "pod.too-many-open-files": true, "pod.image-pull": true, "pod.container-config-error": true, "pod.pending": true, "workload.unavailable": true, "storage.pvc-pending": true, "service.no-endpoints": true, "event.warning": true,
		"pod.dns-resolution-failure": true, "networkpolicy.blocks-dns-egress": true, "coredns.unavailable": true, "pod.node-disrupting": true, "pod.on-unready-node": true, "node.interruption": true, "poddisruptionbudget.blocking-disruptions": true, "hpa.unable-to-scale": true, "hpa.at-ceiling-above-target": true, "quota.exceeded": true, "change.preceded-failure": true, "pod.probe-failing": true, "pod.not-ready": true}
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

// Lookup returns the trigger's default procedure (Precondition == ""),
// never a conditional variant.
func Lookup(rule string) (Procedure, bool) {
	if isExternal(rule) {
		return Procedure{}, false
	}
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

// ByID returns the built-in procedure (default or variant) with id.
func ByID(id string) (Procedure, bool) {
	list, err := Decode(builtins)
	if err != nil {
		return Procedure{}, false
	}
	for _, p := range list {
		if p.ID == id {
			return p, true
		}
	}
	return Procedure{}, false
}

// SelectVariant returns a variant for rule whose Precondition facts
// satisfies, or else the default procedure. precondition names the variant
// chosen ("" for the default). Matching is exact; see LookupSimilar for
// approximate matches.
func SelectVariant(rule string, facts Facts) (p Procedure, precondition string, ok bool) {
	if isExternal(rule) {
		return Procedure{}, "", false
	}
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

// MinSimilarityScore is the minimum Jaccard index over "."/"-" tokens for
// LookupSimilar to return a match. For example
// "workload.replicas-not-created" and "workload.unavailable" share 1 of 4
// tokens ("not" is ignored): 0.25.
const MinSimilarityScore = 0.2

// ignoredTokens carry no failure mode: "pod.not-ready" and
// "gateway.not-accepted" have nothing in common.
var ignoredTokens = map[string]bool{"not": true, "no": true}

// LookupSimilar returns Lookup's result with score 1 on an exact match, and
// otherwise the procedure whose trigger, for the same resource prefix, has
// the highest token overlap with rule (no embeddings or model). A rule
// about one resource never borrows another resource's runbook: a NotReady
// Node is not a failing Pod probe. matchedTrigger is that trigger, so
// callers can disclose the substitution.
func LookupSimilar(rule string) (p Procedure, matchedTrigger string, score float64, ok bool) {
	if isExternal(rule) {
		return Procedure{}, "", 0, false
	}
	if p, ok := Lookup(rule); ok {
		return p, rule, 1, true
	}
	list, err := Decode(builtins)
	if err != nil {
		return Procedure{}, "", 0, false
	}
	prefix, _, _ := strings.Cut(rule, ".")
	ruleTokens := tokenize(rule)
	var best Procedure
	var bestTrigger string
	var bestScore float64
	for _, candidate := range list {
		for _, trigger := range candidate.Triggers {
			if !strings.HasPrefix(trigger, prefix+".") {
				continue
			}
			if s := jaccard(ruleTokens, tokenize(trigger)); s > bestScore {
				bestScore, best, bestTrigger = s, candidate, trigger
			}
		}
	}
	if bestScore < MinSimilarityScore {
		return Procedure{}, "", 0, false
	}
	if prefixOnly(rule, bestTrigger) && proceduresWithPrefix(list, rule) > 1 {
		// Sharing only the resource prefix ("pod.") says nothing about the
		// failure mode when several procedures cover that resource: a
		// failing probe is not a scheduling problem. The generic fallback
		// is safer than a confident-looking wrong runbook.
		return Procedure{}, "", 0, false
	}
	return best, bestTrigger, bestScore, true
}

// prefixOnly reports whether rule and trigger share no token besides their
// first segment, the resource kind ("pod" in "pod.probe-failing").
func prefixOnly(rule, trigger string) bool {
	prefix, _, _ := strings.Cut(rule, ".")
	shared := 0
	t := tokenize(trigger)
	for w := range tokenize(rule) {
		if t[w] && w != prefix {
			shared++
		}
	}
	return shared == 0
}

// proceduresWithPrefix counts the procedures with a trigger in the same
// resource prefix as rule.
func proceduresWithPrefix(list []Procedure, rule string) int {
	prefix, _, _ := strings.Cut(rule, ".")
	ids := map[string]bool{}
	for _, p := range list {
		for _, trigger := range p.Triggers {
			if strings.HasPrefix(trigger, prefix+".") {
				ids[p.ID] = true
			}
		}
	}
	return len(ids)
}

// tokenize splits a rule name such as "pod.crash-loop" on "." and "-".
func tokenize(rule string) map[string]bool {
	out := map[string]bool{}
	var word []rune
	flush := func() {
		if len(word) > 0 && !ignoredTokens[string(word)] {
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
