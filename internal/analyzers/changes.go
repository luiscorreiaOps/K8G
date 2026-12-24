package analyzers

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/changes"
	"github.com/luiscorreiaOps/K8G/internal/domain"
)

// precededFailure is one change.preceded-failure finding: the ownership root
// of failing findings, and the changes that preceded their first failure
// signal within changes.DefaultWindow.
type precededFailure struct {
	root        domain.Evidence
	explanation string
	next        string
	confidence  string
	refs        []string
	// disrupted is true when a Node change or Pod disruption is among the
	// changes (see lowerAfterDisruption).
	disrupted bool
	// scope is the root and what it owns, selects or routes to, kept
	// when disrupted.
	scope map[string]bool
}

// changeNextSteps are read-only next steps by the kind of the change closest
// to the failure. %s is the root's "kind/name -n namespace".
var changeNextSteps = map[string]string{
	changes.KindRollout:    "Compare the new ReplicaSet's pod template with the previous revision (kubectl rollout history %s) and check whether only Pods of the new revision fail; consider kubectl rollout undo only after confirming the change is responsible.",
	changes.KindScale:      "Check which ReplicaSet was scaled and whether only Pods of the newest revision fail (kubectl rollout history %s); consider kubectl rollout undo only after confirming a rollout is responsible.",
	changes.KindAutoscale:  "Compare the HorizontalPodAutoscaler's replica counts before and after the rescale with the failure time; scaling often responds to load rather than causing a failure.",
	changes.KindNode:       "Inspect the Node's events and conditions around the change and whether the failing Pods ran on it; Pods evicted after a cordon or drain are expected to be rescheduled.",
	changes.KindGitOps:     "Inspect what the Flux object's latest applied revision changed in this workload before reverting it in source control.",
	changes.KindCreated:    "The object was created shortly before the failure; check its initial configuration rather than looking for a regression.",
	changes.KindDisruption: "Check whether the failing Pods were rescheduled after an eviction or drain (Node events, PodDisruptionBudgets, spare capacity); the disruption is context and may resolve once Pods are placed again.",
}

// findPrecededFailures returns, per ownership root of a warning or critical
// finding, the changes within changes.DefaultWindow before the root scope's
// first failure signal. Roots without such changes, or not observed, get
// none.
func findPrecededFailures(b domain.Bundle, r domain.Report) []precededFailure {
	evidenceByKey := map[string]domain.Evidence{}
	for _, e := range b.Evidence {
		evidenceByKey[e.Observation.Ref.Key()] = e
	}
	set := changes.NewSet(b, r.Topology, r.Findings)
	roots := map[string]bool{}
	for _, f := range r.Findings {
		if f.Severity != "warning" && f.Severity != "critical" {
			continue
		}
		key := f.Resource.Key()
		if e, ok := evidenceByKey[key]; ok && f.Resource.Kind == "Event" && e.Observation.Regarding != nil {
			key = e.Observation.Regarding.Key()
		}
		roots[set.Root(key)] = true
	}
	keys := make([]string, 0, len(roots))
	for k := range roots {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var out []precededFailure
	for _, key := range keys {
		root, ok := evidenceByKey[key]
		if !ok || root.Observation.Ref.Kind == "Event" {
			continue
		}
		view := set.ForTarget(key, changes.DefaultWindow)
		if view == nil {
			continue
		}
		// A workload created within the window failed from the start: its
		// own creation and first ReplicaSet are not changes that preceded
		// a failure (the same filter the evaluator's hypotheses use).
		view.Changes = set.Suspects(view)
		if len(view.Changes) == 0 {
			continue
		}
		closest := view.Changes[len(view.Changes)-1]
		before := time.Duration(closest.BeforeFailureSeconds) * time.Second
		ref := root.Observation.Ref
		target := strings.ToLower(ref.Kind) + "/" + ref.Name
		if ref.Namespace != "" {
			target += " -n " + ref.Namespace
		}
		next := changeNextSteps[closest.Kind]
		if strings.Contains(next, "%s") {
			next = fmt.Sprintf(next, target)
		}
		refs := append([]string{}, view.FirstFailureEvidenceRefs...)
		disrupted := false
		for _, c := range view.Changes {
			refs = append(refs, c.EvidenceRefs...)
			disrupted = disrupted || (c.Kind == changes.KindNode && !changes.Recovery(c)) || c.Kind == changes.KindDisruption
		}
		var scope map[string]bool
		if disrupted {
			scope = set.Related(key)
		}
		out = append(out, precededFailure{
			scope: scope,
			root:  root,
			explanation: fmt.Sprintf("Changes preceded the first failure signal at %s: %d within %s, the closest %s before (%s %s: %s). Timing only, not causal proof.",
				view.FirstFailureAt, len(view.Changes), view.Window, before, closest.Resource.Kind, closest.Resource.Name, closest.Summary),
			next:       next,
			confidence: changes.Proximity(before),
			refs:       uniqueStrings(refs),
			disrupted:  disrupted,
		})
	}
	return out
}

// disruptionSensitive are failure rules that a preceding Node cordon,
// drain or Pod eviction can explain as transient rescheduling.
var disruptionSensitive = map[string]bool{"workload.unavailable": true, "pod.pending": true, "pod.unschedulable": true, "pod.not-ready": true}

// lowerAfterDisruption lowers the confidence of disruption-sensitive
// findings in the scope of a root whose recent changes include a Node change
// or Pod disruption from "high" to "medium" and says why. The disruption is
// context for the finding, not its cause.
func lowerAfterDisruption(findings []domain.Finding, pfs []precededFailure) {
	members := map[string]bool{}
	for _, pf := range pfs {
		if pf.disrupted {
			for k := range pf.scope {
				members[k] = true
			}
		}
	}
	if len(members) == 0 {
		return
	}
	for i, f := range findings {
		if !disruptionSensitive[f.Analyzer] || !members[f.Resource.Key()] || f.Confidence != "high" {
			continue
		}
		findings[i].Confidence = "medium"
		findings[i].Explanation += " A Node change or Pod disruption preceded it (see change.preceded-failure), so it may be transient rescheduling."
		// The ID hashes the explanation, so it must be recomputed.
		findings[i].ID = domain.Hash([]string{f.Analyzer, f.Resource.Key(), findings[i].Explanation})
	}
}

func uniqueStrings(items []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range items {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}
