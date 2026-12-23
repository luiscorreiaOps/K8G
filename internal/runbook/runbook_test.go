package runbook

import (
	"strings"
	"testing"
)

func TestBuiltins(t *testing.T) {
	list, err := Decode(builtins)
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, p := range list {
		for _, trigger := range p.Triggers {
			if p.Precondition != "" {
				// Lookup never returns a conditional variant.
				count++
				continue
			}
			got, ok := Lookup(trigger)
			if !ok || got.ID != p.ID {
				t.Fatal(trigger)
			}
			count++
		}
	}
	if count != 25 {
		t.Fatal(count)
	}
	if _, ok := Lookup("delete-everything"); ok {
		t.Fatal("unknown trigger accepted")
	}
}

func TestSelectVariantChoosesTheConditionalVariant(t *testing.T) {
	p, precondition, ok := SelectVariant("pod.crash-loop", Facts{HasRelatedEvents: false})
	if !ok || p.ID != "pod-lifecycle-events-first" || precondition != PreconditionNoRelatedEvents {
		t.Fatalf("expected the no-related-events variant when no related events were collected, got %+v %q %v", p, precondition, ok)
	}
	if p.Steps[0] != Events {
		t.Fatalf("expected the variant to probe events first, got %+v", p.Steps)
	}
}

func TestSelectVariantChoosesTheTopologyVariant(t *testing.T) {
	p, precondition, ok := SelectVariant("service.no-endpoints", Facts{HasRelatedEvents: false})
	if !ok || p.ID != "service-no-endpoints-topology" || precondition != PreconditionNoRelatedEvents {
		t.Fatalf("expected the topology variant when no related events were collected, got %+v %q %v", p, precondition, ok)
	}
	if p.Steps[0] != Status || p.Steps[1] != Topology {
		t.Fatalf("expected the variant to probe status then topology, got %+v", p.Steps)
	}

	fallback, precondition, ok := SelectVariant("service.no-endpoints", Facts{HasRelatedEvents: true})
	if !ok || fallback.ID != "workload-availability" || precondition != "" {
		t.Fatalf("expected the plain default procedure when related events already exist, got %+v %q %v", fallback, precondition, ok)
	}
}

func TestSelectVariantFallsBackToTheDefaultProcedure(t *testing.T) {
	p, precondition, ok := SelectVariant("pod.crash-loop", Facts{HasRelatedEvents: true})
	if !ok || p.ID != "pod-lifecycle" || precondition != "" {
		t.Fatalf("expected the plain default procedure when related events already exist, got %+v %q %v", p, precondition, ok)
	}
	exact, exactOK := Lookup("pod.crash-loop")
	if !exactOK || p.ID != exact.ID {
		t.Fatal("SelectVariant's default-fallback result must match Lookup's own result")
	}
}

func TestSelectVariantRejectsUnknownTrigger(t *testing.T) {
	if _, _, ok := SelectVariant("delete-everything", Facts{}); ok {
		t.Fatal("unknown trigger accepted")
	}
}

func TestDecodeAcceptsAConditionalVariantAlongsideItsDefault(t *testing.T) {
	doc := `[` +
		`{"id":"safe","version":"1","triggers":["pod.image-pull"],"steps":["inspect-related-events","inspect-workload-status"]},` +
		`{"id":"safe-events-first","version":"1","triggers":["pod.image-pull"],"steps":["inspect-related-events","inspect-workload-status"],"precondition":"no-related-events"}` +
		`]`
	list, err := Decode([]byte(doc))
	if err != nil || len(list) != 2 {
		t.Fatalf("expected a default procedure plus its conditional variant to be accepted, got %+v %v", list, err)
	}
}

func TestDecodeAcceptsTopologyAsAStep(t *testing.T) {
	for _, steps := range [][2]string{{Events, Topology}, {Topology, Events}, {Status, Topology}, {Topology, Status}} {
		doc := `[{"id":"safe","version":"1","triggers":["pod.image-pull"],"steps":["` + steps[0] + `","` + steps[1] + `"]}]`
		list, err := Decode([]byte(doc))
		if err != nil || len(list) != 1 || list[0].Steps[0] != steps[0] || list[0].Steps[1] != steps[1] {
			t.Fatalf("expected %v to be accepted verbatim, got %+v %v", steps, list, err)
		}
	}
}

func TestLookupSimilarExactMatchIsLookupItself(t *testing.T) {
	p, trigger, score, ok := LookupSimilar("pod.crash-loop")
	if !ok || score != 1 || trigger != "pod.crash-loop" {
		t.Fatalf("expected an exact match to behave exactly like Lookup, got %+v %q %v %v", p, trigger, score, ok)
	}
	exact, exactOK := Lookup("pod.crash-loop")
	if !exactOK || p.ID != exact.ID {
		t.Fatal("LookupSimilar's exact-match result must match Lookup's own result")
	}
}

func TestLookupSimilarFindsATextuallyCloseKnownTrigger(t *testing.T) {
	// "workload.replicas-not-created" has no exact trigger but shares the
	// "workload" token with "workload.unavailable".
	if _, ok := Lookup("workload.replicas-not-created"); ok {
		t.Fatal("test fixture assumption broken: this analyzer now has an exact runbook trigger")
	}
	p, trigger, score, ok := LookupSimilar("workload.replicas-not-created")
	if !ok {
		t.Fatal("expected an approximate match via shared tokens")
	}
	if trigger != "workload.unavailable" || p.ID != "workload-availability" {
		t.Fatalf("expected the workload-availability procedure via its workload.unavailable trigger, got %+v %q", p, trigger)
	}
	if score <= 0 || score >= 1 {
		t.Fatalf("expected a real approximate (not exact, not zero) score, got %v", score)
	}
}

func TestLookupSimilarRejectsUnrelatedRule(t *testing.T) {
	if _, _, _, ok := LookupSimilar("totally-unrelated-made-up-rule"); ok {
		t.Fatal("expected no match for a rule sharing no tokens with any known trigger")
	}
}

func TestJaccardTokenOverlap(t *testing.T) {
	a := tokenize("workload.replicas-not-created")
	b := tokenize("workload.unavailable")
	if !a["workload"] || !b["workload"] {
		t.Fatal("expected both to tokenize out a shared \"workload\" token")
	}
	if jaccard(a, b) <= 0 || jaccard(a, b) >= 1 {
		t.Fatalf("expected a nonzero, non-total overlap score, got %v", jaccard(a, b))
	}
	if jaccard(a, a) != 1 {
		t.Fatalf("expected a set compared with itself to score exactly 1, got %v", jaccard(a, a))
	}
	if jaccard(map[string]bool{}, b) != 0 {
		t.Fatal("expected an empty token set to score 0 against anything")
	}
}

func TestRejectUnsafeProcedures(t *testing.T) {
	valid := `[{"id":"safe","version":"1","triggers":["pod.image-pull"],"steps":["inspect-related-events","inspect-workload-status"]}]`
	cases := []string{
		`null`, `[]`, valid + `{}`, strings.Repeat(" ", 65537),
		strings.Replace(valid, `"version":"1"`, `"version":"2"`, 1),
		strings.Replace(valid, `"id":"safe"`, `"id":"safe","id":"evil"`, 1),
		strings.Replace(valid, `"id":"safe"`, `"id":"../escape"`, 1),
		strings.Replace(valid, `"id":"safe"`, `"id":"safe","shell":"rm"`, 1),
		strings.Replace(valid, `pod.image-pull`, `unknown`, 1),
		strings.Replace(valid, `inspect-workload-status`, `delete-pod`, 1),
		strings.Replace(valid, `inspect-workload-status`, `inspect-related-events`, 1),
		strings.Replace(valid, `"steps":["inspect-related-events","inspect-workload-status"]`, `"steps":["inspect-related-topology","inspect-related-topology"]`, 1), // both steps become Topology: a repeat
		valid[:len(valid)-1] + `,` + strings.Replace(valid[1:], `"safe"`, `"other"`, 1),
		strings.Replace(valid, `"triggers"`, `"precondition":"nonsense","triggers"`, 1),
		// A trigger with only a conditional variant and no default
		// procedure is rejected.
		strings.Replace(valid, `"triggers"`, `"precondition":"no-related-events","triggers"`, 1),
	}
	for i, raw := range cases {
		if _, err := Decode([]byte(raw)); err == nil {
			t.Fatalf("unsafe case %d accepted", i)
		}
	}
}

// TestLookupSimilarRefusesAmbiguousPrefixOnlyMatch: several procedures cover
// pod.* rules, so a new pod rule that shares only the "pod" prefix must not
// borrow one of them (a failing probe once matched scheduling-storage via
// pod.pending).
func TestLookupSimilarRefusesAmbiguousPrefixOnlyMatch(t *testing.T) {
	if _, _, _, ok := LookupSimilar("pod.made-up-thing"); ok {
		t.Fatal("a pod rule sharing only the pod prefix must not match any pod procedure")
	}
	p, ok := Lookup("pod.probe-failing")
	if !ok || p.ID != "pod-health-probes" {
		t.Fatalf("pod.probe-failing must have its own runbook, got %+v %v", p, ok)
	}
}

// TestLookupSimilarStaysWithinTheResource: approximate matches never cross
// resource kinds, and "not"/"no" never make two rules look alike.
func TestLookupSimilarStaysWithinTheResource(t *testing.T) {
	if p, _, _, ok := LookupSimilar("node.not-ready"); !ok || p.ID != "node-disruption" {
		t.Fatalf("node.not-ready must use the node runbook, got %+v %v", p, ok)
	}
	for _, rule := range []string{"gateway.not-accepted", "gitops.kustomization-not-ready", "ingress.no-address", "vpa.recommendation-unavailable"} {
		if p, trigger, _, ok := LookupSimilar(rule); ok {
			t.Errorf("%s must fall back to the generic steps, matched %s via %s", rule, p.ID, trigger)
		}
	}
}
