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
			got, ok := Lookup(trigger)
			if !ok || got.ID != p.ID {
				t.Fatal(trigger)
			}
			count++
		}
	}
	if count != 8 {
		t.Fatal(count)
	}
	if _, ok := Lookup("delete-everything"); ok {
		t.Fatal("unknown trigger accepted")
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
	// "workload.replicas-not-created" has no exact trigger in this
	// project's own runbooks, but shares the "workload" token with
	// "workload.unavailable" (the workload-availability procedure).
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
		valid[:len(valid)-1] + `,` + strings.Replace(valid[1:], `"safe"`, `"other"`, 1),
	}
	for i, raw := range cases {
		if _, err := Decode([]byte(raw)); err == nil {
			t.Fatalf("unsafe case %d accepted", i)
		}
	}
}
