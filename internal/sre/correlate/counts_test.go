package correlate

import (
	"testing"

	"github.com/luiscorreiaOps/K8G/internal/analyzers"
	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
	"github.com/luiscorreiaOps/K8G/internal/sre/correlate/fixture"
)

// rebuilt is b with every observation changed by mut.
func rebuilt(b domain.Bundle, mut func(o *domain.Observation)) domain.Bundle {
	out := b
	out.Evidence = nil
	for _, e := range b.Evidence {
		o := e.Observation
		mut(&o)
		out.Evidence = append(out.Evidence, evidence.New(o, fixture.CollectedAt))
	}
	return out
}

// withSidecars gives every crash-looping Pod a second container in the
// same state, so the analyzers report each finding twice per Pod.
func withSidecars(o *domain.Observation) {
	if o.Ref.Kind == "Pod" && len(o.Containers) == 1 && o.Containers[0].Waiting == "CrashLoopBackOff" {
		c := o.Containers[0]
		c.Name = "sidecar"
		o.Containers = append(o.Containers, c)
	}
}

func TestSummaryCountsAMemberOncePerFindingRule(t *testing.T) {
	b := rebuilt(fixture.Shop(fixture.Options{Pods: 20, Failing: 5}), withSidecars)
	r := analyzers.Analyze(b)
	perRule := map[string]int{}
	for _, f := range r.Findings {
		perRule[f.Analyzer]++
	}
	if perRule["pod.crash-loop"] != 10 {
		t.Fatalf("fixture: %d pod.crash-loop findings, want one per container (10)", perRule["pod.crash-loop"])
	}
	s, err := Select(b, r, Query{Labels: "app=checkout", Status: "failing"})
	if err != nil || s.Total != 5 {
		t.Fatalf("select: %d %v", s.Total, err)
	}
	sum := Summarize(b, r, s)
	want := map[string]int{"pod.crash-loop": 5, "pod.oom-killed": 5, "pod.missing-resource-requests": 5}
	for _, f := range sum.Findings {
		if n, ok := want[f.Rule]; ok {
			if f.Members != n || len(f.Sample) != n {
				t.Errorf("%s %s: %d members, %d sampled; want %d of 5 Pods", f.Severity, f.Rule, f.Members, len(f.Sample), n)
			}
			delete(want, f.Rule)
		}
		if f.Members > s.Total {
			t.Errorf("%s: %d members of a %d-member selection", f.Rule, f.Members, s.Total)
		}
	}
	if len(want) > 0 {
		t.Fatalf("rules missing from the summary: %v", want)
	}
	// The comparison counts members per rule the same way.
	c := Compare(b, r, s)
	for _, d := range c.Differences {
		if d.Dimension == "finding" && d.Value == "warning pod.crash-loop" && (d.Selected != 5 || d.Rest != 0) {
			t.Errorf("compare %s: %d selected, %d rest; want 5 and 0", d.Value, d.Selected, d.Rest)
		}
	}
}

func TestReachCountsAMemberOncePerPort(t *testing.T) {
	// Every checkout Pod declares TCP/8080 twice (two containers).
	b := rebuilt(fixture.Shop(fixture.Options{Pods: 20, Failing: 5}), func(o *domain.Observation) {
		if o.Ref.Kind == "Pod" && len(o.PodPorts) == 1 && o.PodPorts[0].Port == 8080 {
			o.PodPorts = append(o.PodPorts, domain.PodPort{Name: "http2", Port: 8080, Protocol: "TCP"})
		}
	})
	r := analyzers.Analyze(b)
	s, err := Select(b, r, Query{Labels: "app=checkout"})
	if err != nil || s.Total != 20 {
		t.Fatalf("select: %d %v", s.Total, err)
	}
	c, err := Correlate(b, r, s, domain.ResourceRef{Kind: "Deployment", Namespace: "shop", Name: "db"})
	if err != nil {
		t.Fatal(err)
	}
	from := 0
	for _, rel := range c.Relations {
		if rel.Holds > rel.Of {
			t.Errorf("%s %s %s: holds %d of %d", rel.Kind, rel.Verdict, rel.Port, rel.Holds, rel.Of)
		}
		if rel.Kind == RelReachFrom {
			from++
			if rel.Verdict != "allowed" || rel.Port != "TCP/8080" || rel.Holds != 20 || rel.Of != 20 || rel.Coverage != "20 of 20 members" {
				t.Errorf("reach from db: %s %s holds %d of %d (%s); want allowed TCP/8080 20 of 20", rel.Verdict, rel.Port, rel.Holds, rel.Of, rel.Coverage)
			}
		}
	}
	if from != 1 {
		t.Fatalf("%d reach-from relations, want one for the one distinct port", from)
	}
	checks := 0
	for _, ch := range c.Checked {
		if ch == "NetworkPolicy reachability from Deployment shop/db to the members on TCP/8080" {
			checks++
		}
	}
	if checks != 1 {
		t.Fatalf("TCP/8080 was evaluated %d times, want once: %v", checks, c.Checked)
	}
}

func TestCompareLeavesMatchesCutByTheLimitOutOfTheRest(t *testing.T) {
	// 200 checkout Pods, 100 failing; the selection keeps 10 of the 100.
	b := fixture.Shop(fixture.Options{Pods: 200, Failing: 100})
	r := analyzers.Analyze(b)
	s, err := Select(b, r, Query{Labels: "app=checkout", Status: "failing", Limit: 10})
	if err != nil || s.Total != 100 || len(s.Members) != 10 || !s.Truncated {
		t.Fatalf("select: total %d kept %d truncated %t %v", s.Total, len(s.Members), s.Truncated, err)
	}
	c := Compare(b, r, s)
	if c.Selected != 10 || c.Rest != 100 || c.Excluded != 90 {
		t.Fatalf("selected %d rest %d excluded %d; want 10, 100 (the healthy Pods) and 90", c.Selected, c.Rest, c.Excluded)
	}
	for _, d := range c.Differences {
		if d.Dimension == "finding" && d.Value == "warning pod.crash-loop" && (d.Selected != 10 || d.Rest != 0) {
			t.Errorf("%s: %d selected, %d rest; no failing Pod belongs to the rest", d.Value, d.Selected, d.Rest)
		}
		if d.Dimension == "node" && d.Value == "node-3" && d.Rest != 0 {
			t.Errorf("node-3: %d in the rest, want 0", d.Rest)
		}
	}
	note := "The selection was cut to 10 of 100 matching members by its limit: the comparison sets those 10 against the rest, and the other 90 matching members are on neither side."
	if len(c.Notes) != 1 || c.Notes[0] != note {
		t.Fatalf("notes %q", c.Notes)
	}
	// Uncut, nothing is excluded and no note is added.
	full, _ := Select(b, r, Query{Labels: "app=checkout", Status: "failing"})
	if c := Compare(b, r, full); c.Selected != 100 || c.Rest != 100 || c.Excluded != 0 || len(c.Notes) != 0 {
		t.Fatalf("uncut: %d %d %d %q", c.Selected, c.Rest, c.Excluded, c.Notes)
	}
}
