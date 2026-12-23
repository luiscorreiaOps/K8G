package extanalyzer

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	pb "github.com/luiscorreiaOps/K8G/internal/extanalyzer/analyzerpb"
)

// A plugin's routine answers are context only: K8G keeps those that name
// a rule it asked about and look like a routine, sanitized, and never lets
// them change a finding's severity or presence.
func TestRoutineContextFromAPluginIsVerified(t *testing.T) {
	var asked []string
	s := &fakeServer{
		describe: &pb.DescribeResponse{ProtocolVersions: []string{ProtocolVersion}, Name: "learned", Kinds: []*pb.ResourceKind{{Group: "apps", Kind: "Deployment"}}, Capabilities: []string{CapabilityRoutines}},
		analyze:  func(*pb.AnalyzeRequest) *pb.AnalyzeResponse { return ok() },
		routines: func(req *pb.RoutinesRequest) *pb.RoutinesResponse {
			asked = req.GetRules()
			good := &pb.RoutineContext{Rule: "pod.crash-loop", Pack: "prod", Generation: 3, Entry: "routine:restarts", Detail: "workdays 07:00-08:00: restarts is usually 2\x1b[2J", Note: strings.Repeat("n", 2000)}
			return &pb.RoutinesResponse{Contexts: []*pb.RoutineContext{
				good,
				{Rule: "pod.crash-loop", Pack: "prod", Generation: 9, Entry: "routine:other", Detail: "second answer for one rule"},
				{Rule: "secret.exposed", Pack: "prod", Generation: 1, Entry: "routine:x", Detail: "a rule K8G never asked about"},
				{Rule: "pod.pending", Pack: "prod", Generation: 0, Entry: "routine:x", Detail: "no generation"},
				{Rule: "workload.unavailable", Pack: "prod", Generation: 1, Entry: "../etc", Detail: "bad entry"},
			}}
		},
	}
	spec, err := ParseSpec(TransportGRPC, "learned="+serve(t, s))
	if err != nil {
		t.Fatal(err)
	}
	r, err := New([]Spec{spec}, Options{Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	b := testBundle()
	pod := b.Evidence[2].Observation.Ref
	rep := domain.Report{Status: "complete", Findings: []domain.Finding{
		{Analyzer: "pod.crash-loop", Severity: "critical", Resource: pod},
		{Analyzer: "pod.pending", Severity: "warning", Resource: pod},
		{Analyzer: "workload.unavailable", Severity: "warning", Resource: pod},
	}}
	r.Apply(context.Background(), b, &rep)
	if strings.Join(asked, ",") != "pod.crash-loop,pod.pending,workload.unavailable" {
		t.Fatalf("asked %v", asked)
	}
	marked := 0
	for _, f := range rep.Findings {
		if f.Learned == nil {
			continue
		}
		marked++
		c := f.Learned
		if f.Analyzer != "pod.crash-loop" || f.Severity != "critical" || c.Pack != "learned/prod" || c.Generation != 3 || strings.Contains(c.Detail, "\x1b") || len(c.Note) > maxRoutineNote {
			t.Fatalf("unexpected context %+v on %s", c, f.Analyzer)
		}
	}
	if marked != 1 || len(rep.Findings) != 3 || rep.Status != "complete" {
		t.Fatalf("marked %d findings %d status %s", marked, len(rep.Findings), rep.Status)
	}
	if !strings.Contains(strings.Join(rep.Limitations, " "), "returned 4 routine context(s) K8G could not verify") {
		t.Fatalf("limitations %v", rep.Limitations)
	}
}
