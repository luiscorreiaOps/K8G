package extanalyzer

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	pb "github.com/luiscorreiaOps/K8G/internal/extanalyzer/analyzerpb"
	"google.golang.org/grpc"
)

type fakeServer struct {
	pb.UnimplementedAnalyzerServer
	describe *pb.DescribeResponse
	analyze  func(*pb.AnalyzeRequest) *pb.AnalyzeResponse
	routines func(*pb.RoutinesRequest) *pb.RoutinesResponse
	delay    time.Duration

	mu        sync.Mutex
	requests  []*pb.AnalyzeRequest
	describes int
}

func (s *fakeServer) Describe(context.Context, *pb.DescribeRequest) (*pb.DescribeResponse, error) {
	s.mu.Lock()
	s.describes++
	s.mu.Unlock()
	return s.describe, nil
}

func (s *fakeServer) Analyze(ctx context.Context, req *pb.AnalyzeRequest) (*pb.AnalyzeResponse, error) {
	s.mu.Lock()
	s.requests = append(s.requests, req)
	s.mu.Unlock()
	if s.delay > 0 {
		select {
		case <-time.After(s.delay):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	return s.analyze(req), nil
}

func (s *fakeServer) Routines(_ context.Context, req *pb.RoutinesRequest) (*pb.RoutinesResponse, error) {
	if s.routines == nil {
		return &pb.RoutinesResponse{}, nil
	}
	return s.routines(req), nil
}

func (s *fakeServer) analyzeCalls() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.requests)
}

func deploymentDescription() *pb.DescribeResponse {
	return &pb.DescribeResponse{ProtocolVersions: []string{"v0", ProtocolVersion}, Name: "owner-label", Version: "1.2.0", Kinds: []*pb.ResourceKind{{Group: "apps", Kind: "Deployment"}}, LabelKeys: []string{"owner"}}
}

func ok(findings ...*pb.Finding) *pb.AnalyzeResponse {
	return &pb.AnalyzeResponse{Status: pb.Status_STATUS_OK, Findings: findings}
}

// serve starts s on a Unix socket in a short temporary path and returns
// its target.
func serve(t *testing.T, s *fakeServer) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "k8g-ext")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	path := filepath.Join(dir, "a.sock")
	lis, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	srv := grpc.NewServer(grpc.MaxSendMsgSize(4 << 20))
	pb.RegisterAnalyzerServer(srv, s)
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)
	return "unix://" + path
}

func newRunner(t *testing.T, o Options, specs ...Spec) *Runner {
	t.Helper()
	r, err := New(specs, o)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Close() })
	return r
}

func grpcSpec(name, target string) Spec {
	return Spec{Name: name, Transport: TransportGRPC, Target: target}
}

func TestGRPCAnalyzerFindingsAreValidated(t *testing.T) {
	server := &fakeServer{describe: deploymentDescription(), analyze: func(req *pb.AnalyzeRequest) *pb.AnalyzeResponse {
		out := ok()
		for _, o := range req.Objects {
			if len(o.LabelKeysPresent) == 0 {
				out.Findings = append(out.Findings, &pb.Finding{RuleId: "deployment-missing-owner", Severity: pb.Severity_SEVERITY_WARNING, Confidence: pb.Confidence_CONFIDENCE_HIGH, Resource: o.Ref,
					Explanation: "No owner\x1b[31m label;\n key AKIA" + "ABCDEFGHIJKLMNOP", NextSteps: []string{"Add an owner label.", "  ", "2", "3", "4", "5", "6"}})
			}
		}
		out.Findings = append(out.Findings,
			&pb.Finding{RuleId: "r", Severity: pb.Severity_SEVERITY_CRITICAL, Resource: &pb.ObjectRef{Kind: "Deployment", Namespace: "demo", Name: "ghost"}, Explanation: "fabricated"},
			&pb.Finding{RuleId: "r", Severity: pb.Severity_SEVERITY_WARNING, Resource: &pb.ObjectRef{Kind: "Pod", Namespace: "demo", Name: "checkout-1"}, Explanation: "kind not sent"},
			&pb.Finding{RuleId: "r", Severity: pb.Severity_SEVERITY_WARNING, Resource: &pb.ObjectRef{Kind: "Deployment", Namespace: "demo", Name: "checkout", Uid: "other"}, Explanation: "uid mismatch"},
			&pb.Finding{RuleId: "r", Severity: pb.Severity_SEVERITY_WARNING, Resource: &pb.ObjectRef{Kind: "Deployment", Namespace: "other", Name: "checkout"}, Explanation: "namespace mismatch"},
			&pb.Finding{RuleId: "r", Severity: pb.Severity_SEVERITY_WARNING, Explanation: "no resource"},
			&pb.Finding{RuleId: "Bad Rule", Severity: pb.Severity_SEVERITY_WARNING, Resource: &pb.ObjectRef{Kind: "Deployment", Namespace: "demo", Name: "checkout"}, Explanation: "x"},
			&pb.Finding{RuleId: "a..b", Severity: pb.Severity_SEVERITY_WARNING, Resource: &pb.ObjectRef{Kind: "Deployment", Namespace: "demo", Name: "checkout"}, Explanation: "x"},
			&pb.Finding{RuleId: "r", Resource: &pb.ObjectRef{Kind: "Deployment", Namespace: "demo", Name: "checkout"}, Explanation: "no severity"},
			&pb.Finding{RuleId: "r", Severity: pb.Severity_SEVERITY_INFO, Resource: &pb.ObjectRef{Kind: "Deployment", Namespace: "demo", Name: "checkout"}, Explanation: " \t "},
			nil,
		)
		return out
	}}
	r := newRunner(t, Options{}, grpcSpec("acme", serve(t, server)))
	b := testBundle()
	rep := analyze(t, r, b)

	got := extFindings(rep)
	if len(got) != 1 {
		t.Fatalf("want 1 external finding, got %+v", got)
	}
	f := got[0]
	if f.Analyzer != "ext.acme.deployment-missing-owner" || f.AnalyzerVersion != "1.2.0" || f.Severity != "warning" || f.Confidence != "high" || f.Resource != b.Evidence[0].Observation.Ref || f.Completeness != "complete" {
		t.Fatalf("unexpected finding %+v", f)
	}
	if f.Explanation != "No owner[31m label; key [redacted:aws-access-key]" {
		t.Fatalf("explanation not sanitized: %q", f.Explanation)
	}
	if len(f.NextSteps) != maxNextSteps || f.NextSteps[0] != "Add an owner label." {
		t.Fatalf("next steps not bounded: %q", f.NextSteps)
	}
	if len(f.EvidenceRefs) != 1 || f.EvidenceRefs[0] != b.Evidence[0].ID {
		t.Fatalf("evidence ref %v", f.EvidenceRefs)
	}
	if rep.Status != "complete" || coverageFor(rep, "acme") != nil {
		t.Fatalf("successful analyzer must not change coverage: %s %+v", rep.Status, rep.Coverage)
	}
	limits := strings.Join(rep.Limitations, "\n")
	for _, want := range []string{"5 resource not in the request", "3 invalid rule ID", "1 invalid severity", "1 empty explanation", "(acme@1.2.0)"} {
		if !strings.Contains(limits, want) {
			t.Errorf("limitations miss %q:\n%s", want, limits)
		}
	}

	// Only the declared kinds are sent, with label presence for declared
	// keys only, the run's scope and the kind's coverage.
	req := server.requests[0]
	if req.ProtocolVersion != ProtocolVersion || req.TimeoutMs != 10000 || req.Scope.GetNamespace() != "demo" || req.Scope.GetAllNamespaces() || len(req.Objects) != 2 {
		t.Fatalf("request %+v", req)
	}
	if len(req.Coverage) != 1 || req.Coverage[0].Status != pb.CoverageStatus_COVERAGE_STATUS_COMPLETE {
		t.Fatalf("coverage %+v", req.Coverage)
	}
	for _, o := range req.Objects {
		if o.Ref.Kind != "Deployment" {
			t.Fatalf("undeclared kind sent: %s", o.Ref.Kind)
		}
		for _, field := range []string{"ref", "labels", "owners"} {
			if _, ok := o.Status.Fields[field]; ok {
				t.Fatalf("status repeats %s", field)
			}
		}
		if o.Ref.Name == "billing" && (len(o.LabelKeysPresent) != 1 || o.HashedLabels[domain.Hash("owner")] != domain.Hash("payments")) {
			t.Fatalf("labels %+v", o)
		}
	}
	if got := req.Objects[0].Status.Fields["desired"].GetNumberValue(); got != 2 {
		t.Fatalf("status desired = %v", got)
	}

	// Describe is cached across passes.
	analyze(t, r, b)
	if server.describes != 1 {
		t.Fatalf("describe called %d times", server.describes)
	}
}

func TestNoFindingIsACleanResult(t *testing.T) {
	server := &fakeServer{describe: deploymentDescription(), analyze: func(*pb.AnalyzeRequest) *pb.AnalyzeResponse { return ok() }}
	r := newRunner(t, Options{}, grpcSpec("quiet", serve(t, server)))
	b := testBundle()
	rep := analyze(t, r, b)
	if len(extFindings(rep)) != 0 || rep.Status != "complete" || coverageFor(rep, "quiet") != nil {
		t.Fatalf("no-finding response changed the report: %s %+v", rep.Status, rep.Coverage)
	}
	for _, l := range rep.Limitations {
		if strings.Contains(l, "quiet") {
			t.Fatalf("unexpected limitation %q", l)
		}
	}
}

func TestAnalyzerErrorStatusIsALimitation(t *testing.T) {
	for name, resp := range map[string]*pb.AnalyzeResponse{
		"error":       {Status: pb.Status_STATUS_ERROR, Error: "backend down\x07 token=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijklmnop", Findings: []*pb.Finding{{RuleId: "r", Severity: pb.Severity_SEVERITY_CRITICAL, Resource: &pb.ObjectRef{Kind: "Deployment", Namespace: "demo", Name: "checkout"}, Explanation: "ignored"}}},
		"unspecified": {Findings: []*pb.Finding{{RuleId: "r", Severity: pb.Severity_SEVERITY_CRITICAL, Resource: &pb.ObjectRef{Kind: "Deployment", Namespace: "demo", Name: "checkout"}, Explanation: "ignored"}}},
	} {
		t.Run(name, func(t *testing.T) {
			server := &fakeServer{describe: deploymentDescription(), analyze: func(*pb.AnalyzeRequest) *pb.AnalyzeResponse { return resp }}
			r := newRunner(t, Options{}, grpcSpec("broken", serve(t, server)))
			rep := analyze(t, r, testBundle())
			if len(extFindings(rep)) != 0 {
				t.Fatal("findings of a failed response were kept")
			}
			c := coverageFor(rep, "broken")
			if c == nil || c.Status != "unavailable" || rep.Status != "partial" {
				t.Fatalf("coverage %+v status %s", rep.Coverage, rep.Status)
			}
			if strings.Contains(strings.Join(rep.Limitations, " "), "eyJ") {
				t.Fatal("unredacted error text")
			}
		})
	}
}

func TestForbiddenAndUncollectedKindCoverage(t *testing.T) {
	desc := &pb.DescribeResponse{ProtocolVersions: []string{ProtocolVersion}, Kinds: []*pb.ResourceKind{
		{Kind: "Service"},
		{Group: "networking.k8s.io", Kind: "NetworkPolicy"},
		{Group: "example.com", Version: "v1", Kind: "Widget"},
	}}
	server := &fakeServer{describe: desc, analyze: func(*pb.AnalyzeRequest) *pb.AnalyzeResponse { return ok() }}
	r := newRunner(t, Options{}, grpcSpec("cov", serve(t, server)))
	b := testBundle()
	b.Coverage = append(b.Coverage,
		domain.Coverage{Resource: "networking.k8s.io/v1, Resource=networkpolicies", Namespace: "demo", Status: "partial", Reason: "access-denied"},
		domain.Coverage{Resource: "/v1, Resource=services", Namespace: "other", Status: "partial", Reason: "object-budget-exhausted", ContinuationRemaining: true},
	)
	analyze(t, r, b)
	got := map[string]*pb.KindCoverage{}
	for _, c := range server.requests[0].Coverage {
		got[c.Kind.Kind] = c
	}
	for kind, want := range map[string]pb.CoverageStatus{"Service": pb.CoverageStatus_COVERAGE_STATUS_PARTIAL, "NetworkPolicy": pb.CoverageStatus_COVERAGE_STATUS_FORBIDDEN, "Widget": pb.CoverageStatus_COVERAGE_STATUS_NOT_COLLECTED} {
		if got[kind] == nil || got[kind].Status != want {
			t.Errorf("%s coverage %+v, want %s", kind, got[kind], want)
		}
	}
	if got["NetworkPolicy"].Reason != "access-denied" || got["Service"].Reason != "object-budget-exhausted" {
		t.Errorf("reasons %+v", got)
	}
}

func TestFindingCapsAndSeverityCap(t *testing.T) {
	desc := deploymentDescription()
	desc.MaxFindings = 1
	server := &fakeServer{describe: desc, analyze: func(req *pb.AnalyzeRequest) *pb.AnalyzeResponse {
		out := ok()
		for _, o := range req.Objects {
			out.Findings = append(out.Findings, &pb.Finding{RuleId: "r", Severity: pb.Severity_SEVERITY_CRITICAL, Resource: o.Ref, Explanation: "x " + o.Ref.Name})
		}
		out.Findings = append(out.Findings, out.Findings[0])
		return out
	}}
	r := newRunner(t, Options{MaxSeverity: "warning"}, grpcSpec("acme", serve(t, server)))
	rep := analyze(t, r, testBundle())
	got := extFindings(rep)
	if len(got) != 1 || got[0].Severity != "warning" {
		t.Fatalf("cap not applied: %+v", got)
	}
	limits := strings.Join(rep.Limitations, "\n")
	if !strings.Contains(limits, "over the findings limit") || !strings.Contains(limits, "1 duplicate") || !strings.Contains(limits, "lowered to the configured maximum severity warning") {
		t.Fatalf("limitations: %s", limits)
	}
}

func TestSlowAnalyzerBecomesUnavailableCoverage(t *testing.T) {
	server := &fakeServer{describe: deploymentDescription(), delay: 5 * time.Second, analyze: func(*pb.AnalyzeRequest) *pb.AnalyzeResponse { return ok() }}
	r := newRunner(t, Options{Timeout: time.Second}, grpcSpec("slow", serve(t, server)))
	b := testBundle()
	started := time.Now()
	rep := analyze(t, r, b)
	if time.Since(started) > 4*time.Second {
		t.Fatal("timeout not enforced")
	}
	c := coverageFor(rep, "slow")
	if c == nil || c.Status != "unavailable" || c.Reason != "external-analyzer-timeout" {
		t.Fatalf("coverage %+v", rep.Coverage)
	}
	if rep.Status != "partial" || len(b.Coverage) != 3 {
		t.Fatalf("status %s, bundle coverage %d", rep.Status, len(b.Coverage))
	}
	for _, f := range rep.Findings {
		if f.Completeness != "partial" {
			t.Fatalf("finding %s completeness %s", f.Analyzer, f.Completeness)
		}
	}
	if !strings.Contains(strings.Join(rep.Limitations, "\n"), "External analyzer slow was unavailable (timeout:") {
		t.Fatalf("limitations %v", rep.Limitations)
	}
}

func TestConcurrencyIsBounded(t *testing.T) {
	var specs []Spec
	var servers []*fakeServer
	for _, name := range []string{"a", "b", "c", "d"} {
		s := &fakeServer{describe: deploymentDescription(), delay: 300 * time.Millisecond, analyze: func(*pb.AnalyzeRequest) *pb.AnalyzeResponse { return ok() }}
		servers = append(servers, s)
		specs = append(specs, grpcSpec(name, serve(t, s)))
	}
	r := newRunner(t, Options{Concurrency: 1}, specs...)
	started := time.Now()
	rep := analyze(t, r, testBundle())
	if elapsed := time.Since(started); elapsed < 4*300*time.Millisecond {
		t.Fatalf("4 analyzers with concurrency 1 finished in %s", elapsed)
	}
	for _, s := range servers {
		if s.analyzeCalls() != 1 {
			t.Fatal("an analyzer was skipped")
		}
	}
	if rep.Status != "complete" {
		t.Fatalf("status %s", rep.Status)
	}
}

func TestMissingSocketIsUnavailable(t *testing.T) {
	r := newRunner(t, Options{Timeout: time.Second}, grpcSpec("gone", "unix:///nonexistent/k8g-test.sock"))
	rep := analyze(t, r, testBundle())
	if c := coverageFor(rep, "gone"); c == nil || c.Status != "unavailable" {
		t.Fatalf("coverage %+v", rep.Coverage)
	}
}

func TestOversizedResponseIsRejected(t *testing.T) {
	server := &fakeServer{describe: deploymentDescription(), analyze: func(req *pb.AnalyzeRequest) *pb.AnalyzeResponse {
		return ok(&pb.Finding{RuleId: "r", Severity: pb.Severity_SEVERITY_INFO, Resource: req.Objects[0].Ref, Explanation: strings.Repeat("x", MaxRecvBytes+1)})
	}}
	r := newRunner(t, Options{}, grpcSpec("big", serve(t, server)))
	rep := analyze(t, r, testBundle())
	if c := coverageFor(rep, "big"); c == nil || c.Reason != "external-analyzer-output-too-large" {
		t.Fatalf("coverage %+v", rep.Coverage)
	}
}

func TestDescribeIsValidatedBeforeEvidenceIsSent(t *testing.T) {
	for name, d := range map[string]*pb.DescribeResponse{
		"unsupported protocol": {ProtocolVersions: []string{"v2"}, Kinds: []*pb.ResourceKind{{Kind: "Pod"}}},
		"no protocol":          {Kinds: []*pb.ResourceKind{{Kind: "Pod"}}},
		"no kinds":             {ProtocolVersions: []string{ProtocolVersion}},
		"nil kind":             {ProtocolVersions: []string{ProtocolVersion}, Kinds: []*pb.ResourceKind{nil}},
		"wildcard":             {ProtocolVersions: []string{ProtocolVersion}, Kinds: []*pb.ResourceKind{{Kind: "*"}}},
		"label key":            {ProtocolVersions: []string{ProtocolVersion}, Kinds: []*pb.ResourceKind{{Kind: "Pod"}}, LabelKeys: []string{"bad key"}},
	} {
		t.Run(name, func(t *testing.T) {
			server := &fakeServer{describe: d, analyze: func(*pb.AnalyzeRequest) *pb.AnalyzeResponse { t.Error("evidence sent"); return ok() }}
			r := newRunner(t, Options{}, grpcSpec("bad", serve(t, server)))
			rep := analyze(t, r, testBundle())
			if c := coverageFor(rep, "bad"); c == nil || c.Status != "unavailable" {
				t.Fatalf("coverage %+v", rep.Coverage)
			}
			if name == "unsupported protocol" && !strings.Contains(strings.Join(rep.Limitations, " "), "protocol-mismatch") {
				t.Fatalf("limitations %v", rep.Limitations)
			}
		})
	}
}

func TestGRPCTargets(t *testing.T) {
	for _, target := range []string{"127.0.0.1:9000", "localhost:9000", "[::1]:9000", "unix:///run/a.sock"} {
		r, err := New([]Spec{grpcSpec("a", target)}, Options{})
		if err != nil {
			t.Errorf("%s: %v", target, err)
		}
		_ = r.Close()
	}
	for _, target := range []string{"analyzer.example.com:9000", "10.0.0.1:9000"} {
		if _, err := New([]Spec{grpcSpec("a", target)}, Options{}); err == nil || !strings.Contains(err.Error(), "requires TLS") {
			t.Errorf("%s: want TLS required, got %v", target, err)
		}
	}
	for _, target := range []string{"unix://relative.sock", "unix:/a.sock", "host", "host:0", "http://host:80", "user@host:80"} {
		if _, err := ParseSpec(TransportGRPC, "a="+target); err == nil {
			t.Errorf("%s accepted", target)
		}
	}
}
